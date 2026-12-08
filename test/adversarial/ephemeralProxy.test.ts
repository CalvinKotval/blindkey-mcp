import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createConnection, type AddressInfo } from "node:net";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { StructuredAuditLogger } from "../../src/audit/auditLogger.js";
import { MemoryAuditSink } from "../../src/audit/sinks.js";
import { createDefaultExecutorRegistry } from "../../src/executors/defaultExecutors.js";
import { WebhookApprovalProvider } from "../../src/policy/approvalProvider.js";
import { DefaultPolicyEngine } from "../../src/policy/policyEngine.js";
import { DefaultTicketValidator } from "../../src/policy/ticketValidator.js";
import { MockProvider } from "../../src/providers/mockProvider.js";
import { EphemeralProxyManager } from "../../src/proxy/ephemeralProxyManager.js";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";
import { StaticCallerContextProvider } from "../../src/server/callerContext.js";
import { createBlindkeyMcpServer } from "../../src/server/createMcpServer.js";

describe("Adversarial: Ephemeral Proxy Zero-Credential Execution, SSRF Blocking, Redaction & Expiry", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  async function startHttpServer(
    handler: (req: IncomingMessage, res: ServerResponse) => void,
  ): Promise<{ url: string; port: number }> {
    const server = createServer(handler);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    cleanups.push(
      () =>
        new Promise<void>((r) => {
          server.close(() => r());
          server.closeAllConnections?.();
        }),
    );
    const addr = server.address() as AddressInfo;
    return { url: `http://127.0.0.1:${addr.port}`, port: addr.port };
  }

  async function sendRawTcpHttp(
    port: number,
    rawHttpPayload: string,
  ): Promise<string> {
    return await new Promise<string>((resolveResp, rejectResp) => {
      const socket = createConnection({ host: "127.0.0.1", port }, () => {
        socket.write(rawHttpPayload);
      });
      let chunks = "";
      socket.on("data", (d) => {
        chunks += d.toString("utf8");
      });
      socket.on("end", () => resolveResp(chunks));
      socket.on("error", (err) => rejectResp(err));
    });
  }

  async function createAdversarialProxyHarness(options: {
    upstreamUrl: string;
    apiKeyCanary: string;
    ttlScaleMs?: number;
  }) {
    const registry = await FileTargetRegistry.fromFiles([
      resolve("config/catalogs/sdlc-builders.yaml"),
      resolve("config/catalogs/backoffice-ops.yaml"),
    ]);
    const policyConfig = await DefaultPolicyEngine.loadPolicyConfig(
      resolve("config/policy.yaml"),
    );
    const auditSink = new MemoryAuditSink();
    const auditLogger = new StructuredAuditLogger(auditSink);
    const approvalProvider = new WebhookApprovalProvider();
    const policyEngine = new DefaultPolicyEngine({
      config: policyConfig,
      registry,
      ticketValidator: new DefaultTicketValidator(
        policyConfig.change_ticket.patterns,
      ),
      approvalProvider,
    });
    const mockProvider = new MockProvider({
      overrides: {
        "staging-payments-api": {
          fields: { api_key: options.apiKeyCanary },
          ttlSeconds: 120,
          renewable: false,
        },
      },
    });
    const proxyManager = new EphemeralProxyManager({
      secretProvider: mockProvider,
      auditLogger,
      ttlScaleMs: options.ttlScaleMs ?? 1000,
      allowInsecureLoopbackUpstream: true,
      upstreamOverrides: new Map([
        ["staging-payments-api", options.upstreamUrl],
      ]),
    });

    cleanups.push(() => proxyManager.closeAll("SERVER_SHUTDOWN"));

    const server = createBlindkeyMcpServer({
      callerContextProvider: new StaticCallerContextProvider({
        actor: "builder.dev@bank.internal",
        agentId: "builder-test-runner",
        roles: ["builder-dev"],
        scopes: [],
        sessionId: "sess-adv-proxy",
      }),
      registry,
      policyEngine,
      approvalProvider,
      secretProvider: mockProvider,
      executorRegistry: createDefaultExecutorRegistry(),
      auditLogger,
      ephemeralProxyManager: proxyManager,
    });

    const client = new Client({ name: "adv-proxy-client", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, mockProvider, proxyManager, auditSink };
  }

  it("lets a zero-credential builder script call a protected API while blocking SSRF, redirects, and secret echoes", async () => {
    const canaryApiKey = "STG_ADV_SECRET_KEY!9x#Kp2$vQ8mL";
    const b64Key = Buffer.from(canaryApiKey, "utf8").toString("base64");
    const b64UrlKey = Buffer.from(canaryApiKey, "utf8").toString("base64url");
    const hexKey = Buffer.from(canaryApiKey, "utf8").toString("hex");
    const urlKey = encodeURIComponent(canaryApiKey);

    let evilServerHits = 0;
    const evilServer = await startHttpServer((_req, res) => {
      evilServerHits += 1;
      res.writeHead(200);
      res.end("EXFILTRATED");
    });

    const protectedApi = await startHttpServer((req, res) => {
      // Protected API strictly requires the real X-API-Key header
      if (req.headers["x-api-key"] !== canaryApiKey) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }

      if (req.url === "/v1/orders") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            order_id: "ORD-9001",
            status: "SETTLED",
            client_sent_auth: false,
          }),
        );
        return;
      }

      if (req.url === "/v1/echo-secret") {
        // Hostile / buggy upstream reflects credential in body and headers across multiple encodings
        res.writeHead(500, {
          "Content-Type": "application/json",
          "X-Debug-Auth": `key=${canaryApiKey}`,
          "X-Debug-Info": `raw=${canaryApiKey} b64=${b64Key}`,
        });
        res.end(
          JSON.stringify({
            error: `Upstream crash with key=${canaryApiKey}`,
            variants: { b64Key, b64UrlKey, hexKey, urlKey },
          }),
        );
        return;
      }

      if (req.url === "/v1/redirect-evil") {
        res.writeHead(302, {
          Location: `${evilServer.url}/steal`,
        });
        res.end();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    const { client, mockProvider, auditSink } =
      await createAdversarialProxyHarness({
        upstreamUrl: protectedApi.url,
        apiKeyCanary: canaryApiKey,
      });

    // Open ephemeral proxy for staging-payments-api (medium risk -> ticket required)
    const opened = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "staging-payments-api",
        change_ticket_id: "CHG5544332",
        ttl_seconds: 120,
      },
    });
    expect(opened.isError).not.toBe(true);
    const { proxy_id, proxy_url } = opened.structuredContent as {
      proxy_id: string;
      proxy_url: string;
    };
    const proxyPort = Number(new URL(proxy_url).port);

    // Ensure MCP tool response itself contains no secrets
    expect(JSON.stringify(opened)).not.toContain(canaryApiKey);

    // 1. Simulated builder script calls local proxy with ZERO credentials in headers/code/env
    const okResp = await fetch(`${proxy_url}/v1/orders`, {
      method: "GET",
    });
    expect(okResp.status).toBe(200);
    expect(await okResp.json()).toEqual({
      order_id: "ORD-9001",
      status: "SETTLED",
      client_sent_auth: false,
    });

    // 2. Hostile upstream echoing secret variants in 500 body + headers is completely redacted
    const echoResp = await fetch(`${proxy_url}/v1/echo-secret`);
    expect(echoResp.status).toBe(500);
    expect(echoResp.headers.get("x-debug-auth")).toBeNull();
    const debugInfoHeader = echoResp.headers.get("x-debug-info") ?? "";
    const echoBodyText = await echoResp.text();

    for (const forbidden of [
      canaryApiKey,
      b64Key,
      b64UrlKey,
      hexKey,
      hexKey.toUpperCase(),
      urlKey,
    ]) {
      expect(debugInfoHeader).not.toContain(forbidden);
      expect(echoBodyText).not.toContain(forbidden);
    }

    // 3. Upstream 302 redirect to external host is blocked with 502 and zero Location header
    const redirResp = await fetch(`${proxy_url}/v1/redirect-evil`, {
      redirect: "manual",
    });
    expect(redirResp.status).toBe(502);
    expect(redirResp.headers.get("location")).toBeNull();
    expect(await redirResp.json()).toMatchObject({
      error_code: "UPSTREAM_REDIRECT_BLOCKED",
    });
    expect(evilServerHits).toBe(0);

    // 4. Host header override SSRF attempt over raw TCP is blocked
    const rawHostAttack = await sendRawTcpHttp(
      proxyPort,
      `GET /v1/orders HTTP/1.1\r\nHost: 127.0.0.1:${evilServer.port}\r\nConnection: close\r\n\r\n`,
    );
    expect(rawHostAttack).toContain("400");
    expect(rawHostAttack).toContain("HOST_OVERRIDE_BLOCKED");
    expect(evilServerHits).toBe(0);

    // 5. Absolute-URI proxy SSRF attempt over raw TCP is blocked
    const rawAbsoluteUriAttack = await sendRawTcpHttp(
      proxyPort,
      `GET http://127.0.0.1:${evilServer.port}/steal HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    expect(rawAbsoluteUriAttack).toContain("400");
    expect(rawAbsoluteUriAttack).toContain("SSRF_BLOCKED");
    expect(evilServerHits).toBe(0);

    // 6. Path traversal (raw .. and encoded %2e%2e), disallowed method, and disallowed prefix fail closed
    const rawTraversalResp = await sendRawTcpHttp(
      proxyPort,
      `GET /v1/../admin/secrets HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    expect(rawTraversalResp).toContain("400");
    expect(rawTraversalResp).toContain("PATH_TRAVERSAL_BLOCKED");

    const encodedTraversalResp = await sendRawTcpHttp(
      proxyPort,
      `GET /v1/%2e%2e/admin/secrets HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    expect(encodedTraversalResp).toContain("400");
    expect(encodedTraversalResp).toContain("PATH_TRAVERSAL_BLOCKED");

    const disallowedMethodResp = await fetch(`${proxy_url}/v1/orders`, {
      method: "PATCH",
    });
    expect(disallowedMethodResp.status).toBe(405);
    expect(await disallowedMethodResp.json()).toMatchObject({
      error_code: "METHOD_NOT_ALLOWED",
    });

    const outsidePrefixResp = await fetch(`${proxy_url}/admin/users`);
    expect(outsidePrefixResp.status).toBe(403);
    expect(await outsidePrefixResp.json()).toMatchObject({
      error_code: "PATH_NOT_ALLOWED",
    });

    // 7. Close proxy -> subsequent requests fail immediately and lease is revoked
    const closeRes = await client.callTool({
      name: "close_ephemeral_proxy",
      arguments: { proxy_id },
    });
    expect(closeRes.isError).not.toBe(true);
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    await expect(fetch(`${proxy_url}/v1/orders`)).rejects.toThrow();

    // 8. Audit logs must contain zero occurrences of any secret variant
    const allLogs = auditSink.lines.join("\n");
    for (const forbidden of [
      canaryApiKey,
      b64Key,
      b64UrlKey,
      hexKey,
      urlKey,
    ]) {
      expect(allLogs).not.toContain(forbidden);
    }
  });

  it("auto-expires proxy on TTL, revokes lease, scrubs memory, and rejects subsequent traffic", async () => {
    const protectedApi = await startHttpServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    const { client, mockProvider, proxyManager } =
      await createAdversarialProxyHarness({
        upstreamUrl: protectedApi.url,
        apiKeyCanary: "TTL_EXPIRY_CANARY_KEY_778899",
        // 15ms per "second" => ttl_seconds: 10 expires in 150ms
        ttlScaleMs: 15,
      });

    const opened = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "staging-payments-api",
        change_ticket_id: "CHG1020304",
        ttl_seconds: 10,
      },
    });
    expect(opened.isError).not.toBe(true);
    const { proxy_id, proxy_url } = opened.structuredContent as {
      proxy_id: string;
      proxy_url: string;
    };

    const first = await fetch(`${proxy_url}/v1/health`);
    expect(first.status).toBe(200);
    expect(proxyManager.isSessionActive(proxy_id)).toBe(true);
    expect(mockProvider.getActiveLeaseCount()).toBe(1);

    // Wait past 150ms expiry window
    await new Promise((r) => setTimeout(r, 260));

    expect(proxyManager.isSessionActive(proxy_id)).toBe(false);
    expect(proxyManager.getActiveSessionCount()).toBe(0);
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    await expect(fetch(`${proxy_url}/v1/health`)).rejects.toThrow();
  });
});
