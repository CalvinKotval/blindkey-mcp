import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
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

describe("Unit: Ephemeral Proxy Lifecycle & Dual-Catalog MCP Tools", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  async function startLoopbackUpstream(
    handler: (req: IncomingMessage, res: ServerResponse) => void,
  ): Promise<string> {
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
    return `http://127.0.0.1:${addr.port}`;
  }

  async function createHarness(options?: {
    actor?: string;
    roles?: string[];
    upstreamOverrides?: Map<string, string>;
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
    const approvalProvider = new WebhookApprovalProvider({
      ttlSeconds: policyConfig.approval.ttl_seconds,
    });
    const policyEngine = new DefaultPolicyEngine({
      config: policyConfig,
      registry,
      ticketValidator: new DefaultTicketValidator(
        policyConfig.change_ticket.patterns,
      ),
      approvalProvider,
    });
    const mockProvider = new MockProvider();
    const proxyManager = new EphemeralProxyManager({
      secretProvider: mockProvider,
      auditLogger,
      allowInsecureLoopbackUpstream: Boolean(options?.upstreamOverrides),
      upstreamOverrides: options?.upstreamOverrides,
    });

    cleanups.push(() => proxyManager.closeAll("SERVER_SHUTDOWN"));

    const server = createBlindkeyMcpServer({
      callerContextProvider: new StaticCallerContextProvider({
        actor: options?.actor ?? "builder.alice@bank.internal",
        agentId: "builder-agent-01",
        roles: options?.roles ?? ["builder-platform"],
        scopes: [],
        sessionId: "sess-proxy-unit",
      }),
      registry,
      policyEngine,
      approvalProvider,
      secretProvider: mockProvider,
      executorRegistry: createDefaultExecutorRegistry(),
      auditLogger,
      ephemeralProxyManager: proxyManager,
    });

    const client = new Client({ name: "proxy-unit-client", version: "1.0.0" });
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

    return {
      client,
      mockProvider,
      approvalProvider,
      proxyManager,
      auditSink,
    };
  }

  it("opens, routes, and closes low-risk and medium-risk builder proxies and executes builder actions", async () => {
    const artifactoryUpstream = await startLoopbackUpstream((req, res) => {
      expect(req.headers.authorization).toBe(
        "Bearer CANARY_ARTIFACTORY_NPM_TOKEN_5mW9qZ2xK7vP",
      );
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ name: "@bank/payments-sdk", latest: "2.4.1" }));
    });

    const { client, mockProvider, proxyManager, auditSink } =
      await createHarness({
        roles: ["builder-dev"],
        upstreamOverrides: new Map([
          ["artifactory-npm-registry", artifactoryUpstream],
        ]),
      });

    // 1. list_targets reports proxy_supported flags cleanly
    const listed = await client.callTool({
      name: "list_targets",
      arguments: {},
    });
    const targets = (
      listed.structuredContent as {
        targets: Array<{ target_id: string; proxy_supported: boolean }>;
      }
    ).targets;
    expect(targets).toEqual([
      expect.objectContaining({
        target_id: "artifactory-npm-registry",
        proxy_supported: true,
      }),
      expect.objectContaining({
        target_id: "staging-payments-api",
        proxy_supported: true,
      }),
      expect.objectContaining({
        target_id: "staging-ledger-db",
        proxy_supported: false,
      }),
    ]);

    // 2. Non-proxy target rejects open_ephemeral_proxy before touching SecretProvider
    const nonProxy = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "staging-ledger-db",
        change_ticket_id: "CHG1234567",
      },
    });
    expect(nonProxy.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 3. Low-risk proxy opens without ticket, injects Bearer auth on wire, and closes cleanly
    const opened = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "artifactory-npm-registry",
        ttl_seconds: 60,
      },
    });
    expect(opened.isError).not.toBe(true);
    const openData = opened.structuredContent as {
      proxy_id: string;
      proxy_url: string;
    };
    expect(openData.proxy_url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    expect(mockProvider.getActiveLeaseCount()).toBe(1);

    const pkgRes = await fetch(
      `${openData.proxy_url}/artifactory/api/npm/@bank/payments-sdk`,
    );
    expect(pkgRes.status).toBe(200);
    expect(await pkgRes.json()).toEqual({
      name: "@bank/payments-sdk",
      latest: "2.4.1",
    });

    const closed = await client.callTool({
      name: "close_ephemeral_proxy",
      arguments: { proxy_id: openData.proxy_id },
    });
    expect(closed.isError).not.toBe(true);
    expect(closed.structuredContent).toEqual({
      proxy_id: openData.proxy_id,
      status: "CLOSED",
      target_id: "artifactory-npm-registry",
      request_count: 1,
      blocked_request_count: 0,
    });
    expect(mockProvider.getActiveLeaseCount()).toBe(0);
    expect(proxyManager.getActiveSessionCount()).toBe(0);

    // 4. Execute SDLC builder action directly
    const builderAction = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "artifactory-npm-registry",
        action: "verify_package_provenance",
        params: { package_name: "@bank/payments-sdk", version: "2.4.1" },
      },
    });
    expect(builderAction.isError).not.toBe(true);
    expect(auditSink.lines.join("\n")).not.toContain("CANARY_");
  });

  it("enforces high-risk maker-checker approval with ttl binding on open_ephemeral_proxy and caller ownership on close", async () => {
    const { client, mockProvider, approvalProvider, proxyManager } =
      await createHarness({
        actor: "platform.maker@bank.internal",
        roles: ["builder-platform"],
      });

    // 1. High-risk target without approval fails closed before SecretProvider
    const denied = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "k8s-app-onboarding",
        ttl_seconds: 60,
        change_ticket_id: "CHG7778889",
      },
    });
    expect(denied.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 2. Request approval for open_ephemeral_proxy with ttl_seconds: 60
    const reqApp = await client.callTool({
      name: "request_approval",
      arguments: {
        target_id: "k8s-app-onboarding",
        action: "open_ephemeral_proxy",
        change_ticket_id: "CHG7778889",
        justification: "Run onboarding validation script against platform control plane",
        params: { ttl_seconds: 60 },
      },
    });
    expect(reqApp.isError).not.toBe(true);
    const token = (reqApp.structuredContent as { approval_token: string })
      .approval_token;

    await approvalProvider.recordDecision(
      token,
      "platform.checker@bank.internal",
      "APPROVED",
    );

    // Bait-and-switch TTL (180 instead of approved 60) fails closed
    const mismatchedTtl = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "k8s-app-onboarding",
        ttl_seconds: 180,
        change_ticket_id: "CHG7778889",
        approval_token: token,
      },
    });
    expect(mismatchedTtl.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // Exact approved TTL succeeds
    const opened = await client.callTool({
      name: "open_ephemeral_proxy",
      arguments: {
        target_id: "k8s-app-onboarding",
        ttl_seconds: 60,
        change_ticket_id: "CHG7778889",
        approval_token: token,
      },
    });
    expect(opened.isError).not.toBe(true);
    const proxyId = (opened.structuredContent as { proxy_id: string }).proxy_id;

    // Different caller cannot close someone else's session
    await expect(
      proxyManager.closeSession(proxyId, "EXPLICIT_CLOSE", {
        actor: "other.user@bank.internal",
        agentId: "other-agent",
        roles: ["builder-platform"],
        scopes: [],
        sessionId: "other-sess",
      }),
    ).rejects.toThrow(/not authorized to close/i);
  });
});
