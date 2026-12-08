import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { VaultProvider } from "../../src/providers/vaultProvider.js";
import type { TargetSecretResolver } from "../../src/providers/secretProvider.js";
import { SecretProviderError } from "../../src/security/errorSanitizer.js";

const RESOLVER: TargetSecretResolver = {
  getSecretRef(targetId) {
    if (targetId === "corp-ad-readonly") {
      return {
        engine: "kv-v2",
        mount: "secret",
        path: "backoffice/ad/readonly-bind",
        expectedFields: ["bind_dn", "bind_password"],
      };
    }
    if (targetId === "settlement-ledger-db") {
      return {
        engine: "database",
        mount: "database",
        path: "creds/backoffice-ledger-ops",
        expectedFields: ["username", "password"],
        ttlSeconds: 120,
      };
    }
    return undefined;
  },
};

describe("VaultProvider", () => {
  const servers: Array<ReturnType<typeof createServer>> = [];

  afterEach(async () => {
    await Promise.all(
      servers.map(
        (srv) =>
          new Promise<void>((resolve) => {
            srv.close(() => resolve());
          }),
      ),
    );
    servers.length = 0;
  });

  async function startStubVault(
    handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
  ): Promise<string> {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk.toString();
      });
      req.on("end", () => handler(req, body, res));
    });
    servers.push(server);
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}`;
  }

  it("enforces HTTPS by default", () => {
    expect(
      () =>
        new VaultProvider({
          address: "http://vault.internal:8200",
          auth: { method: "token", token: "hvs.testtoken1234567890" },
          targetResolver: RESOLVER,
        }),
    ).toThrow(SecretProviderError);
  });

  it("fetches KV v2 secrets and dynamic DB leases, sends namespace header, and revokes leases", async () => {
    const requests: Array<{
      method: string | undefined;
      url: string | undefined;
      headers: IncomingMessage["headers"];
      body: string;
    }> = [];

    const addr = await startStubVault((req, body, res) => {
      requests.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body,
      });

      if (req.url === "/v1/auth/approle/login" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            auth: { client_token: "hvs.approle_session_token_999999", lease_duration: 300 },
          }),
        );
        return;
      }

      if (
        req.url === "/v1/secret/data/backoffice/ad/readonly-bind" &&
        req.method === "GET"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              data: {
                bind_dn: "cn=svc-ro,dc=corp,dc=internal",
                bind_password: "VAULT_KV_CANARY_PASSWORD_123",
              },
            },
          }),
        );
        return;
      }

      if (
        req.url === "/v1/database/creds/backoffice-ledger-ops" &&
        req.method === "GET"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            lease_id: "database/creds/backoffice-ledger-ops/lease-xyz",
            lease_duration: 90,
            renewable: true,
            data: {
              username: "v-approle-ledger-abc",
              password: "VAULT_DYN_CANARY_PASSWORD_456",
            },
          }),
        );
        return;
      }

      if (req.url === "/v1/sys/leases/revoke" && req.method === "PUT") {
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.url === "/v1/sys/health" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ initialized: true, sealed: false }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    const provider = new VaultProvider({
      address: addr,
      namespace: "finops-prod",
      allowInsecureHttp: true,
      auth: {
        method: "approle",
        roleId: "role-123",
        secretId: "secret-456",
      },
      targetResolver: RESOLVER,
    });

    const health = await provider.healthCheck();
    expect(health).toEqual({ healthy: true, backend: "vault" });

    // KV v2
    const kvLease = await provider.getCredential("corp-ad-readonly");
    expect(kvLease.leaseId).toBe("kv2:secret/backoffice/ad/readonly-bind");
    await kvLease.secret.withSecretBytes((s) => {
      expect(Buffer.from(s.bind_password!).toString("utf8")).toBe(
        "VAULT_KV_CANARY_PASSWORD_123",
      );
    });
    await provider.revokeLease(kvLease.leaseId);
    kvLease.secret.scrub();

    // Dynamic DB
    const dbLease = await provider.getCredential("settlement-ledger-db");
    expect(dbLease.leaseId).toBe(
      "database/creds/backoffice-ledger-ops/lease-xyz",
    );
    expect(dbLease.ttlSeconds).toBe(90);
    expect(dbLease.renewable).toBe(true);
    await provider.revokeLease(dbLease.leaseId);
    dbLease.secret.scrub();

    const revokeReq = requests.find((r) => r.url === "/v1/sys/leases/revoke");
    expect(revokeReq).toBeDefined();
    expect(JSON.parse(revokeReq!.body)).toEqual({
      lease_id: "database/creds/backoffice-ledger-ops/lease-xyz",
    });
    expect(revokeReq!.headers["x-vault-namespace"]).toBe("finops-prod");
    expect(revokeReq!.headers["x-vault-token"]).toBe(
      "hvs.approle_session_token_999999",
    );

    provider.scrubAuthCache();
  });

  it("sanitizes Vault 403/500 errors and never leaks auth tokens or Vault response bodies", async () => {
    const secretToken = "hvs.SUPER_SECRET_VAULT_ROOT_TOKEN_DO_NOT_LEAK";
    const addr = await startStubVault((_req, _body, res) => {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          errors: [
            `permission denied for token ${secretToken} on path secret/backoffice`,
          ],
        }),
      );
    });

    const provider = new VaultProvider({
      address: addr,
      allowInsecureHttp: true,
      auth: { method: "token", token: secretToken },
      targetResolver: RESOLVER,
    });

    let caught: unknown;
    try {
      await provider.getCredential("corp-ad-readonly");
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(SecretProviderError);
    const errText = JSON.stringify({
      message: (caught as Error).message,
      stack: (caught as Error).stack,
    });
    expect(errText).not.toContain(secretToken);
    expect(errText).not.toContain("permission denied for token");
  });
});
