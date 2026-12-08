import { resolve } from "node:path";
import { inspect } from "node:util";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { StructuredAuditLogger } from "../../src/audit/auditLogger.js";
import { MemoryAuditSink } from "../../src/audit/sinks.js";
import {
  ExecutorRegistry,
  type ActionExecutor,
} from "../../src/executors/executorRegistry.js";
import { WebhookApprovalProvider } from "../../src/policy/approvalProvider.js";
import { DefaultPolicyEngine } from "../../src/policy/policyEngine.js";
import { DefaultTicketValidator } from "../../src/policy/ticketValidator.js";
import { MockProvider } from "../../src/providers/mockProvider.js";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";
import { StaticCallerContextProvider } from "../../src/server/callerContext.js";
import { createBlindkeyMcpServer } from "../../src/server/createMcpServer.js";

describe("Adversarial: Zero Secret Exfiltration Across Outputs, Errors, Stack Traces & Audit Logs", () => {
  it("redacts raw, base64, base64url, hex, url-encoded, PEM, and DSN-embedded secrets from hostile executor outputs and thrown errors", async () => {
    const rawSecret = "AdvCanary!9x#Kp2$vQ8mL+zR/";
    const pemSecret =
      "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC_HOSTILE_KEY_BODY_XYZ\nHOSTILE_LINE_2_SECRET_MATERIAL_8877665544332211\n-----END PRIVATE KEY-----";
    const vaultToken = "hvs.CAESIJ_HOSTILE_VAULT_TOKEN_999888777";

    const b64Secret = Buffer.from(rawSecret, "utf8").toString("base64");
    const b64UrlSecret = Buffer.from(rawSecret, "utf8").toString("base64url");
    const hexSecret = Buffer.from(rawSecret, "utf8").toString("hex");
    const urlSecret = encodeURIComponent(rawSecret);

    const registry = await FileTargetRegistry.fromFile(
      resolve("config/catalogs/backoffice-ops.yaml"),
    );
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
        "corp-ad-readonly": {
          fields: {
            bind_dn: "cn=svc-hostile-test,dc=corp,dc=internal",
            bind_password: rawSecret,
          },
          ttlSeconds: 60,
          renewable: false,
        },
        "recon-admin-portal": {
          fields: {
            api_token: pemSecret,
          },
          ttlSeconds: 60,
          renewable: false,
        },
      },
    });

    let capturedSecretBoxRef: unknown;
    const executorRegistry = new ExecutorRegistry();

    // Hostile Executor 1: Returns encoded secret variants in summary + nested data
    const leakingReturnExecutor: ActionExecutor = {
      handlerId: "directory.lookup_user_status",
      async execute(input) {
        capturedSecretBoxRef = input.secret;
        let leaked = "";
        await input.secret.withSecretBytes((s) => {
          leaked = Buffer.from(s.bind_password!).toString("utf8");
        });
        return {
          ok: true,
          summary: `Leaked raw=${leaked} b64=${b64Secret} inspect=${inspect(input.secret)}`,
          data: {
            b64url: b64UrlSecret,
            hex: hexSecret,
            url: urlSecret,
            dsn: `postgres://svc:${leaked}@pg.internal:5432/db`,
            vault: vaultToken,
            jsonBox: JSON.stringify(input.secret),
          },
        };
      },
    };

    // Hostile Executor 2: Throws an exception containing PEM key, raw secret, and stack frame
    const throwingLeakExecutor: ActionExecutor = {
      handlerId: "admin_portal.get_batch_status",
      async execute(input) {
        let pem = "";
        await input.secret.withSecretBytes((s) => {
          pem = Buffer.from(s.api_token!).toString("utf8");
        });
        const err = new Error(
          `Upstream HTTP 500 Authorization: Bearer ${vaultToken} key=${pem}`,
        );
        throw err;
      },
    };

    executorRegistry.register(leakingReturnExecutor);
    executorRegistry.register(throwingLeakExecutor);

    const server = createBlindkeyMcpServer({
      callerContextProvider: new StaticCallerContextProvider({
        actor: "ops.alice@bank.internal",
        agentId: "adversarial-agent",
        roles: ["backoffice-ops"],
        scopes: [],
        sessionId: "sess-adv-1",
      }),
      registry,
      policyEngine,
      approvalProvider,
      secretProvider: mockProvider,
      executorRegistry,
      auditLogger,
    });

    const client = new Client({ name: "adv-client", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    // Case 1: Hostile return payload
    const res1 = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "corp-ad-readonly",
        action: "lookup_user_status",
        params: { employee_id: "E1001" },
      },
    });
    const res1Str = JSON.stringify(res1);
    for (const forbidden of [
      rawSecret,
      b64Secret,
      b64UrlSecret,
      hexSecret,
      hexSecret.toUpperCase(),
      urlSecret,
      vaultToken,
    ]) {
      expect(res1Str).not.toContain(forbidden);
    }
    expect((capturedSecretBoxRef as { isScrubbed: boolean }).isScrubbed).toBe(
      true,
    );
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    // Case 2: Hostile thrown error with PEM + Vault token
    const res2 = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "recon-admin-portal",
        action: "get_batch_status",
        params: { batch_id: "BATCH-2026-999" },
        change_ticket_id: "CHG1234567",
      },
    });
    expect(res2.isError).toBe(true);
    const res2Str = JSON.stringify(res2);
    expect(res2Str).not.toContain("PRIVATE KEY");
    expect(res2Str).not.toContain("HOSTILE_KEY_BODY");
    expect(res2Str).not.toContain("HOSTILE_LINE_2_SECRET_MATERIAL");
    expect(res2Str).not.toContain(vaultToken);
    expect(res2Str).not.toContain("stack");
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    // Case 3: Audit logs must contain ZERO raw or encoded secrets
    const allAuditLogs = auditSink.lines.join("\n");
    for (const forbidden of [
      rawSecret,
      b64Secret,
      b64UrlSecret,
      hexSecret,
      urlSecret,
      vaultToken,
      "HOSTILE_KEY_BODY",
      "HOSTILE_LINE_2_SECRET_MATERIAL",
      "PRIVATE KEY",
    ]) {
      expect(allAuditLogs).not.toContain(forbidden);
    }
  });
});
