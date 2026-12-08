import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { StructuredAuditLogger } from "../../src/audit/auditLogger.js";
import { MemoryAuditSink } from "../../src/audit/sinks.js";
import { createDefaultExecutorRegistry } from "../../src/executors/defaultExecutors.js";
import { WebhookApprovalProvider } from "../../src/policy/approvalProvider.js";
import { DefaultPolicyEngine } from "../../src/policy/policyEngine.js";
import { DefaultTicketValidator } from "../../src/policy/ticketValidator.js";
import { MockProvider } from "../../src/providers/mockProvider.js";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";
import { StaticCallerContextProvider } from "../../src/server/callerContext.js";
import { createBlindkeyMcpServer } from "../../src/server/createMcpServer.js";

async function createConnectedHarness(roles: string[]) {
  const registry = await FileTargetRegistry.fromFile(
    resolve("config/catalogs/backoffice-ops.yaml"),
  );
  const policyConfig = await DefaultPolicyEngine.loadPolicyConfig(
    resolve("config/policy.yaml"),
  );
  const auditSink = new MemoryAuditSink();
  const auditLogger = new StructuredAuditLogger(auditSink);
  const approvalProvider = new WebhookApprovalProvider({
    ttlSeconds: policyConfig.approval.ttl_seconds,
  });
  const ticketValidator = new DefaultTicketValidator(
    policyConfig.change_ticket.patterns,
  );
  const policyEngine = new DefaultPolicyEngine({
    config: policyConfig,
    registry,
    ticketValidator,
    approvalProvider,
  });
  const mockProvider = new MockProvider();

  const server = createBlindkeyMcpServer({
    callerContextProvider: new StaticCallerContextProvider({
      actor: "maker.ops@bank.internal",
      agentId: "test-agent-01",
      roles,
      scopes: [],
      sessionId: "sess-test-01",
    }),
    registry,
    policyEngine,
    approvalProvider,
    secretProvider: mockProvider,
    executorRegistry: createDefaultExecutorRegistry(),
    auditLogger,
  });

  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return { client, server, mockProvider, approvalProvider, auditSink };
}

describe("MCP Tool Surface Integration", () => {
  it("lists only authorized targets and executes low, medium, and high risk flows end-to-end", async () => {
    const { client, mockProvider, approvalProvider, auditSink } =
      await createConnectedHarness(["platform-admin"]);

    // 1. list_targets
    const listRes = await client.callTool({
      name: "list_targets",
      arguments: {},
    });
    expect(listRes.isError).not.toBe(true);
    const listPayload = listRes.structuredContent as {
      targets: Array<{ target_id: string; risk_tier: string }>;
    };
    expect(listPayload.targets.map((t) => t.target_id)).toEqual([
      "corp-ad-readonly",
      "recon-admin-portal",
      "settlement-ledger-db",
      "ach-clearing-gateway",
    ]);

    // 2. Low risk action
    const lowRes = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "corp-ad-readonly",
        action: "lookup_user_status",
        params: { employee_id: "E99102" },
      },
    });
    expect(lowRes.isError).not.toBe(true);
    expect(mockProvider.getCallCount("corp-ad-readonly")).toBe(1);
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    // 3. Medium risk action without ticket -> denied before secret lookup
    const medDenied = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "recon-admin-portal",
        action: "get_batch_status",
        params: { batch_id: "BATCH-2026-881" },
      },
    });
    expect(medDenied.isError).toBe(true);
    expect(mockProvider.getCallCount("recon-admin-portal")).toBe(0);

    // 4. Medium risk action with ticket -> allowed & lease revoked
    const medAllowed = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "recon-admin-portal",
        action: "get_batch_status",
        params: { batch_id: "BATCH-2026-881" },
        change_ticket_id: "CHG1234567",
      },
    });
    expect(medAllowed.isError).not.toBe(true);
    expect(mockProvider.getCallCount("recon-admin-portal")).toBe(1);
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    // 5. High risk action: request_approval -> checker signs off -> execute_action
    const releaseParams = {
      batch_id: "ACH-20261207-991A",
      compliance_case_id: "CMP-445566",
      expected_item_count: 14,
    };

    const reqApp = await client.callTool({
      name: "request_approval",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        change_ticket_id: "CHG2233445",
        justification: "Compliance cleared batch for evening ACH window",
        params: releaseParams,
      },
    });
    expect(reqApp.isError).not.toBe(true);
    const appPayload = reqApp.structuredContent as {
      approval_token: string;
      status: string;
    };
    expect(appPayload.status).toBe("PENDING");

    // Checker approves out-of-band
    await approvalProvider.recordDecision(
      appPayload.approval_token,
      "checker.lead@bank.internal",
      "APPROVED",
    );

    const highRes = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: releaseParams,
        change_ticket_id: "CHG2233445",
        approval_token: appPayload.approval_token,
      },
    });
    expect(highRes.isError).not.toBe(true);
    expect((highRes.structuredContent as { status: string }).status).toBe(
      "SUCCESS",
    );
    expect(mockProvider.getCallCount("ach-clearing-gateway")).toBe(1);
    expect(mockProvider.getActiveLeaseCount()).toBe(0);

    // Audit sink recorded all 6 operations with zero secret leakage
    expect(auditSink.lines).toHaveLength(6);
    const serializedAll = auditSink.lines.join("\n");
    expect(serializedAll).not.toContain("CANARY_");
  });
});
