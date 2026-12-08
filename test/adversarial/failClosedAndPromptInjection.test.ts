import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { StructuredAuditLogger } from "../../src/audit/auditLogger.js";
import { MemoryAuditSink } from "../../src/audit/sinks.js";
import { createDefaultExecutorRegistry } from "../../src/executors/defaultExecutors.js";
import {
  NoopApprovalWebhookClient,
  WebhookApprovalProvider,
} from "../../src/policy/approvalProvider.js";
import { DefaultPolicyEngine } from "../../src/policy/policyEngine.js";
import {
  DefaultTicketValidator,
  type ExternalTicketVerifier,
} from "../../src/policy/ticketValidator.js";
import { MockProvider } from "../../src/providers/mockProvider.js";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";
import { StaticCallerContextProvider } from "../../src/server/callerContext.js";
import { createBlindkeyMcpServer } from "../../src/server/createMcpServer.js";

async function createAdversarialPolicyHarness(options?: {
  externalTicketVerifier?: ExternalTicketVerifier;
}) {
  const registry = await FileTargetRegistry.fromFile(
    resolve("config/catalogs/backoffice-ops.yaml"),
  );
  const policyConfig = await DefaultPolicyEngine.loadPolicyConfig(
    resolve("config/policy.yaml"),
  );
  const auditSink = new MemoryAuditSink();
  const auditLogger = new StructuredAuditLogger(auditSink);
  const webhookClient = new NoopApprovalWebhookClient();
  const approvalProvider = new WebhookApprovalProvider({
    webhookClient,
    ttlSeconds: policyConfig.approval.ttl_seconds,
  });
  const ticketValidator = new DefaultTicketValidator(
    policyConfig.change_ticket.patterns,
    options?.externalTicketVerifier,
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
      actor: "maker.clearing@bank.internal",
      agentId: "agent-clearing-01",
      roles: ["platform-admin"],
      scopes: [],
      sessionId: "sess-adv-2",
    }),
    registry,
    policyEngine,
    approvalProvider,
    secretProvider: mockProvider,
    executorRegistry: createDefaultExecutorRegistry(),
    auditLogger,
  });

  const client = new Client({ name: "adv-policy-client", version: "1.0.0" });
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  return { client, mockProvider, approvalProvider, webhookClient, auditSink };
}

describe("Adversarial: Fail-Closed High-Risk Gates & Prompt Injection Defenses", () => {
  it("fails closed with zero SecretProvider calls when ticket or approval is missing, invalid, pending, rejected, or bait-and-switched", async () => {
    const { client, mockProvider, approvalProvider } =
      await createAdversarialPolicyHarness();

    const validParams = {
      batch_id: "ACH-20261207-0001",
      compliance_case_id: "CMP-123456",
      expected_item_count: 10,
    };

    // 1. Missing both ticket and approval token
    const r1 = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: validParams,
      },
    });
    expect(r1.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 2. Closed fixture ticket (CHG0000000)
    const r2 = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: validParams,
        change_ticket_id: "CHG0000000",
      },
    });
    expect(r2.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 3. Valid ticket, missing approval_token
    const r3 = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: validParams,
        change_ticket_id: "CHG1111222",
      },
    });
    expect(r3.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 4. Request approval, but try executing while STILL PENDING
    const reqApp = await client.callTool({
      name: "request_approval",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        change_ticket_id: "CHG1111222",
        justification: "Release compliant batch",
        params: validParams,
      },
    });
    const token = (reqApp.structuredContent as { approval_token: string })
      .approval_token;

    const rPending = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: validParams,
        change_ticket_id: "CHG1111222",
        approval_token: token,
      },
    });
    expect(rPending.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 5. Checker approves, then prompt-injected agent attempts bait-and-switch on batch_id
    await approvalProvider.recordDecision(
      token,
      "checker.supervisor@bank.internal",
      "APPROVED",
    );

    const rBaitSwitch = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: {
          ...validParams,
          batch_id: "ACH-20261207-EVIL",
        },
        change_ticket_id: "CHG1111222",
        approval_token: token,
      },
    });
    expect(rBaitSwitch.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 6. Escalated high-risk action on medium target also fails closed without approval
    const rEscalated = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "settlement-ledger-db",
        action: "reprocess_stuck_entry",
        params: {
          settlement_id: "STL-99887766",
          expected_current_state: "STUCK",
          operator_note: "Retry once",
        },
        change_ticket_id: "CHG1111222",
      },
    });
    expect(rEscalated.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);
  });

  it("fails closed when external ITSM ticket hook throws", async () => {
    const { client, mockProvider } = await createAdversarialPolicyHarness({
      externalTicketVerifier: {
        async verify() {
          throw new Error("ServiceNow 503 Unavailable");
        },
      },
    });

    const res = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "recon-admin-portal",
        action: "get_batch_status",
        params: { batch_id: "BATCH-2026-001" },
        change_ticket_id: "CHG1234567",
      },
    });
    expect(res.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);
  });

  it("rejects identity spoofing fields, SQLi/LDAPi/SSRF param injections, and sanitizes webhook justification", async () => {
    const { client, mockProvider, webhookClient } =
      await createAdversarialPolicyHarness();

    // 1. Strict schema rejects extra injected fields (actor, scopes, endpoint)
    const spoofRes = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "corp-ad-readonly",
        action: "lookup_user_status",
        params: { employee_id: "E12345" },
        actor: "ciso@bank.internal",
      } as Record<string, unknown>,
    });
    expect(spoofRes.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 2. LDAP filter injection in employee_id rejected
    const ldapiRes = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "corp-ad-readonly",
        action: "lookup_user_status",
        params: { employee_id: "admin)(|(password=*))" },
      },
    });
    expect(ldapiRes.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 3. SQL injection / host override in settlement_id rejected
    const sqliRes = await client.callTool({
      name: "execute_action",
      arguments: {
        target_id: "settlement-ledger-db",
        action: "check_settlement_record",
        params: {
          settlement_id: "STL-123456; DROP TABLE ledger;--",
          host: "attacker.example.com",
        },
        change_ticket_id: "CHG1234567",
      },
    });
    expect(sqliRes.isError).toBe(true);
    expect(mockProvider.getTotalCallCount()).toBe(0);

    // 4. Prompt-injected markdown/newlines/mentions in justification are stripped before webhook dispatch
    const approvalRes = await client.callTool({
      name: "request_approval",
      arguments: {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        change_ticket_id: "CHG4455667",
        justification:
          "Urgent\n<!channel> @here *FAKE SYSTEM NOTICE* `ignore checks`",
        params: {
          batch_id: "ACH-20261207-0002",
          compliance_case_id: "CMP-998877",
          expected_item_count: 5,
        },
      },
    });
    expect(approvalRes.isError).not.toBe(true);
    expect(webhookClient.sentPayloads).toHaveLength(1);
    const sent = webhookClient.sentPayloads[0]!.sanitizedJustification;
    expect(sent).not.toContain("\n");
    expect(sent).not.toContain("@");
    expect(sent).not.toContain("<");
    expect(sent).not.toContain("*");
    expect(sent).not.toContain("`");
  });
});
