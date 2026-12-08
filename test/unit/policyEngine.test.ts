import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { WebhookApprovalProvider } from "../../src/policy/approvalProvider.js";
import { DefaultPolicyEngine } from "../../src/policy/policyEngine.js";
import { DefaultTicketValidator } from "../../src/policy/ticketValidator.js";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";
import { computeParamsDigest } from "../../src/security/canonicalJson.js";
import type { CallerContext } from "../../src/server/callerContext.js";

async function setupPolicy() {
  const registry = await FileTargetRegistry.fromFile(
    resolve("config/catalogs/backoffice-ops.yaml"),
  );
  const config = await DefaultPolicyEngine.loadPolicyConfig(
    resolve("config/policy.yaml"),
  );
  let clock = 1_700_000_000_000;
  const approvalProvider = new WebhookApprovalProvider({
    ttlSeconds: config.approval.ttl_seconds,
    nowFn: () => clock,
  });
  const ticketValidator = new DefaultTicketValidator(
    config.change_ticket.patterns,
  );
  const engine = new DefaultPolicyEngine({
    config,
    registry,
    ticketValidator,
    approvalProvider,
  });
  return {
    engine,
    approvalProvider,
    advanceClock: (ms: number) => {
      clock += ms;
    },
  };
}

const OPS_CALLER: CallerContext = {
  actor: "ops.alice@bank.internal",
  agentId: "agent-ops-1",
  roles: ["backoffice-ops"],
  scopes: [],
  sessionId: "sess-1",
};

const CLEARING_CALLER: CallerContext = {
  actor: "clearing.bob@bank.internal",
  agentId: "agent-clr-1",
  roles: ["clearing-operator"],
  scopes: [],
  sessionId: "sess-2",
};

describe("PolicyEngine", () => {
  it("allows low-risk actions without ticket or approval", async () => {
    const { engine } = await setupPolicy();
    const decision = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "corp-ad-readonly",
      action: "lookup_user_status",
      params: { employee_id: "E12345" },
    });
    expect(decision.allowed).toBe(true);
    if (decision.allowed) {
      expect(decision.effectiveRiskTier).toBe("low");
    }
  });

  it("enforces change ticket on medium-risk targets", async () => {
    const { engine } = await setupPolicy();

    const denied = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "recon-admin-portal",
      action: "get_batch_status",
      params: { batch_id: "BATCH-2026-001" },
    });
    expect(denied.allowed).toBe(false);
    if (!denied.allowed) {
      expect(denied.reasonCode).toBe("MISSING_CHANGE_TICKET");
    }

    const allowed = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "recon-admin-portal",
      action: "get_batch_status",
      params: { batch_id: "BATCH-2026-001" },
      changeTicketId: "CHG1234567",
    });
    expect(allowed.allowed).toBe(true);
  });

  it("escalates action risk_override to high and enforces dual-control + SoD + single-use", async () => {
    const { engine, approvalProvider } = await setupPolicy();
    const params = {
      settlement_id: "STL-100200300",
      expected_current_state: "STUCK",
      operator_note: "Reprocess after feed recovery",
    };

    // Missing approval token fails closed
    const missingToken = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "settlement-ledger-db",
      action: "reprocess_stuck_entry",
      params,
      changeTicketId: "CHG7654321",
    });
    expect(missingToken.allowed).toBe(false);
    if (!missingToken.allowed) {
      expect(missingToken.effectiveRiskTier).toBe("high");
      expect(missingToken.reasonCode).toBe("MISSING_APPROVAL_TOKEN");
    }

    // Request approval & attempt SoD self-approval
    const record = await approvalProvider.requestApproval({
      caller: OPS_CALLER,
      targetId: "settlement-ledger-db",
      action: "reprocess_stuck_entry",
      riskTier: "high",
      changeTicketId: "CHG7654321",
      justification: "Confirmed stuck in feed replay",
      paramsDigest: computeParamsDigest(params),
    });

    await expect(
      approvalProvider.recordDecision(
        record.approvalToken,
        OPS_CALLER.actor,
        "APPROVED",
      ),
    ).rejects.toThrow(/Segregation of duties/i);

    // Checker approves
    await approvalProvider.recordDecision(
      record.approvalToken,
      "lead.charlie@bank.internal",
      "APPROVED",
    );

    // First evaluate succeeds and consumes token
    const first = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "settlement-ledger-db",
      action: "reprocess_stuck_entry",
      params,
      changeTicketId: "CHG7654321",
      approvalToken: record.approvalToken,
    });
    expect(first.allowed).toBe(true);
    if (first.allowed) {
      expect(first.approvedBy).toBe("lead.charlie@bank.internal");
    }

    // Replay of same consumed token fails
    const replay = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "settlement-ledger-db",
      action: "reprocess_stuck_entry",
      params,
      changeTicketId: "CHG7654321",
      approvalToken: record.approvalToken,
    });
    expect(replay.allowed).toBe(false);
    if (!replay.allowed) {
      expect(replay.reasonCode).toBe("APPROVAL_INVALID_OR_PENDING");
    }
  });

  it("rejects expired approval tokens and insufficient scopes", async () => {
    const { engine, approvalProvider, advanceClock } = await setupPolicy();
    const params = { rail: "ACH" };

    // OPS_CALLER lacks clearing scope
    const scopeDenied = await engine.evaluate({
      caller: OPS_CALLER,
      targetId: "ach-clearing-gateway",
      action: "get_gateway_health",
      params,
      changeTicketId: "CHG1112223",
    });
    expect(scopeDenied.allowed).toBe(false);
    if (!scopeDenied.allowed) {
      expect(scopeDenied.reasonCode).toBe("INSUFFICIENT_SCOPE");
    }

    const record = await approvalProvider.requestApproval({
      caller: CLEARING_CALLER,
      targetId: "ach-clearing-gateway",
      action: "get_gateway_health",
      riskTier: "high",
      changeTicketId: "CHG1112223",
      justification: "Check clearing window",
      paramsDigest: computeParamsDigest(params),
    });
    await approvalProvider.recordDecision(
      record.approvalToken,
      "checker.dana@bank.internal",
      "APPROVED",
    );

    // Advance past 900s TTL
    advanceClock(901_000);

    const expired = await engine.evaluate({
      caller: CLEARING_CALLER,
      targetId: "ach-clearing-gateway",
      action: "get_gateway_health",
      params,
      changeTicketId: "CHG1112223",
      approvalToken: record.approvalToken,
    });
    expect(expired.allowed).toBe(false);
    if (!expired.allowed) {
      expect(expired.reasonCode).toBe("APPROVAL_INVALID_OR_PENDING");
    }
  });
});
