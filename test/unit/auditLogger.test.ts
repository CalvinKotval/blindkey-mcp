import { describe, expect, it } from "vitest";
import { StructuredAuditLogger } from "../../src/audit/auditLogger.js";
import { MemoryAuditSink, type AuditSink } from "../../src/audit/sinks.js";
import { AuditWriteError } from "../../src/security/errorSanitizer.js";
import { Redactor } from "../../src/security/redactor.js";
import { SecretBoxImpl } from "../../src/security/secretBox.js";

describe("AuditLogger & RedactionFilter", () => {
  it("records SIEM-ready NDJSON fields and strips both pattern and dynamic secrets", async () => {
    const sink = new MemoryAuditSink();
    const logger = new StructuredAuditLogger(sink);
    const scopedRedactor = new Redactor();

    const randomPassword = "zQ!8vL#2mP9kX$4nR";
    const box = new SecretBoxImpl({ password: randomPassword });
    box.registerForRedaction((bytes) => scopedRedactor.registerSecretBytes(bytes));

    await logger.record(
      {
        correlation_id: "corr-123",
        actor: "ops.alice@bank.internal",
        agent_id: "agent-01",
        target_id: "settlement-ledger-db",
        action: "check_settlement_record",
        risk_tier: "medium",
        change_ticket_id: "CHG1234567",
        policy_decision: "ALLOW",
        result_status: "SUCCESS",
        lease_id: "database/creds/backoffice-ledger-ops/abc",
        duration_ms: 42,
        metadata: {
          password: "should-redact-by-key",
          box_ref: box,
          dsn_leak: "postgres://user:secretpass@db.internal:5432/ledger",
          vault_tok: "hvs.CAESIJ_fake_vault_token_1234567890",
          raw_leak: `upstream failed with ${randomPassword}`,
          b64_leak: Buffer.from(randomPassword, "utf8").toString("base64"),
        },
      },
      scopedRedactor,
    );

    expect(sink.lines).toHaveLength(1);
    const line = sink.lines[0]!;
    expect(line).not.toContain(randomPassword);
    expect(line).not.toContain(
      Buffer.from(randomPassword, "utf8").toString("base64"),
    );
    expect(line).not.toContain("secretpass");
    expect(line).not.toContain("hvs.CAESIJ");
    expect(line).not.toContain("should-redact-by-key");

    const parsed = JSON.parse(line);
    expect(parsed).toMatchObject({
      correlation_id: "corr-123",
      actor: "ops.alice@bank.internal",
      agent_id: "agent-01",
      target_id: "settlement-ledger-db",
      action: "check_settlement_record",
      change_ticket_id: "CHG1234567",
      policy_decision: "ALLOW",
      result_status: "SUCCESS",
    });
    expect(typeof parsed.timestamp).toBe("string");
    expect(typeof parsed.event_id).toBe("string");
  });

  it("fails closed with AuditWriteError when the SIEM sink throws", async () => {
    const failingSink: AuditSink = {
      async write() {
        throw new Error("Disk full");
      },
    };
    const logger = new StructuredAuditLogger(failingSink);

    await expect(
      logger.record({
        correlation_id: "corr-fail",
        actor: "ops.alice@bank.internal",
        agent_id: "agent-01",
        target_id: "corp-ad-readonly",
        action: "lookup_user_status",
        change_ticket_id: null,
        policy_decision: "ALLOW",
        result_status: "SUCCESS",
      }),
    ).rejects.toThrow(AuditWriteError);
  });
});
