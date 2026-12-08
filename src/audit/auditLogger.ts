import { randomUUID } from "node:crypto";
import type { RiskTier } from "../registry/schema.js";
import { AuditWriteError } from "../security/errorSanitizer.js";
import { Redactor, type RedactionFilter } from "../security/redactor.js";
import type { AuditSink } from "./sinks.js";

export type PolicyOutcome = "ALLOW" | "DENY" | "ERROR";
export type ResultStatus = "SUCCESS" | "FAILED" | "DENIED" | "PENDING_APPROVAL";

export interface AuditEventInput {
  readonly event_id?: string;
  readonly timestamp?: string;
  readonly correlation_id: string;
  readonly actor: string;
  readonly agent_id: string;
  readonly target_id: string;
  readonly action: string;
  readonly risk_tier?: RiskTier;
  readonly change_ticket_id: string | null;
  readonly policy_decision: PolicyOutcome;
  readonly deny_reason_code?: string;
  readonly result_status: ResultStatus;
  readonly approved_by?: string | null;
  readonly lease_id?: string | null;
  readonly duration_ms?: number;
  readonly metadata?: Record<string, unknown>;
}

export interface AuditEvent {
  readonly event_id: string;
  readonly timestamp: string;
  readonly correlation_id: string;
  readonly actor: string;
  readonly agent_id: string;
  readonly target_id: string;
  readonly action: string;
  readonly risk_tier?: RiskTier;
  readonly change_ticket_id: string | null;
  readonly policy_decision: PolicyOutcome;
  readonly deny_reason_code?: string;
  readonly result_status: ResultStatus;
  readonly approved_by?: string | null;
  readonly lease_id?: string | null;
  readonly duration_ms?: number;
  readonly metadata?: Record<string, unknown>;
}

export interface AuditLogger {
  /** Fail-closed: throws AuditWriteError if the SIEM sink cannot persist the record. */
  record(event: AuditEventInput, scopedRedactor?: RedactionFilter): Promise<void>;
}

export class StructuredAuditLogger implements AuditLogger {
  readonly #sink: AuditSink;
  readonly #defaultRedactor: Redactor;

  constructor(sink: AuditSink, defaultRedactor = new Redactor()) {
    this.#sink = sink;
    this.#defaultRedactor = defaultRedactor;
  }

  async record(
    input: AuditEventInput,
    scopedRedactor?: RedactionFilter,
  ): Promise<void> {
    const redactor = scopedRedactor ?? this.#defaultRedactor;

    const fullEvent: AuditEvent = {
      event_id: input.event_id ?? randomUUID(),
      timestamp: input.timestamp ?? new Date().toISOString(),
      correlation_id: input.correlation_id,
      actor: input.actor,
      agent_id: input.agent_id,
      target_id: input.target_id,
      action: input.action,
      risk_tier: input.risk_tier,
      change_ticket_id: input.change_ticket_id,
      policy_decision: input.policy_decision,
      deny_reason_code: input.deny_reason_code,
      result_status: input.result_status,
      approved_by: input.approved_by,
      lease_id: input.lease_id,
      duration_ms: input.duration_ms,
      metadata: input.metadata,
    };

    // Double-pass redaction: deep-redact structured fields, then sweep serialized JSON string
    const redactedEvent = redactor.redactValue(fullEvent);
    const serialized = JSON.stringify(redactedEvent);
    const finalLine = redactor.redactString(serialized);

    try {
      await this.#sink.write(finalLine);
    } catch {
      throw new AuditWriteError();
    }
  }
}
