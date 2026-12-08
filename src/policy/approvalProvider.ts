import { randomUUID } from "node:crypto";
import type { RiskTier } from "../registry/schema.js";
import type { TargetId } from "../registry/targetRegistry.js";
import type { CallerContext } from "../server/callerContext.js";

export type ApprovalStatus =
  | "PENDING"
  | "APPROVED"
  | "REJECTED"
  | "EXPIRED"
  | "CONSUMED";

export interface ApprovalRecord {
  readonly approvalToken: string;
  readonly status: ApprovalStatus;
  readonly targetId: TargetId;
  readonly action: string;
  readonly changeTicketId: string;
  readonly requestedBy: string;
  readonly approvedBy?: string;
  readonly paramsDigest?: string;
  readonly expiresAt: string;
}

export interface ApprovalWebhookPayload {
  readonly approvalToken: string;
  readonly targetId: TargetId;
  readonly action: string;
  readonly riskTier: RiskTier;
  readonly changeTicketId: string;
  readonly requestedBy: string;
  readonly agentId: string;
  readonly sanitizedJustification: string;
  readonly paramsDigest?: string;
  readonly expiresAt: string;
}

/** Stubbed webhook interface for Slack/Teams dual-control sign-off notifications. */
export interface ApprovalWebhookClient {
  sendApprovalRequest(payload: ApprovalWebhookPayload): Promise<void>;
}

export class NoopApprovalWebhookClient implements ApprovalWebhookClient {
  readonly sentPayloads: ApprovalWebhookPayload[] = [];

  async sendApprovalRequest(payload: ApprovalWebhookPayload): Promise<void> {
    this.sentPayloads.push(payload);
  }
}

export interface RequestApprovalParams {
  readonly caller: CallerContext;
  readonly targetId: TargetId;
  readonly action: string;
  readonly riskTier: RiskTier;
  readonly changeTicketId: string;
  readonly justification: string;
  readonly paramsDigest?: string;
}

export interface VerifyApprovalParams {
  readonly approvalToken: string;
  readonly caller: CallerContext;
  readonly targetId: TargetId;
  readonly action: string;
  readonly changeTicketId: string;
  readonly paramsDigest?: string;
}

export interface ApprovalVerificationResult {
  readonly approved: boolean;
  readonly status: ApprovalStatus | "NOT_FOUND";
  readonly reasonCode?: "APPROVAL_INVALID_OR_PENDING" | "SOD_VIOLATION";
  readonly approvedBy?: string;
  readonly reason?: string;
}

export interface ApprovalProvider {
  requestApproval(input: RequestApprovalParams): Promise<ApprovalRecord>;
  recordDecision(
    approvalToken: string,
    checkerActor: string,
    decision: "APPROVED" | "REJECTED",
  ): Promise<ApprovalRecord>;
  verifyAndConsumeApproval(
    input: VerifyApprovalParams,
  ): Promise<ApprovalVerificationResult>;
}

interface InternalApprovalEntry {
  readonly approvalToken: string;
  status: ApprovalStatus;
  readonly targetId: TargetId;
  readonly action: string;
  readonly changeTicketId: string;
  readonly requestedBy: string;
  approvedBy?: string;
  readonly paramsDigest?: string;
  readonly expiresAtMs: number;
}

export function sanitizeJustification(raw: string): string {
  // Strip ASCII control characters, newlines, and Slack/Teams markdown/mention control chars
  const cleaned = raw
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/[`*_~<>|@]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, 500);
}

export class WebhookApprovalProvider implements ApprovalProvider {
  readonly #records = new Map<string, InternalApprovalEntry>();
  readonly #webhookClient: ApprovalWebhookClient;
  readonly #ttlSeconds: number;
  readonly #nowFn: () => number;

  constructor(options?: {
    webhookClient?: ApprovalWebhookClient;
    ttlSeconds?: number;
    nowFn?: () => number;
  }) {
    this.#webhookClient =
      options?.webhookClient ?? new NoopApprovalWebhookClient();
    this.#ttlSeconds = options?.ttlSeconds ?? 900;
    this.#nowFn = options?.nowFn ?? (() => Date.now());
  }

  async requestApproval(input: RequestApprovalParams): Promise<ApprovalRecord> {
    const approvalToken = `apr_${randomUUID()}`;
    const expiresAtMs = this.#nowFn() + this.#ttlSeconds * 1000;
    const expiresAt = new Date(expiresAtMs).toISOString();

    const entry: InternalApprovalEntry = {
      approvalToken,
      status: "PENDING",
      targetId: input.targetId,
      action: input.action,
      changeTicketId: input.changeTicketId,
      requestedBy: input.caller.actor,
      paramsDigest: input.paramsDigest,
      expiresAtMs,
    };

    const sanitizedJustification = sanitizeJustification(input.justification);

    // Send out-of-band webhook before persisting/returning, or fail closed if webhook errors
    await this.#webhookClient.sendApprovalRequest({
      approvalToken,
      targetId: input.targetId,
      action: input.action,
      riskTier: input.riskTier,
      changeTicketId: input.changeTicketId,
      requestedBy: input.caller.actor,
      agentId: input.caller.agentId,
      sanitizedJustification,
      paramsDigest: input.paramsDigest,
      expiresAt,
    });

    this.#records.set(approvalToken, entry);
    return this.#toPublicRecord(entry);
  }

  async recordDecision(
    approvalToken: string,
    checkerActor: string,
    decision: "APPROVED" | "REJECTED",
  ): Promise<ApprovalRecord> {
    const entry = this.#records.get(approvalToken);
    if (!entry) {
      throw new Error("Approval token not found.");
    }
    if (this.#nowFn() > entry.expiresAtMs) {
      entry.status = "EXPIRED";
      throw new Error("Approval token has expired.");
    }
    if (entry.status !== "PENDING") {
      throw new Error(`Approval token is already in state ${entry.status}.`);
    }
    if (!checkerActor.trim()) {
      throw new Error("Checker actor identity is required.");
    }
    if (
      decision === "APPROVED" &&
      checkerActor.toLowerCase() === entry.requestedBy.toLowerCase()
    ) {
      throw new Error(
        "Segregation of duties violation: maker cannot approve their own request.",
      );
    }

    entry.approvedBy = checkerActor;
    entry.status = decision;
    return this.#toPublicRecord(entry);
  }

  async verifyAndConsumeApproval(
    input: VerifyApprovalParams,
  ): Promise<ApprovalVerificationResult> {
    const entry = this.#records.get(input.approvalToken);
    if (!entry) {
      return {
        approved: false,
        status: "NOT_FOUND",
        reasonCode: "APPROVAL_INVALID_OR_PENDING",
        reason: "Approval token is unknown.",
      };
    }

    if (this.#nowFn() > entry.expiresAtMs) {
      entry.status = "EXPIRED";
      return {
        approved: false,
        status: "EXPIRED",
        reasonCode: "APPROVAL_INVALID_OR_PENDING",
        reason: "Approval token has expired.",
      };
    }

    if (entry.status !== "APPROVED") {
      return {
        approved: false,
        status: entry.status,
        reasonCode: "APPROVAL_INVALID_OR_PENDING",
        reason: `Approval token is in non-approved state (${entry.status}).`,
      };
    }

    if (
      !entry.approvedBy ||
      entry.approvedBy.toLowerCase() === entry.requestedBy.toLowerCase() ||
      entry.approvedBy.toLowerCase() === input.caller.actor.toLowerCase()
    ) {
      return {
        approved: false,
        status: entry.status,
        reasonCode: "SOD_VIOLATION",
        reason:
          "Segregation of duties violation: checker must differ from maker and executing caller.",
      };
    }

    if (
      entry.requestedBy !== input.caller.actor ||
      entry.targetId !== input.targetId ||
      entry.action !== input.action ||
      entry.changeTicketId !== input.changeTicketId
    ) {
      return {
        approved: false,
        status: entry.status,
        reasonCode: "APPROVAL_INVALID_OR_PENDING",
        reason: "Approval token binding mismatch (actor/target/action/ticket).",
      };
    }

    if (entry.paramsDigest && entry.paramsDigest !== input.paramsDigest) {
      return {
        approved: false,
        status: entry.status,
        reasonCode: "APPROVAL_INVALID_OR_PENDING",
        reason: "Approval token parameter digest mismatch.",
      };
    }

    // Atomic single-use transition
    entry.status = "CONSUMED";
    return {
      approved: true,
      status: "CONSUMED",
      approvedBy: entry.approvedBy,
    };
  }

  #toPublicRecord(entry: InternalApprovalEntry): ApprovalRecord {
    return {
      approvalToken: entry.approvalToken,
      status: entry.status,
      targetId: entry.targetId,
      action: entry.action,
      changeTicketId: entry.changeTicketId,
      requestedBy: entry.requestedBy,
      approvedBy: entry.approvedBy,
      paramsDigest: entry.paramsDigest,
      expiresAt: new Date(entry.expiresAtMs).toISOString(),
    };
  }
}
