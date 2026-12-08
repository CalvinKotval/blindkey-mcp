import type { RiskTier } from "../registry/schema.js";
import type { TargetId } from "../registry/targetRegistry.js";

export interface TicketValidationInput {
  readonly ticketId: string;
  readonly targetId: TargetId;
  readonly action: string;
  readonly actor: string;
  readonly riskTier: RiskTier;
}

export interface TicketValidationResult {
  readonly valid: boolean;
  readonly ticketId: string;
  readonly state?:
    | "APPROVED"
    | "IN_PROGRESS"
    | "CLOSED"
    | "INVALID"
    | "OUT_OF_WINDOW";
  readonly reason?: string;
}

export interface TicketValidator {
  validateTicket(input: TicketValidationInput): Promise<TicketValidationResult>;
}

/** Pluggable hook for ServiceNow / Jira change-management API integration. */
export interface ExternalTicketVerifier {
  verify(input: TicketValidationInput): Promise<TicketValidationResult>;
}

const DEFAULT_TICKET_PATTERNS = [
  /^CHG\d{7}$/,
  /^INC\d{7}$/,
  /^[A-Z]{2,10}-\d{1,6}$/,
];

/**
 * Built-in dev/test hook: approves valid-format tickets except reserved closed/out-of-window
 * fixture IDs (`CHG0000000`, `CHG9999999`, `INC0000000`, `CLOSED-*`).
 */
export class StubExternalTicketVerifier implements ExternalTicketVerifier {
  async verify(input: TicketValidationInput): Promise<TicketValidationResult> {
    const id = input.ticketId;
    if (id === "CHG0000000" || id === "INC0000000" || id.startsWith("CLOSED-")) {
      return {
        valid: false,
        ticketId: id,
        state: "CLOSED",
        reason: "Change ticket is closed.",
      };
    }
    if (id === "CHG9999999") {
      return {
        valid: false,
        ticketId: id,
        state: "OUT_OF_WINDOW",
        reason: "Change ticket is outside its approved maintenance window.",
      };
    }
    return {
      valid: true,
      ticketId: id,
      state: "APPROVED",
    };
  }
}

export class DefaultTicketValidator implements TicketValidator {
  readonly #patterns: readonly RegExp[];
  readonly #externalVerifier: ExternalTicketVerifier;

  constructor(
    patterns: readonly string[] | readonly RegExp[] = DEFAULT_TICKET_PATTERNS,
    externalVerifier: ExternalTicketVerifier = new StubExternalTicketVerifier(),
  ) {
    this.#patterns = patterns.map((p) =>
      p instanceof RegExp ? p : new RegExp(p),
    );
    this.#externalVerifier = externalVerifier;
  }

  async validateTicket(
    input: TicketValidationInput,
  ): Promise<TicketValidationResult> {
    const ticketId = input.ticketId.trim();
    if (!ticketId || ticketId !== input.ticketId) {
      return {
        valid: false,
        ticketId: input.ticketId,
        state: "INVALID",
        reason: "Change ticket ID format is invalid.",
      };
    }

    const matchesPattern = this.#patterns.some((re) => re.test(ticketId));
    if (!matchesPattern) {
      return {
        valid: false,
        ticketId,
        state: "INVALID",
        reason: "Change ticket ID does not match approved ITSM format.",
      };
    }

    // Fail closed if the external ServiceNow/Jira hook throws or returns malformed output
    try {
      const result = await this.#externalVerifier.verify({
        ...input,
        ticketId,
      });
      if (!result || typeof result.valid !== "boolean") {
        return {
          valid: false,
          ticketId,
          state: "INVALID",
          reason: "Change management verification returned invalid response.",
        };
      }
      return result;
    } catch {
      return {
        valid: false,
        ticketId,
        state: "INVALID",
        reason: "Change management system unavailable (fail-closed).",
      };
    }
  }
}
