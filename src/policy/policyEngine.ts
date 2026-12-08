import { readFile } from "node:fs/promises";
import { parse as parseYaml } from "yaml";
import { validateActionParams } from "../executors/paramSchemas.js";
import {
  PolicyConfigSchema,
  type PolicyConfig,
  type RiskTier,
} from "../registry/schema.js";
import type {
  ActionDefinition,
  TargetDefinition,
  TargetId,
  TargetRegistry,
} from "../registry/targetRegistry.js";
import { computeParamsDigest } from "../security/canonicalJson.js";
import type { CallerContext } from "../server/callerContext.js";
import type { ApprovalProvider } from "./approvalProvider.js";
import type { TicketValidator } from "./ticketValidator.js";

export type PolicyDenyReasonCode =
  | "UNKNOWN_TARGET"
  | "ACTION_NOT_ALLOWED"
  | "INSUFFICIENT_SCOPE"
  | "INVALID_PARAMS"
  | "MISSING_CHANGE_TICKET"
  | "INVALID_CHANGE_TICKET"
  | "MISSING_APPROVAL_TOKEN"
  | "APPROVAL_INVALID_OR_PENDING"
  | "SOD_VIOLATION"
  | "POLICY_BACKEND_UNAVAILABLE"
  | "APPROVAL_NOT_REQUIRED";

export interface PolicyEvaluationInput {
  readonly caller: CallerContext;
  readonly targetId: TargetId;
  readonly action: string;
  readonly params: Record<string, unknown>;
  readonly changeTicketId?: string;
  readonly approvalToken?: string;
}

export type PolicyDecision =
  | {
      readonly allowed: true;
      readonly effectiveRiskTier: RiskTier;
      readonly target: TargetDefinition;
      readonly actionDef: ActionDefinition;
      readonly validatedParams: Record<string, unknown>;
      readonly approvedBy?: string;
    }
  | {
      readonly allowed: false;
      readonly reasonCode: PolicyDenyReasonCode;
      readonly safeMessage: string;
      readonly effectiveRiskTier?: RiskTier;
    };

export interface ApprovalRequestValidationInput {
  readonly caller: CallerContext;
  readonly targetId: TargetId;
  readonly action: string;
  readonly changeTicketId: string;
  readonly params?: Record<string, unknown>;
}

export type ApprovalRequestValidationResult =
  | {
      readonly allowed: true;
      readonly effectiveRiskTier: RiskTier;
      readonly target: TargetDefinition;
      readonly actionDef: ActionDefinition;
      readonly paramsDigest?: string;
    }
  | {
      readonly allowed: false;
      readonly reasonCode: PolicyDenyReasonCode;
      readonly safeMessage: string;
      readonly effectiveRiskTier?: RiskTier;
    };

export interface PolicyEngine {
  resolveCallerScopes(caller: CallerContext): ReadonlySet<string>;
  evaluate(input: PolicyEvaluationInput): Promise<PolicyDecision>;
  validateApprovalRequest(
    input: ApprovalRequestValidationInput,
  ): Promise<ApprovalRequestValidationResult>;
}

export class DefaultPolicyEngine implements PolicyEngine {
  readonly #config: PolicyConfig;
  readonly #registry: TargetRegistry;
  readonly #ticketValidator: TicketValidator;
  readonly #approvalProvider: ApprovalProvider;

  constructor(deps: {
    config: PolicyConfig;
    registry: TargetRegistry;
    ticketValidator: TicketValidator;
    approvalProvider: ApprovalProvider;
  }) {
    this.#config = deps.config;
    this.#registry = deps.registry;
    this.#ticketValidator = deps.ticketValidator;
    this.#approvalProvider = deps.approvalProvider;
  }

  static async loadPolicyConfig(filePath: string): Promise<PolicyConfig> {
    const raw = await readFile(filePath, "utf8");
    return DefaultPolicyEngine.parsePolicyYaml(raw);
  }

  static parsePolicyYaml(yamlText: string): PolicyConfig {
    const parsed: unknown = parseYaml(yamlText);
    return PolicyConfigSchema.parse(parsed);
  }

  resolveCallerScopes(caller: CallerContext): ReadonlySet<string> {
    const scopes = new Set<string>(caller.scopes);
    for (const role of caller.roles) {
      const roleScopes = this.#config.roles[role];
      if (roleScopes) {
        for (const s of roleScopes) {
          scopes.add(s);
        }
      }
    }
    return scopes;
  }

  async validateApprovalRequest(
    input: ApprovalRequestValidationInput,
  ): Promise<ApprovalRequestValidationResult> {
    const target = this.#registry.getTarget(input.targetId);
    if (!target) {
      return {
        allowed: false,
        reasonCode: "UNKNOWN_TARGET",
        safeMessage: "Requested target does not exist.",
      };
    }

    const callerScopes = this.resolveCallerScopes(input.caller);
    const hasAllScopes = target.requiredScopes.every((s) =>
      callerScopes.has(s),
    );
    if (!hasAllScopes) {
      return {
        allowed: false,
        reasonCode: "INSUFFICIENT_SCOPE",
        safeMessage: "Caller lacks required scope for this target.",
        effectiveRiskTier: target.riskTier,
      };
    }

    const actionDef = this.#registry.getAction(input.targetId, input.action);
    if (!actionDef) {
      return {
        allowed: false,
        reasonCode: "ACTION_NOT_ALLOWED",
        safeMessage: "Requested action is not allowed for this target.",
        effectiveRiskTier: target.riskTier,
      };
    }

    const effectiveRiskTier =
      this.#registry.getEffectiveRiskTier(input.targetId, input.action) ??
      target.riskTier;

    if (!this.#config.approval.required_for_tiers.includes(effectiveRiskTier)) {
      return {
        allowed: false,
        reasonCode: "APPROVAL_NOT_REQUIRED",
        safeMessage: `Action risk tier '${effectiveRiskTier}' does not require dual-control approval.`,
        effectiveRiskTier,
      };
    }

    // Validate change ticket
    const ticketCheck = await this.#checkTicket(
      input.changeTicketId,
      target.targetId,
      actionDef.name,
      input.caller.actor,
      effectiveRiskTier,
    );
    if (!ticketCheck.ok) {
      return {
        allowed: false,
        reasonCode: ticketCheck.reasonCode,
        safeMessage: ticketCheck.safeMessage,
        effectiveRiskTier,
      };
    }

    // Parameter digest binding for mutating high-risk actions (or whenever params are provided)
    let paramsDigest: string | undefined;
    if (
      this.#config.approval.require_params_for_mutating &&
      !actionDef.readOnly &&
      input.params === undefined
    ) {
      return {
        allowed: false,
        reasonCode: "INVALID_PARAMS",
        safeMessage:
          "Mutating high-risk approval requests must include exact action params for cryptographic parameter binding.",
        effectiveRiskTier,
      };
    }

    if (input.params !== undefined) {
      const paramCheck = validateActionParams(
        actionDef.paramSchemaId,
        input.params,
      );
      if (!paramCheck.ok) {
        return {
          allowed: false,
          reasonCode: "INVALID_PARAMS",
          safeMessage: paramCheck.message,
          effectiveRiskTier,
        };
      }
      paramsDigest = computeParamsDigest(paramCheck.data);
    }

    return {
      allowed: true,
      effectiveRiskTier,
      target,
      actionDef,
      paramsDigest,
    };
  }

  async evaluate(input: PolicyEvaluationInput): Promise<PolicyDecision> {
    // 1. Target exists
    const target = this.#registry.getTarget(input.targetId);
    if (!target) {
      return {
        allowed: false,
        reasonCode: "UNKNOWN_TARGET",
        safeMessage: "Requested target does not exist.",
      };
    }

    // 2. Caller scopes satisfy target.requiredScopes
    const callerScopes = this.resolveCallerScopes(input.caller);
    const hasAllScopes = target.requiredScopes.every((s) =>
      callerScopes.has(s),
    );
    if (!hasAllScopes) {
      return {
        allowed: false,
        reasonCode: "INSUFFICIENT_SCOPE",
        safeMessage: "Caller lacks required scope for this target.",
        effectiveRiskTier: target.riskTier,
      };
    }

    // 3. Action is allow-listed for target
    const actionDef = this.#registry.getAction(input.targetId, input.action);
    if (!actionDef) {
      return {
        allowed: false,
        reasonCode: "ACTION_NOT_ALLOWED",
        safeMessage: "Requested action is not permitted on this target.",
        effectiveRiskTier: target.riskTier,
      };
    }

    const effectiveRiskTier =
      this.#registry.getEffectiveRiskTier(input.targetId, input.action) ??
      target.riskTier;

    // 4. Strict parameter validation BEFORE ticket/approval/secret lookup
    const paramValidation = validateActionParams(
      actionDef.paramSchemaId,
      input.params,
    );
    if (!paramValidation.ok) {
      return {
        allowed: false,
        reasonCode: "INVALID_PARAMS",
        safeMessage: paramValidation.message,
        effectiveRiskTier,
      };
    }

    // 5. Change-ticket check for medium and high tiers
    if (
      this.#config.change_ticket.required_for_tiers.includes(effectiveRiskTier)
    ) {
      if (!input.changeTicketId) {
        return {
          allowed: false,
          reasonCode: "MISSING_CHANGE_TICKET",
          safeMessage: `Risk tier '${effectiveRiskTier}' requires a valid change_ticket_id.`,
          effectiveRiskTier,
        };
      }

      const ticketCheck = await this.#checkTicket(
        input.changeTicketId,
        target.targetId,
        actionDef.name,
        input.caller.actor,
        effectiveRiskTier,
      );
      if (!ticketCheck.ok) {
        return {
          allowed: false,
          reasonCode: ticketCheck.reasonCode,
          safeMessage: ticketCheck.safeMessage,
          effectiveRiskTier,
        };
      }
    }

    // 6. Maker-checker dual-control check for high risk
    let approvedBy: string | undefined;
    if (this.#config.approval.required_for_tiers.includes(effectiveRiskTier)) {
      if (!input.approvalToken) {
        return {
          allowed: false,
          reasonCode: "MISSING_APPROVAL_TOKEN",
          safeMessage:
            "High-risk actions require an approved maker-checker approval_token.",
          effectiveRiskTier,
        };
      }

      const paramsDigest = computeParamsDigest(paramValidation.data);
      try {
        const verification =
          await this.#approvalProvider.verifyAndConsumeApproval({
            approvalToken: input.approvalToken,
            caller: input.caller,
            targetId: target.targetId,
            action: actionDef.name,
            changeTicketId: input.changeTicketId ?? "",
            paramsDigest,
          });

        if (!verification.approved) {
          return {
            allowed: false,
            reasonCode:
              verification.reasonCode ?? "APPROVAL_INVALID_OR_PENDING",
            safeMessage:
              verification.reason ??
              "Maker-checker approval token is invalid, expired, or still pending.",
            effectiveRiskTier,
          };
        }
        approvedBy = verification.approvedBy;
      } catch {
        return {
          allowed: false,
          reasonCode: "POLICY_BACKEND_UNAVAILABLE",
          safeMessage:
            "Approval verification backend unavailable (fail-closed).",
          effectiveRiskTier,
        };
      }
    }

    return {
      allowed: true,
      effectiveRiskTier,
      target,
      actionDef,
      validatedParams: paramValidation.data,
      approvedBy,
    };
  }

  async #checkTicket(
    changeTicketId: string,
    targetId: TargetId,
    action: string,
    actor: string,
    riskTier: RiskTier,
  ): Promise<
    | { ok: true }
    | {
        ok: false;
        reasonCode: "INVALID_CHANGE_TICKET" | "POLICY_BACKEND_UNAVAILABLE";
        safeMessage: string;
      }
  > {
    try {
      const result = await this.#ticketValidator.validateTicket({
        ticketId: changeTicketId,
        targetId,
        action,
        actor,
        riskTier,
      });

      if (!result.valid) {
        return {
          ok: false,
          reasonCode: "INVALID_CHANGE_TICKET",
          safeMessage:
            result.reason ?? "Change ticket validation did not pass.",
        };
      }
      return { ok: true };
    } catch {
      return {
        ok: false,
        reasonCode: "POLICY_BACKEND_UNAVAILABLE",
        safeMessage: "Change management validation unavailable (fail-closed).",
      };
    }
  }
}
