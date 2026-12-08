import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AuditLogger } from "../audit/auditLogger.js";
import { executeWithSecretBoundary } from "../executors/executionBoundary.js";
import type { ExecutorRegistry } from "../executors/executorRegistry.js";
import type { PolicyEngine } from "../policy/policyEngine.js";
import type { SecretProvider } from "../providers/secretProvider.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { CallerContextProvider } from "../server/callerContext.js";

export const ExecuteActionInputSchema = z
  .object({
    target_id: z.string().min(2).max(64),
    action: z.string().min(1).max(64),
    params: z.record(z.string(), z.unknown()),
    change_ticket_id: z.string().min(3).max(64).optional(),
    approval_token: z.string().min(4).max(128).optional(),
  })
  .strict();

export const ExecuteActionOutputSchema = z.object({
  correlation_id: z.string(),
  target_id: z.string(),
  action: z.string(),
  status: z.enum(["SUCCESS", "DENIED", "FAILED"]),
  summary: z.string(),
  data: z.record(z.string(), z.unknown()).optional(),
  error_code: z.string().optional(),
});

export interface ExecuteActionDeps {
  readonly callerContextProvider: CallerContextProvider;
  readonly policyEngine: PolicyEngine;
  readonly secretProvider: SecretProvider;
  readonly executorRegistry: ExecutorRegistry;
  readonly auditLogger: AuditLogger;
  readonly baseRedactor: Redactor;
}

export function registerExecuteActionTool(
  server: McpServer,
  deps: ExecuteActionDeps,
): void {
  server.registerTool(
    "execute_action",
    {
      title: "Execute Secretless Back-Office Action",
      description:
        "Evaluates RBAC, change-ticket, and maker-checker policy BEFORE fetching any credential; injects credentials strictly inside the isolated executor, scrubs memory, revokes leases, and returns sanitized output.",
      inputSchema: ExecuteActionInputSchema,
      outputSchema: ExecuteActionOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      const correlationId = randomUUID();
      const startedAt = Date.now();
      const caller = await deps.callerContextProvider.getCallerContext();

      try {
        // 1. Policy decision MUST occur before any secret lookup
        const decision = await deps.policyEngine.evaluate({
          caller,
          targetId: args.target_id,
          action: args.action,
          params: args.params,
          changeTicketId: args.change_ticket_id,
          approvalToken: args.approval_token,
        });

        if (!decision.allowed) {
          await deps.auditLogger.record({
            correlation_id: correlationId,
            actor: caller.actor,
            agent_id: caller.agentId,
            target_id: args.target_id,
            action: args.action,
            risk_tier: decision.effectiveRiskTier,
            change_ticket_id: args.change_ticket_id ?? null,
            policy_decision: "DENY",
            deny_reason_code: decision.reasonCode,
            result_status: "DENIED",
            duration_ms: Date.now() - startedAt,
          });

          const deniedPayload = {
            correlation_id: correlationId,
            target_id: args.target_id,
            action: args.action,
            status: "DENIED" as const,
            summary: decision.safeMessage,
            error_code: decision.reasonCode,
          };

          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify(deniedPayload) }],
            structuredContent: deniedPayload,
          };
        }

        // 2. Execute strictly inside secret boundary
        const outcome = await executeWithSecretBoundary({
          caller,
          target: decision.target,
          action: decision.actionDef,
          params: decision.validatedParams,
          correlationId,
          changeTicketId: args.change_ticket_id,
          approvedBy: decision.approvedBy,
          secretProvider: deps.secretProvider,
          executorRegistry: deps.executorRegistry,
          auditLogger: deps.auditLogger,
          baseRedactor: deps.baseRedactor,
        });

        try {
          // 3. Record SIEM audit log using the scoped redactor (fail-closed if sink fails)
          await deps.auditLogger.record(
            {
              correlation_id: correlationId,
              actor: caller.actor,
              agent_id: caller.agentId,
              target_id: decision.target.targetId,
              action: decision.actionDef.name,
              risk_tier: decision.effectiveRiskTier,
              change_ticket_id: args.change_ticket_id ?? null,
              policy_decision: "ALLOW",
              result_status: outcome.status,
              approved_by: decision.approvedBy ?? null,
              lease_id: outcome.leaseId,
              duration_ms: Date.now() - startedAt,
              metadata: outcome.ok
                ? { summary: outcome.summary }
                : { error_code: outcome.errorCode, summary: outcome.summary },
            },
            outcome.scopedRedactor,
          );
        } finally {
          outcome.scopedRedactor.clearEphemeral();
        }

        const payload = {
          correlation_id: correlationId,
          target_id: decision.target.targetId,
          action: decision.actionDef.name,
          status: outcome.status,
          summary: outcome.summary,
          ...(outcome.data !== undefined ? { data: outcome.data } : {}),
          ...(outcome.errorCode !== undefined
            ? { error_code: outcome.errorCode }
            : {}),
        };

        return {
          isError: !outcome.ok,
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err, deps.baseRedactor);
        const failPayload = {
          correlation_id: correlationId,
          target_id: args.target_id,
          action: args.action,
          status: "FAILED" as const,
          summary: safe.safeMessage,
          error_code: safe.errorCode,
        };
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(failPayload) }],
          structuredContent: failPayload,
        };
      }
    },
  );
}
