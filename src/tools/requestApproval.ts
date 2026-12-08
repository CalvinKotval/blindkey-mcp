import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AuditLogger } from "../audit/auditLogger.js";
import type { ApprovalProvider } from "../policy/approvalProvider.js";
import type { PolicyEngine } from "../policy/policyEngine.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { CallerContextProvider } from "../server/callerContext.js";

export const RequestApprovalInputSchema = z
  .object({
    target_id: z.string().min(2).max(64),
    action: z.string().min(1).max(64),
    change_ticket_id: z.string().min(3).max(64),
    justification: z.string().min(5).max(1000),
    params: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const RequestApprovalOutputSchema = z.object({
  approval_token: z.string(),
  status: z.enum(["PENDING", "APPROVED", "REJECTED", "EXPIRED", "CONSUMED"]),
  target_id: z.string(),
  action: z.string(),
  change_ticket_id: z.string(),
  expires_at: z.string(),
});

export interface RequestApprovalDeps {
  readonly callerContextProvider: CallerContextProvider;
  readonly policyEngine: PolicyEngine;
  readonly approvalProvider: ApprovalProvider;
  readonly auditLogger: AuditLogger;
}

export function registerRequestApprovalTool(
  server: McpServer,
  deps: RequestApprovalDeps,
): void {
  server.registerTool(
    "request_approval",
    {
      title: "Request Maker-Checker Dual-Control Approval",
      description:
        "Triggers the out-of-band maker-checker approval workflow (Slack/Teams) for a high-risk target action and returns an opaque approval_token status.",
      inputSchema: RequestApprovalInputSchema,
      outputSchema: RequestApprovalOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async (args) => {
      const correlationId = randomUUID();
      const startedAt = Date.now();
      const caller = await deps.callerContextProvider.getCallerContext();

      try {
        const validation = await deps.policyEngine.validateApprovalRequest({
          caller,
          targetId: args.target_id,
          action: args.action,
          changeTicketId: args.change_ticket_id,
          params: args.params,
        });

        if (!validation.allowed) {
          await deps.auditLogger.record({
            correlation_id: correlationId,
            actor: caller.actor,
            agent_id: caller.agentId,
            target_id: args.target_id,
            action: `request_approval:${args.action}`,
            risk_tier: validation.effectiveRiskTier,
            change_ticket_id: args.change_ticket_id,
            policy_decision: "DENY",
            deny_reason_code: validation.reasonCode,
            result_status: "DENIED",
            duration_ms: Date.now() - startedAt,
          });

          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error_code: validation.reasonCode,
                  message: validation.safeMessage,
                }),
              },
            ],
          };
        }

        const record = await deps.approvalProvider.requestApproval({
          caller,
          targetId: validation.target.targetId,
          action: validation.actionDef.name,
          riskTier: validation.effectiveRiskTier,
          changeTicketId: args.change_ticket_id,
          justification: args.justification,
          paramsDigest: validation.paramsDigest,
        });

        await deps.auditLogger.record({
          correlation_id: correlationId,
          actor: caller.actor,
          agent_id: caller.agentId,
          target_id: validation.target.targetId,
          action: `request_approval:${validation.actionDef.name}`,
          risk_tier: validation.effectiveRiskTier,
          change_ticket_id: args.change_ticket_id,
          policy_decision: "ALLOW",
          result_status: "PENDING_APPROVAL",
          duration_ms: Date.now() - startedAt,
          metadata: {
            approval_token: record.approvalToken,
            expires_at: record.expiresAt,
          },
        });

        const payload = {
          approval_token: record.approvalToken,
          status: record.status,
          target_id: record.targetId,
          action: record.action,
          change_ticket_id: record.changeTicketId,
          expires_at: record.expiresAt,
        };

        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err);
        try {
          await deps.auditLogger.record({
            correlation_id: correlationId,
            actor: caller.actor,
            agent_id: caller.agentId,
            target_id: args.target_id,
            action: `request_approval:${args.action}`,
            change_ticket_id: args.change_ticket_id,
            policy_decision: "ERROR",
            result_status: "FAILED",
            duration_ms: Date.now() - startedAt,
            metadata: { error_code: safe.errorCode },
          });
        } catch {
          // Audit failure surfaces via safe response
        }

        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error_code: safe.errorCode,
                message: safe.safeMessage,
              }),
            },
          ],
        };
      }
    },
  );
}
