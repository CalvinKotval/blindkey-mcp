import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AuditLogger } from "../audit/auditLogger.js";
import type { PolicyEngine } from "../policy/policyEngine.js";
import { RiskTierSchema, TargetCategorySchema } from "../registry/schema.js";
import type { TargetRegistry } from "../registry/targetRegistry.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { CallerContextProvider } from "../server/callerContext.js";

export const ListTargetsInputSchema = z
  .object({
    filter: z
      .object({
        risk_tier: RiskTierSchema.optional(),
        category: TargetCategorySchema.optional(),
        search: z.string().min(1).max(100).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export const ListTargetsOutputSchema = z.object({
  targets: z.array(
    z.object({
      target_id: z.string(),
      description: z.string(),
      risk_tier: RiskTierSchema,
      allowed_actions: z.array(z.string()),
      proxy_supported: z.boolean(),
    }),
  ),
});

export interface ListTargetsDeps {
  readonly callerContextProvider: CallerContextProvider;
  readonly registry: TargetRegistry;
  readonly policyEngine: PolicyEngine;
  readonly auditLogger: AuditLogger;
}

export function registerListTargetsTool(
  server: McpServer,
  deps: ListTargetsDeps,
): void {
  server.registerTool(
    "list_targets",
    {
      title: "List Authorized Back-Office Targets",
      description:
        "Returns safe metadata (target_id, description, risk_tier, allowed_actions) for back-office targets within the caller's authorized scopes. Never returns secrets, endpoints, or Vault paths.",
      inputSchema: ListTargetsInputSchema,
      outputSchema: ListTargetsOutputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      const correlationId = randomUUID();
      const startedAt = Date.now();
      const caller = await deps.callerContextProvider.getCallerContext();

      try {
        const scopes = deps.policyEngine.resolveCallerScopes(caller);
        const targets = deps.registry.listTargets(scopes, args.filter);

        await deps.auditLogger.record({
          correlation_id: correlationId,
          actor: caller.actor,
          agent_id: caller.agentId,
          target_id: "*",
          action: "list_targets",
          change_ticket_id: null,
          policy_decision: "ALLOW",
          result_status: "SUCCESS",
          duration_ms: Date.now() - startedAt,
          metadata: {
            returned_count: targets.length,
          },
        });

        const payload = { targets };
        return {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
        };
      } catch (err) {
        const safe = sanitizeError(err);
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
