import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AuditLogger } from "../audit/auditLogger.js";
import {
  OPEN_EPHEMERAL_PROXY_ACTION,
  type PolicyEngine,
} from "../policy/policyEngine.js";
import type { EphemeralProxyManager } from "../proxy/ephemeralProxyManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { CallerContextProvider } from "../server/callerContext.js";

export const OpenEphemeralProxyInputSchema = z
  .object({
    target_id: z.string().min(2).max(64),
    ttl_seconds: z.number().int().min(10).max(600).optional(),
    change_ticket_id: z.string().min(3).max(64).optional(),
    approval_token: z.string().min(4).max(128).optional(),
  })
  .strict();

export const OpenEphemeralProxyOutputSchema = z.object({
  correlation_id: z.string(),
  proxy_id: z.string(),
  proxy_url: z.string(),
  target_id: z.string(),
  allowed_methods: z.array(z.string()),
  allowed_path_prefixes: z.array(z.string()),
  expires_at: z.string(),
});

export interface OpenEphemeralProxyDeps {
  readonly callerContextProvider: CallerContextProvider;
  readonly policyEngine: PolicyEngine;
  readonly proxyManager: EphemeralProxyManager;
  readonly auditLogger: AuditLogger;
}

export function registerOpenEphemeralProxyTool(
  server: McpServer,
  deps: OpenEphemeralProxyDeps,
): void {
  server.registerTool(
    "open_ephemeral_proxy",
    {
      title: "Open Short-Lived Secretless Local HTTP Proxy",
      description:
        "Enforces RBAC, change-ticket, and dual-control policy BEFORE fetching credentials, then opens a short-lived single-target loopback proxy (http://127.0.0.1:<port>) that injects outbound auth on the wire so builder code/tests never hold secrets.",
      inputSchema: OpenEphemeralProxyInputSchema,
      outputSchema: OpenEphemeralProxyOutputSchema,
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
        const decision = await deps.policyEngine.evaluateProxyOpen({
          caller,
          targetId: args.target_id,
          ttlSeconds: args.ttl_seconds,
          changeTicketId: args.change_ticket_id,
          approvalToken: args.approval_token,
        });

        if (!decision.allowed) {
          await deps.auditLogger.record({
            correlation_id: correlationId,
            actor: caller.actor,
            agent_id: caller.agentId,
            target_id: args.target_id,
            action: OPEN_EPHEMERAL_PROXY_ACTION,
            risk_tier: decision.effectiveRiskTier,
            change_ticket_id: args.change_ticket_id ?? null,
            policy_decision: "DENY",
            deny_reason_code: decision.reasonCode,
            result_status: "DENIED",
            duration_ms: Date.now() - startedAt,
          });

          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  correlation_id: correlationId,
                  error_code: decision.reasonCode,
                  message: decision.safeMessage,
                }),
              },
            ],
          };
        }

        const session = await deps.proxyManager.openSession({
          caller,
          target: decision.target,
          proxyConfig: decision.proxyConfig,
          effectiveRiskTier: decision.effectiveRiskTier,
          ttlSeconds: decision.resolvedTtlSeconds,
          correlationId,
          changeTicketId: args.change_ticket_id,
          approvedBy: decision.approvedBy,
        });

        const payload = {
          correlation_id: correlationId,
          proxy_id: session.proxyId,
          proxy_url: session.proxyUrl,
          target_id: session.targetId,
          allowed_methods: [...session.allowedMethods],
          allowed_path_prefixes: [...session.allowedPathPrefixes],
          expires_at: session.expiresAt,
        };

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
                correlation_id: correlationId,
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
