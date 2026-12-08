import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { EphemeralProxyManager } from "../proxy/ephemeralProxyManager.js";
import { sanitizeError } from "../security/errorSanitizer.js";
import type { CallerContextProvider } from "../server/callerContext.js";

export const CloseEphemeralProxyInputSchema = z
  .object({
    proxy_id: z.string().min(4).max(128),
  })
  .strict();

export const CloseEphemeralProxyOutputSchema = z.object({
  proxy_id: z.string(),
  status: z.literal("CLOSED"),
  target_id: z.string(),
  request_count: z.number().int().nonnegative(),
  blocked_request_count: z.number().int().nonnegative(),
});

export interface CloseEphemeralProxyDeps {
  readonly callerContextProvider: CallerContextProvider;
  readonly proxyManager: EphemeralProxyManager;
}

export function registerCloseEphemeralProxyTool(
  server: McpServer,
  deps: CloseEphemeralProxyDeps,
): void {
  server.registerTool(
    "close_ephemeral_proxy",
    {
      title: "Close Ephemeral Secretless Proxy",
      description:
        "Immediately tears down an active ephemeral proxy session, scrubs credential memory, and revokes the associated secret lease.",
      inputSchema: CloseEphemeralProxyInputSchema,
      outputSchema: CloseEphemeralProxyOutputSchema,
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (args) => {
      const caller = await deps.callerContextProvider.getCallerContext();
      try {
        const closed = await deps.proxyManager.closeSession(
          args.proxy_id,
          "EXPLICIT_CLOSE",
          caller,
        );
        const payload = {
          proxy_id: closed.proxyId,
          status: "CLOSED" as const,
          target_id: closed.targetId,
          request_count: closed.requestCount,
          blocked_request_count: closed.blockedRequestCount,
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
