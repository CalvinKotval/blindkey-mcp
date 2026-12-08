import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallerContext } from "../server/callerContext.js";

/**
 * Extension boundary for future authenticated internal Streamable HTTP transport.
 * Production HTTP deployment MUST validate caller identity via OIDC JWT / mTLS
 * client certificates and reject unauthenticated requests before reaching McpServer.
 */
export interface HttpAuthVerifier {
  authenticateRequest(headers: Record<string, string | string[] | undefined>): Promise<CallerContext>;
}

export interface StreamableHttpTransportOptions {
  readonly bindHost: string;
  readonly port: number;
  readonly authVerifier: HttpAuthVerifier;
  readonly tlsCertPath: string;
  readonly tlsKeyPath: string;
}

export async function startStreamableHttpTransport(
  _serverFactory: (caller: CallerContext) => McpServer,
  _options: StreamableHttpTransportOptions,
): Promise<never> {
  throw new Error(
    "Streamable HTTP transport is reserved for authenticated internal network deployment (Phase 4+).",
  );
}
