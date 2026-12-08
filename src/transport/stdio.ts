import { randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  StaticCallerContextProvider,
  type CallerContext,
} from "../server/callerContext.js";

function parseCommaList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

/**
 * Derives caller identity strictly from host-controlled environment variables.
 * Never reads identity or scopes from MCP tool parameters.
 * Defaults to least-privilege `backoffice-readonly` when roles/scopes are unset.
 */
export function loadStdioCallerContextFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): CallerContext {
  const actor = env.BLINDKEY_ACTOR?.trim() || "local-operator@corp.internal";
  const agentId = env.BLINDKEY_AGENT_ID?.trim() || "local-stdio-agent";
  const parsedRoles = parseCommaList(env.BLINDKEY_ROLES);
  const parsedScopes = parseCommaList(env.BLINDKEY_SCOPES);

  const roles =
    parsedRoles.length > 0 || parsedScopes.length > 0
      ? parsedRoles
      : ["backoffice-readonly"];

  return {
    actor,
    agentId,
    roles,
    scopes: parsedScopes,
    sessionId: env.BLINDKEY_SESSION_ID?.trim() || `stdio-${randomUUID()}`,
  };
}

export function createStdioCallerContextProvider(
  env: NodeJS.ProcessEnv = process.env,
): StaticCallerContextProvider {
  return new StaticCallerContextProvider(loadStdioCallerContextFromEnv(env));
}

export async function startStdioTransport(
  server: McpServer,
): Promise<StdioServerTransport> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(
    `${JSON.stringify({
      level: "INFO",
      timestamp: new Date().toISOString(),
      message: "Blindkey MCP server connected via stdio transport.",
    })}\n`,
  );
  return transport;
}
