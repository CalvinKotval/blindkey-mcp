import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { AuditLogger } from "../audit/auditLogger.js";
import type { ExecutorRegistry } from "../executors/executorRegistry.js";
import type { ApprovalProvider } from "../policy/approvalProvider.js";
import type { PolicyEngine } from "../policy/policyEngine.js";
import type { SecretProvider } from "../providers/secretProvider.js";
import type { TargetRegistry } from "../registry/targetRegistry.js";
import { Redactor } from "../security/redactor.js";
import { registerExecuteActionTool } from "../tools/executeAction.js";
import { registerListTargetsTool } from "../tools/listTargets.js";
import { registerRequestApprovalTool } from "../tools/requestApproval.js";
import type { CallerContextProvider } from "./callerContext.js";

export interface BrokerDependencies {
  readonly serverName?: string;
  readonly serverVersion?: string;
  readonly callerContextProvider: CallerContextProvider;
  readonly registry: TargetRegistry;
  readonly policyEngine: PolicyEngine;
  readonly approvalProvider: ApprovalProvider;
  readonly secretProvider: SecretProvider;
  readonly executorRegistry: ExecutorRegistry;
  readonly auditLogger: AuditLogger;
  readonly baseRedactor?: Redactor;
}

/**
 * Creates a transport-agnostic McpServer instance wired with the three secretless tools.
 * Can be attached to StdioServerTransport (local hosts) or StreamableHTTPServerTransport (internal HTTP).
 */
export function createBlindkeyMcpServer(deps: BrokerDependencies): McpServer {
  const server = new McpServer({
    name: deps.serverName ?? "blindkey-mcp",
    version: deps.serverVersion ?? "0.1.0",
  });

  const baseRedactor = deps.baseRedactor ?? new Redactor();

  registerListTargetsTool(server, {
    callerContextProvider: deps.callerContextProvider,
    registry: deps.registry,
    policyEngine: deps.policyEngine,
    auditLogger: deps.auditLogger,
  });

  registerRequestApprovalTool(server, {
    callerContextProvider: deps.callerContextProvider,
    policyEngine: deps.policyEngine,
    approvalProvider: deps.approvalProvider,
    auditLogger: deps.auditLogger,
  });

  registerExecuteActionTool(server, {
    callerContextProvider: deps.callerContextProvider,
    policyEngine: deps.policyEngine,
    secretProvider: deps.secretProvider,
    executorRegistry: deps.executorRegistry,
    auditLogger: deps.auditLogger,
    baseRedactor,
  });

  return server;
}
