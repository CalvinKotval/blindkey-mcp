#!/usr/bin/env node
import { resolve } from "node:path";
import { StructuredAuditLogger } from "./audit/auditLogger.js";
import {
  FileAuditSink,
  MultiAuditSink,
  StderrAuditSink,
  type AuditSink,
} from "./audit/sinks.js";
import { createDefaultExecutorRegistry } from "./executors/defaultExecutors.js";
import { WebhookApprovalProvider } from "./policy/approvalProvider.js";
import { DefaultPolicyEngine } from "./policy/policyEngine.js";
import { DefaultTicketValidator } from "./policy/ticketValidator.js";
import { MockProvider } from "./providers/mockProvider.js";
import type { SecretProvider } from "./providers/secretProvider.js";
import { VaultProvider, type VaultAuthConfig } from "./providers/vaultProvider.js";
import { EphemeralProxyManager } from "./proxy/ephemeralProxyManager.js";
import { FileTargetRegistry } from "./registry/targetRegistry.js";
import { Redactor } from "./security/redactor.js";
import { createBlindkeyMcpServer } from "./server/createMcpServer.js";
import {
  createStdioCallerContextProvider,
  startStdioTransport,
} from "./transport/stdio.js";

function resolveCatalogPaths(env: NodeJS.ProcessEnv): string[] {
  if (env.BLINDKEY_TARGETS_PATH?.trim()) {
    return env.BLINDKEY_TARGETS_PATH.split(",")
      .map((p) => p.trim())
      .filter((p) => p.length > 0)
      .map((p) => resolve(p));
  }

  const catalogsRaw = env.BLINDKEY_CATALOGS?.trim() || "sdlc-builders,backoffice-ops";
  return catalogsRaw
    .split(",")
    .map((c) => c.trim())
    .filter((c) => c.length > 0)
    .map((entry) =>
      entry.endsWith(".yaml") || entry.endsWith(".yml")
        ? resolve(entry)
        : resolve("config/catalogs", `${entry}.yaml`),
    );
}

function buildVaultAuth(env: NodeJS.ProcessEnv): VaultAuthConfig {
  const method = env.BLINDKEY_VAULT_AUTH?.trim() || "token";
  if (method === "approle") {
    const roleId = env.VAULT_ROLE_ID?.trim();
    const secretId = env.VAULT_SECRET_ID?.trim();
    if (!roleId || !secretId) {
      throw new Error(
        "VAULT_ROLE_ID and VAULT_SECRET_ID are required for Vault AppRole auth.",
      );
    }
    return {
      method: "approle",
      mount: env.VAULT_AUTH_MOUNT?.trim() || "approle",
      roleId,
      secretId,
    };
  }
  if (method === "kubernetes") {
    const role = env.VAULT_K8S_ROLE?.trim();
    const jwtFile =
      env.VAULT_K8S_JWT_FILE?.trim() ||
      "/var/run/secrets/kubernetes.io/serviceaccount/token";
    if (!role) {
      throw new Error("VAULT_K8S_ROLE is required for Vault Kubernetes auth.");
    }
    return {
      method: "kubernetes",
      mount: env.VAULT_AUTH_MOUNT?.trim() || "kubernetes",
      role,
      jwtFile,
    };
  }
  return {
    method: "token",
    token: env.VAULT_TOKEN?.trim(),
    tokenFile: env.VAULT_TOKEN_FILE?.trim(),
  };
}

async function main(): Promise<void> {
  const catalogPaths = resolveCatalogPaths(process.env);
  const policyPath = resolve(
    process.env.BLINDKEY_POLICY_PATH || "config/policy.yaml",
  );

  const registry = await FileTargetRegistry.fromFiles(catalogPaths);
  const policyConfig = await DefaultPolicyEngine.loadPolicyConfig(policyPath);

  const sinks: AuditSink[] = [new StderrAuditSink()];
  if (process.env.BLINDKEY_AUDIT_LOG_PATH) {
    sinks.push(new FileAuditSink(resolve(process.env.BLINDKEY_AUDIT_LOG_PATH)));
  }
  const auditLogger = new StructuredAuditLogger(
    sinks.length === 1 ? sinks[0]! : new MultiAuditSink(sinks),
  );

  const ticketValidator = new DefaultTicketValidator(
    policyConfig.change_ticket.patterns,
  );
  const approvalProvider = new WebhookApprovalProvider({
    ttlSeconds: policyConfig.approval.ttl_seconds,
  });

  const policyEngine = new DefaultPolicyEngine({
    config: policyConfig,
    registry,
    ticketValidator,
    approvalProvider,
  });

  const providerMode = (process.env.BLINDKEY_PROVIDER || "mock").toLowerCase();
  let secretProvider: SecretProvider;
  let vaultProvider: VaultProvider | undefined;

  if (providerMode === "vault") {
    const address = process.env.VAULT_ADDR;
    if (!address) {
      throw new Error("VAULT_ADDR must be set when BLINDKEY_PROVIDER=vault.");
    }
    vaultProvider = new VaultProvider({
      address,
      namespace: process.env.VAULT_NAMESPACE,
      auth: buildVaultAuth(process.env),
      targetResolver: {
        getSecretRef: (targetId) => registry.getTarget(targetId)?.secretRef,
      },
      allowInsecureHttp: process.env.BLINDKEY_VAULT_ALLOW_INSECURE_HTTP === "true",
    });
    secretProvider = vaultProvider;
  } else if (providerMode === "mock") {
    secretProvider = new MockProvider();
  } else {
    throw new Error(`Unsupported BLINDKEY_PROVIDER: ${providerMode}`);
  }

  const baseRedactor = new Redactor();
  const ephemeralProxyManager = new EphemeralProxyManager({
    secretProvider,
    auditLogger,
    baseRedactor,
    maxActiveSessionsPerCaller:
      policyConfig.proxy?.max_active_sessions_per_caller ?? 5,
  });

  const server = createBlindkeyMcpServer({
    callerContextProvider: createStdioCallerContextProvider(process.env),
    registry,
    policyEngine,
    approvalProvider,
    secretProvider,
    executorRegistry: createDefaultExecutorRegistry(),
    auditLogger,
    baseRedactor,
    ephemeralProxyManager,
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    process.stderr.write(
      `${JSON.stringify({
        level: "INFO",
        timestamp: new Date().toISOString(),
        message: `Shutting down Blindkey MCP server (${signal}).`,
      })}\n`,
    );
    await ephemeralProxyManager.closeAll("SERVER_SHUTDOWN");
    vaultProvider?.scrubAuthCache();
    await server.close().catch(() => {});
    process.exit(0);
  };

  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));

  await startStdioTransport(server);
}

main().catch((err: unknown) => {
  const msg =
    err instanceof Error ? err.message : "Fatal error starting Blindkey MCP server";
  process.stderr.write(
    `${JSON.stringify({
      level: "FATAL",
      timestamp: new Date().toISOString(),
      message: msg,
    })}\n`,
  );
  process.exit(1);
});
