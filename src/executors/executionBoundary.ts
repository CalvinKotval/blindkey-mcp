import type { AuditLogger } from "../audit/auditLogger.js";
import type { SecretLease, SecretProvider } from "../providers/secretProvider.js";
import type {
  ActionDefinition,
  TargetDefinition,
} from "../registry/targetRegistry.js";
import {
  sanitizeError,
  type SafeErrorCode,
} from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { CallerContext } from "../server/callerContext.js";
import type { ActionExecutionResult, ExecutorRegistry } from "./executorRegistry.js";

export interface BoundaryExecutionInput {
  readonly caller: CallerContext;
  readonly target: TargetDefinition;
  readonly action: ActionDefinition;
  readonly params: Record<string, unknown>;
  readonly correlationId: string;
  readonly changeTicketId?: string;
  readonly approvedBy?: string;
  readonly secretProvider: SecretProvider;
  readonly executorRegistry: ExecutorRegistry;
  readonly auditLogger: AuditLogger;
  readonly baseRedactor: Redactor;
  readonly signal?: AbortSignal;
}

export interface BoundaryExecutionOutcome {
  readonly ok: boolean;
  readonly status: "SUCCESS" | "FAILED";
  readonly summary: string;
  readonly data?: Record<string, unknown>;
  readonly errorCode?: SafeErrorCode;
  readonly leaseId: string | null;
  readonly scopedRedactor: Redactor;
}

export async function executeWithSecretBoundary(
  input: BoundaryExecutionInput,
): Promise<BoundaryExecutionOutcome> {
  const scopedRedactor = input.baseRedactor.createScope();
  const executor = input.executorRegistry.get(input.action.handler);
  if (!executor) {
    return {
      ok: false,
      status: "FAILED",
      summary: "No executor registered for requested action.",
      errorCode: "INTERNAL_ERROR",
      leaseId: null,
      scopedRedactor,
    };
  }

  let lease: SecretLease | undefined;

  try {
    lease = await input.secretProvider.getCredential(
      input.target.targetId,
      input.signal,
    );

    // Register every active secret byte + encoded variants BEFORE invoking the executor
    lease.secret.registerForRedaction((rawBytes) => {
      scopedRedactor.registerSecretBytes(rawBytes);
    });

    const rawResult = await executor.execute({
      target: input.target,
      action: input.action,
      params: input.params,
      secret: lease.secret,
      correlationId: input.correlationId,
      signal: input.signal,
    });

    const sanitizedSummary = scopedRedactor.redactString(rawResult.summary);
    const sanitizedData =
      rawResult.data !== undefined
        ? scopedRedactor.redactValue(rawResult.data)
        : undefined;

    if (!rawResult.ok) {
      return {
        ok: false,
        status: "FAILED",
        summary: sanitizedSummary,
        data: sanitizedData,
        errorCode: rawResult.errorCode ?? "EXECUTION_FAILED",
        leaseId: lease.leaseId,
        scopedRedactor,
      };
    }

    return {
      ok: true,
      status: "SUCCESS",
      summary: sanitizedSummary,
      data: sanitizedData,
      leaseId: lease.leaseId,
      scopedRedactor,
    };
  } catch (err) {
    const safe = sanitizeError(err, scopedRedactor);
    return {
      ok: false,
      status: "FAILED",
      summary: safe.safeMessage,
      errorCode: safe.errorCode,
      leaseId: lease?.leaseId ?? null,
      scopedRedactor,
    };
  } finally {
    if (lease) {
      lease.secret.scrub();
      try {
        await input.secretProvider.revokeLease(lease.leaseId, input.signal);
      } catch {
        // Emit a sanitized high-severity audit warning if dynamic lease revocation failed,
        // without swallowing the primary boundary guarantees or leaking secrets.
        try {
          await input.auditLogger.record(
            {
              correlation_id: input.correlationId,
              actor: input.caller.actor,
              agent_id: input.caller.agentId,
              target_id: input.target.targetId,
              action: `${input.action.name}:lease_revoke`,
              change_ticket_id: input.changeTicketId ?? null,
              policy_decision: "ALLOW",
              result_status: "FAILED",
              lease_id: lease.leaseId,
              metadata: {
                severity: "HIGH",
                warning: "Failed to revoke secret lease during boundary cleanup.",
              },
            },
            scopedRedactor,
          );
        } catch {
          // If audit sink itself is failing, caller will fail closed on final audit record.
        }
      }
    }
  }
}
