import type { RedactionFilter } from "./redactor.js";

export type SafeErrorCode =
  | "VALIDATION_ERROR"
  | "POLICY_DENIED"
  | "TARGET_NOT_FOUND"
  | "ACTION_NOT_ALLOWED"
  | "SECRET_STORE_UNAVAILABLE"
  | "SECRET_FETCH_FAILED"
  | "TARGET_AUTH_FAILED"
  | "TARGET_UNREACHABLE"
  | "UPSTREAM_TIMEOUT"
  | "EXECUTION_FAILED"
  | "AUDIT_FAILURE"
  | "INTERNAL_ERROR";

export class BrokerSafeError extends Error {
  readonly errorCode: SafeErrorCode;
  readonly safeMessage: string;

  constructor(errorCode: SafeErrorCode, safeMessage: string) {
    super(safeMessage);
    this.name = "BrokerSafeError";
    this.errorCode = errorCode;
    this.safeMessage = safeMessage;
  }
}

export class SecretProviderError extends BrokerSafeError {
  constructor(
    errorCode: "SECRET_STORE_UNAVAILABLE" | "SECRET_FETCH_FAILED" = "SECRET_FETCH_FAILED",
    safeMessage = "Unable to retrieve or manage credential from secret store.",
  ) {
    super(errorCode, safeMessage);
    this.name = "SecretProviderError";
  }
}

export class TargetExecutionError extends BrokerSafeError {
  constructor(
    errorCode:
      | "TARGET_AUTH_FAILED"
      | "TARGET_UNREACHABLE"
      | "UPSTREAM_TIMEOUT"
      | "EXECUTION_FAILED" = "EXECUTION_FAILED",
    safeMessage = "Target action execution failed.",
  ) {
    super(errorCode, safeMessage);
    this.name = "TargetExecutionError";
  }
}

export class AuditWriteError extends BrokerSafeError {
  constructor(
    safeMessage = "Audit logging failed; privileged execution aborted (fail-closed).",
  ) {
    super("AUDIT_FAILURE", safeMessage);
    this.name = "AuditWriteError";
  }
}

const STATIC_SAFE_MESSAGES: Record<SafeErrorCode, string> = {
  VALIDATION_ERROR: "Request validation failed.",
  POLICY_DENIED: "Action denied by security policy.",
  TARGET_NOT_FOUND: "Requested target was not found or is not accessible.",
  ACTION_NOT_ALLOWED: "Requested action is not permitted on this target.",
  SECRET_STORE_UNAVAILABLE: "Secret store is currently unavailable.",
  SECRET_FETCH_FAILED: "Failed to retrieve target credential from secret store.",
  TARGET_AUTH_FAILED: "Target system authentication failed.",
  TARGET_UNREACHABLE: "Target system is unreachable.",
  UPSTREAM_TIMEOUT: "Upstream target operation timed out.",
  EXECUTION_FAILED: "Target action execution failed.",
  AUDIT_FAILURE: "Audit log persistence failed; operation aborted.",
  INTERNAL_ERROR: "An internal broker error occurred.",
};

/**
 * Error Firewall: NEVER forwards raw unknown error messages, driver DSNs, HTTP headers,
 * or stack traces to callers. Only vetted BrokerSafeError codes and redacted safe messages exit.
 */
export function sanitizeError(
  err: unknown,
  redactor?: RedactionFilter,
): { readonly errorCode: SafeErrorCode; readonly safeMessage: string } {
  if (err instanceof BrokerSafeError) {
    const safeMsg = redactor
      ? redactor.redactString(err.safeMessage)
      : err.safeMessage;
    return {
      errorCode: err.errorCode,
      safeMessage: safeMsg,
    };
  }

  // Explicitly map timeouts without reflecting upstream error text
  if (
    typeof err === "object" &&
    err !== null &&
    "name" in err &&
    ((err as { name?: unknown }).name === "TimeoutError" ||
      (err as { name?: unknown }).name === "AbortError")
  ) {
    return {
      errorCode: "UPSTREAM_TIMEOUT",
      safeMessage: STATIC_SAFE_MESSAGES.UPSTREAM_TIMEOUT,
    };
  }

  return {
    errorCode: "INTERNAL_ERROR",
    safeMessage: STATIC_SAFE_MESSAGES.INTERNAL_ERROR,
  };
}
