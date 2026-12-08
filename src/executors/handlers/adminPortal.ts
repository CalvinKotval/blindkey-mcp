import { TargetExecutionError } from "../../security/errorSanitizer.js";
import {
  assertExpectedSecretFields,
  type ActionExecutionResult,
  type ActionExecutor,
  type ActionExecutorInput,
} from "../executorRegistry.js";

export class GetBatchStatusExecutor implements ActionExecutor {
  readonly handlerId = "admin_portal.get_batch_status";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const batchId = String(input.params.batch_id);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Reconciliation portal authentication failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Retrieved reconciliation status for batch '${batchId}'.`,
      data: {
        batch_id: batchId,
        ingestion_state: "FAILED_TRANSIENT",
        open_break_count: 3,
        last_attempt_utc: "2026-12-07T20:15:00Z",
      },
    };
  }
}

export class RetryFailedBatchExecutor implements ActionExecutor {
  readonly handlerId = "admin_portal.retry_failed_batch";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const batchId = String(input.params.batch_id);
    const reasonCode = String(input.params.reason_code);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Reconciliation portal authentication failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Re-queued reconciliation batch '${batchId}' (${reasonCode}).`,
      data: {
        batch_id: batchId,
        new_state: "QUEUED_FOR_RETRY",
        reason_code: reasonCode,
      },
    };
  }
}
