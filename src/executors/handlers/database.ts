import { TargetExecutionError } from "../../security/errorSanitizer.js";
import {
  assertExpectedSecretFields,
  type ActionExecutionResult,
  type ActionExecutor,
  type ActionExecutorInput,
} from "../executorRegistry.js";

export class CheckSettlementRecordExecutor implements ActionExecutor {
  readonly handlerId = "database.check_settlement_record";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const settlementId = String(input.params.settlement_id);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Database credential validation failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Queried settlement record '${settlementId}'.`,
      data: {
        settlement_id: settlementId,
        status: "STUCK",
        currency: "USD",
        retry_count: 1,
        updated_at_utc: "2026-12-07T19:40:12Z",
      },
    };
  }
}

export class ReprocessStuckEntryExecutor implements ActionExecutor {
  readonly handlerId = "database.reprocess_stuck_entry";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const settlementId = String(input.params.settlement_id);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Database credential validation failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Transitioned settlement '${settlementId}' from STUCK to PENDING_RETRY.`,
      data: {
        settlement_id: settlementId,
        previous_status: "STUCK",
        new_status: "PENDING_RETRY",
        rows_affected: 1,
      },
    };
  }
}
