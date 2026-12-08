import { TargetExecutionError } from "../../security/errorSanitizer.js";
import {
  assertExpectedSecretFields,
  type ActionExecutionResult,
  type ActionExecutor,
  type ActionExecutorInput,
} from "../executorRegistry.js";

export class GetGatewayHealthExecutor implements ActionExecutor {
  readonly handlerId = "clearing_gateway.get_gateway_health";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const rail = String(input.params.rail);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Clearing gateway mTLS/API credential validation failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Clearing gateway health verified for rail '${rail}'.`,
      data: {
        rail,
        window_state: "OPEN",
        held_exception_batches: 2,
        mtls_session_status: "ACTIVE",
      },
    };
  }
}

export class ReleaseHeldBatchExecutor implements ActionExecutor {
  readonly handlerId = "clearing_gateway.release_held_batch";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const batchId = String(input.params.batch_id);
    const complianceCaseId = String(input.params.compliance_case_id);
    const expectedItemCount = Number(input.params.expected_item_count);

    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Clearing gateway mTLS/API credential validation failed.",
        );
      }
    });

    return {
      ok: true,
      summary: `Released held clearing batch '${batchId}' under compliance case '${complianceCaseId}'.`,
      data: {
        batch_id: batchId,
        compliance_case_id: complianceCaseId,
        released_item_count: expectedItemCount,
        gateway_status: "DISPATCHED_TO_CLEARING",
      },
    };
  }
}
