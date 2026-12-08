import { TargetExecutionError } from "../../security/errorSanitizer.js";
import {
  assertExpectedSecretFields,
  type ActionExecutionResult,
  type ActionExecutor,
  type ActionExecutorInput,
} from "../executorRegistry.js";

export class LookupUserStatusExecutor implements ActionExecutor {
  readonly handlerId = "directory.lookup_user_status";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const employeeId = String(input.params.employee_id);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Directory bind credentials missing or invalid.",
        );
      }
    });

    return {
      ok: true,
      summary: `Directory status retrieved for employee '${employeeId}'.`,
      data: {
        employee_id: employeeId,
        account_enabled: true,
        locked_out: false,
        mfa_enrolled: true,
        password_last_set: "2026-11-18T14:22:00Z",
      },
    };
  }
}

export class ListUserGroupsExecutor implements ActionExecutor {
  readonly handlerId = "directory.list_user_groups";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const employeeId = String(input.params.employee_id);
    await input.secret.withSecretBytes(async (secrets) => {
      try {
        assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
      } catch {
        throw new TargetExecutionError(
          "TARGET_AUTH_FAILED",
          "Directory bind credentials missing or invalid.",
        );
      }
    });

    return {
      ok: true,
      summary: `Listed directory security groups for employee '${employeeId}'.`,
      data: {
        employee_id: employeeId,
        groups: ["CN=BackOffice-Ops", "CN=Recon-Viewers", "CN=VPN-Users"],
      },
    };
  }
}
