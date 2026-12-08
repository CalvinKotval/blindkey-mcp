import { TargetExecutionError } from "../../security/errorSanitizer.js";
import {
  assertExpectedSecretFields,
  type ActionExecutionResult,
  type ActionExecutor,
  type ActionExecutorInput,
} from "../executorRegistry.js";

async function assertCredentialsPresent(input: ActionExecutorInput): Promise<void> {
  await input.secret.withSecretBytes(async (secrets) => {
    try {
      assertExpectedSecretFields(secrets, input.target.secretRef.expectedFields);
    } catch {
      throw new TargetExecutionError(
        "TARGET_AUTH_FAILED",
        "Target credential validation failed.",
      );
    }
  });
}

export class VerifyPackageProvenanceExecutor implements ActionExecutor {
  readonly handlerId = "builders.verify_package_provenance";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const pkg = String(input.params.package_name);
    const version = String(input.params.version);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Verified SLSA provenance for '${pkg}@${version}'.`,
      data: {
        package_name: pkg,
        version,
        provenance_verified: true,
        registry_status: "SIGNED_INTERNAL",
      },
    };
  }
}

export class ListInternalPackagesExecutor implements ActionExecutor {
  readonly handlerId = "builders.list_internal_packages";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const scope = String(input.params.scope);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Listed internal packages under scope '${scope}'.`,
      data: {
        scope,
        packages: [`${scope}/payments-sdk`, `${scope}/telemetry-client`],
      },
    };
  }
}

export class RunSmokeCheckExecutor implements ActionExecutor {
  readonly handlerId = "builders.run_smoke_check";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const suite = String(input.params.endpoint_suite);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Staging smoke check '${suite}' passed.`,
      data: {
        endpoint_suite: suite,
        passed: 6,
        failed: 0,
      },
    };
  }
}

export class ResetTestSandboxExecutor implements ActionExecutor {
  readonly handlerId = "builders.reset_test_sandbox";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const sandboxId = String(input.params.sandbox_id);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Reset staging sandbox '${sandboxId}'.`,
      data: {
        sandbox_id: sandboxId,
        status: "CLEAN",
      },
    };
  }
}

export class RunMigrationDryRunExecutor implements ActionExecutor {
  readonly handlerId = "builders.run_migration_dry_run";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const migrationId = String(input.params.migration_id);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Dry-run validated migration '${migrationId}'.`,
      data: {
        migration_id: migrationId,
        destructive_ops: false,
        estimated_lock_ms: 15,
      },
    };
  }
}

export class ApplyStagingMigrationExecutor implements ActionExecutor {
  readonly handlerId = "builders.apply_staging_migration";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const migrationId = String(input.params.migration_id);
    const gitSha = String(input.params.git_sha);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Applied staging migration '${migrationId}' (commit ${gitSha}).`,
      data: {
        migration_id: migrationId,
        git_sha: gitSha,
        status: "APPLIED",
      },
    };
  }
}

export class GenerateWorkloadIdentityBindingExecutor implements ActionExecutor {
  readonly handlerId = "builders.generate_workload_identity_binding";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const appName = String(input.params.app_name);
    const namespace = String(input.params.namespace);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Generated secretless workload identity binding for '${namespace}/${appName}'.`,
      data: {
        app_name: appName,
        namespace,
        service_account: `${appName}-sa`,
        vault_auth_method: "kubernetes",
        static_secrets_created: false,
      },
    };
  }
}

export class RegisterAppSecretBindingExecutor implements ActionExecutor {
  readonly handlerId = "builders.register_app_secret_binding";

  async execute(input: ActionExecutorInput): Promise<ActionExecutionResult> {
    const appName = String(input.params.app_name);
    const namespace = String(input.params.namespace);
    const vaultRole = String(input.params.vault_role);
    await assertCredentialsPresent(input);

    return {
      ok: true,
      summary: `Registered Vault workload identity role '${vaultRole}' for '${namespace}/${appName}'.`,
      data: {
        app_name: appName,
        namespace,
        vault_role: vaultRole,
        binding_status: "ACTIVE",
      },
    };
  }
}
