import { ExecutorRegistry } from "./executorRegistry.js";
import {
  GetBatchStatusExecutor,
  RetryFailedBatchExecutor,
} from "./handlers/adminPortal.js";
import {
  ApplyStagingMigrationExecutor,
  GenerateWorkloadIdentityBindingExecutor,
  ListInternalPackagesExecutor,
  RegisterAppSecretBindingExecutor,
  ResetTestSandboxExecutor,
  RunMigrationDryRunExecutor,
  RunSmokeCheckExecutor,
  VerifyPackageProvenanceExecutor,
} from "./handlers/builders.js";
import {
  GetGatewayHealthExecutor,
  ReleaseHeldBatchExecutor,
} from "./handlers/clearingGateway.js";
import {
  CheckSettlementRecordExecutor,
  ReprocessStuckEntryExecutor,
} from "./handlers/database.js";
import {
  ListUserGroupsExecutor,
  LookupUserStatusExecutor,
} from "./handlers/directory.js";

export function createDefaultExecutorRegistry(): ExecutorRegistry {
  const registry = new ExecutorRegistry();
  // Back-office IT Ops executors
  registry.register(new LookupUserStatusExecutor());
  registry.register(new ListUserGroupsExecutor());
  registry.register(new GetBatchStatusExecutor());
  registry.register(new RetryFailedBatchExecutor());
  registry.register(new CheckSettlementRecordExecutor());
  registry.register(new ReprocessStuckEntryExecutor());
  registry.register(new GetGatewayHealthExecutor());
  registry.register(new ReleaseHeldBatchExecutor());

  // SDLC Builders executors
  registry.register(new VerifyPackageProvenanceExecutor());
  registry.register(new ListInternalPackagesExecutor());
  registry.register(new RunSmokeCheckExecutor());
  registry.register(new ResetTestSandboxExecutor());
  registry.register(new RunMigrationDryRunExecutor());
  registry.register(new ApplyStagingMigrationExecutor());
  registry.register(new GenerateWorkloadIdentityBindingExecutor());
  registry.register(new RegisterAppSecretBindingExecutor());
  return registry;
}
