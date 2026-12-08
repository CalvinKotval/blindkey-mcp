import { ExecutorRegistry } from "./executorRegistry.js";
import {
  GetBatchStatusExecutor,
  RetryFailedBatchExecutor,
} from "./handlers/adminPortal.js";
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
  registry.register(new LookupUserStatusExecutor());
  registry.register(new ListUserGroupsExecutor());
  registry.register(new GetBatchStatusExecutor());
  registry.register(new RetryFailedBatchExecutor());
  registry.register(new CheckSettlementRecordExecutor());
  registry.register(new ReprocessStuckEntryExecutor());
  registry.register(new GetGatewayHealthExecutor());
  registry.register(new ReleaseHeldBatchExecutor());
  return registry;
}
