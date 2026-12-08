import type { ActionDefinition, TargetDefinition } from "../registry/targetRegistry.js";
import type { SafeErrorCode } from "../security/errorSanitizer.js";
import type { SecretBox } from "../security/secretBox.js";

export interface ActionExecutionResult {
  readonly ok: boolean;
  readonly summary: string;
  readonly data?: Record<string, unknown>;
  readonly errorCode?: SafeErrorCode;
}

export interface ActionExecutorInput {
  readonly target: TargetDefinition;
  readonly action: ActionDefinition;
  readonly params: Record<string, unknown>;
  readonly secret: SecretBox;
  readonly correlationId: string;
  readonly signal?: AbortSignal;
}

export interface ActionExecutor {
  readonly handlerId: string;
  execute(input: ActionExecutorInput): Promise<ActionExecutionResult>;
}

export class ExecutorRegistry {
  readonly #executors = new Map<string, ActionExecutor>();

  register(executor: ActionExecutor): void {
    this.#executors.set(executor.handlerId, executor);
  }

  get(handlerId: string): ActionExecutor | undefined {
    return this.#executors.get(handlerId);
  }
}

export function assertExpectedSecretFields(
  secrets: Readonly<Record<string, Readonly<Uint8Array>>>,
  expectedFields: readonly string[],
): void {
  for (const field of expectedFields) {
    const val = secrets[field];
    if (!val || val.byteLength === 0) {
      throw new Error(`Missing required secret field '${field}'.`);
    }
  }
}
