import type { SecretRef, TargetId } from "../registry/targetRegistry.js";
import type { SecretBox } from "../security/secretBox.js";

export type LeaseId = string;

export interface SecretLease {
  readonly leaseId: LeaseId;
  readonly targetId: TargetId;
  readonly renewable: boolean;
  readonly ttlSeconds: number;
  readonly expiresAt: Date;
  readonly secret: SecretBox;
}

export interface TargetSecretResolver {
  getSecretRef(targetId: TargetId): SecretRef | undefined;
}

export interface SecretProvider {
  getCredential(targetId: TargetId, signal?: AbortSignal): Promise<SecretLease>;
  revokeLease(leaseId: LeaseId, signal?: AbortSignal): Promise<void>;
  healthCheck?(signal?: AbortSignal): Promise<{ healthy: boolean; backend: string }>;
}
