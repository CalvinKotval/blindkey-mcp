import { randomUUID } from "node:crypto";
import type { TargetId } from "../registry/targetRegistry.js";
import { SecretProviderError } from "../security/errorSanitizer.js";
import { SecretBoxImpl } from "../security/secretBox.js";
import type { SecretLease, SecretProvider } from "./secretProvider.js";

export interface MockSecretEntry {
  readonly fields: Record<string, string>;
  readonly ttlSeconds: number;
  readonly renewable: boolean;
}

export interface MockProviderOptions {
  readonly overrides?: Record<TargetId, MockSecretEntry>;
  readonly failOnTarget?: Record<TargetId, "unavailable" | "fetch_failed">;
  readonly failOnRevoke?: boolean;
}

const DEFAULT_CANARY_SECRETS: Record<TargetId, MockSecretEntry> = {
  "corp-ad-readonly": {
    fields: {
      bind_dn: "cn=svc-blindkey-ad-ro,ou=ServiceAccounts,dc=corp,dc=internal",
      bind_password: "CANARY_AD_BIND_PW_9xK4mQ2zP7vL",
    },
    ttlSeconds: 300,
    renewable: false,
  },
  "recon-admin-portal": {
    fields: {
      api_token: "CANARY_RECON_BEARER_TOKEN_4fH8nR3wT6yJ",
    },
    ttlSeconds: 300,
    renewable: false,
  },
  "settlement-ledger-db": {
    fields: {
      username: "v-token-backoffice-ledger-ops-canary",
      password: "CANARY_DB_DYN_PASS_7cB5dM1qW9eZ",
    },
    ttlSeconds: 120,
    renewable: true,
  },
  "ach-clearing-gateway": {
    fields: {
      client_cert_pem:
        "-----BEGIN CERTIFICATE-----\nCANARYCERTDATA0000000000000000000000000000\n-----END CERTIFICATE-----",
      client_key_pem:
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC_CANARY_KEY_LINE_1\nCANARY_PRIVATE_KEY_INNER_BODY_SECRET_99887766554433221100AABBCCDDEEFF\n-----END PRIVATE KEY-----",
      api_key: "CANARY_ACH_API_KEY_8pV2sL6nX4kM",
    },
    ttlSeconds: 60,
    renewable: true,
  },
  // SDLC Builders catalog canary secrets
  "artifactory-npm-registry": {
    fields: {
      api_token: "CANARY_ARTIFACTORY_NPM_TOKEN_5mW9qZ2xK7vP",
    },
    ttlSeconds: 300,
    renewable: false,
  },
  "staging-payments-api": {
    fields: {
      api_key: "CANARY_STAGING_PAYMENTS_API_KEY_3nJ6rT8wH4yB",
    },
    ttlSeconds: 300,
    renewable: false,
  },
  "staging-ledger-db": {
    fields: {
      username: "v-token-sdlc-staging-ledger-canary",
      password: "CANARY_STG_DB_DYN_PASS_6vD2kP9mL5xQ",
    },
    ttlSeconds: 120,
    renewable: true,
  },
  "k8s-app-onboarding": {
    fields: {
      client_cert_pem:
        "-----BEGIN CERTIFICATE-----\nCANARYONBOARDCERT000000000000000000000000\n-----END CERTIFICATE-----",
      client_key_pem:
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC_CANARY_ONBOARD_KEY\nCANARY_ONBOARD_PRIVATE_KEY_BODY_11223344556677889900AABBCCDDEEFF\n-----END PRIVATE KEY-----",
      api_token: "CANARY_K8S_ONBOARD_TOKEN_9tR4wN7yC2mK",
    },
    ttlSeconds: 180,
    renewable: true,
  },
};

interface TrackedLease {
  readonly leaseId: string;
  readonly targetId: TargetId;
  readonly expiresAt: Date;
  revoked: boolean;
}

export class MockProvider implements SecretProvider {
  readonly #entries = new Map<TargetId, MockSecretEntry>();
  readonly #leases = new Map<string, TrackedLease>();
  readonly #callCounts = new Map<TargetId, number>();
  readonly #failOnTarget: Record<TargetId, "unavailable" | "fetch_failed">;
  readonly #failOnRevoke: boolean;

  constructor(options: MockProviderOptions = {}) {
    for (const [targetId, entry] of Object.entries(DEFAULT_CANARY_SECRETS)) {
      this.#entries.set(targetId, entry);
    }
    if (options.overrides) {
      for (const [targetId, entry] of Object.entries(options.overrides)) {
        this.#entries.set(targetId, entry);
      }
    }
    this.#failOnTarget = options.failOnTarget ?? {};
    this.#failOnRevoke = options.failOnRevoke ?? false;
  }

  async getCredential(
    targetId: TargetId,
    signal?: AbortSignal,
  ): Promise<SecretLease> {
    if (signal?.aborted) {
      throw new SecretProviderError("SECRET_STORE_UNAVAILABLE");
    }

    this.#callCounts.set(targetId, (this.#callCounts.get(targetId) ?? 0) + 1);

    const failure = this.#failOnTarget[targetId];
    if (failure === "unavailable") {
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Mock secret store unavailable.",
      );
    }
    if (failure === "fetch_failed") {
      throw new SecretProviderError(
        "SECRET_FETCH_FAILED",
        "Mock secret fetch failed.",
      );
    }

    const entry = this.#entries.get(targetId);
    if (!entry) {
      throw new SecretProviderError(
        "SECRET_FETCH_FAILED",
        "No secret configured for target.",
      );
    }

    const leaseId = `mock-lease-${randomUUID()}`;
    const expiresAt = new Date(Date.now() + entry.ttlSeconds * 1000);
    this.#leases.set(leaseId, {
      leaseId,
      targetId,
      expiresAt,
      revoked: false,
    });

    return {
      leaseId,
      targetId,
      renewable: entry.renewable,
      ttlSeconds: entry.ttlSeconds,
      expiresAt,
      secret: new SecretBoxImpl(entry.fields),
    };
  }

  async revokeLease(leaseId: string, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted || this.#failOnRevoke) {
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Mock lease revocation failed.",
      );
    }
    const tracked = this.#leases.get(leaseId);
    if (tracked) {
      tracked.revoked = true;
    }
  }

  async healthCheck(): Promise<{ healthy: boolean; backend: string }> {
    return { healthy: true, backend: "mock" };
  }

  getCallCount(targetId: TargetId): number {
    return this.#callCounts.get(targetId) ?? 0;
  }

  getTotalCallCount(): number {
    let total = 0;
    for (const count of this.#callCounts.values()) {
      total += count;
    }
    return total;
  }

  isLeaseRevoked(leaseId: string): boolean {
    return this.#leases.get(leaseId)?.revoked ?? false;
  }

  getActiveLeaseCount(): number {
    let active = 0;
    for (const lease of this.#leases.values()) {
      if (!lease.revoked) {
        active += 1;
      }
    }
    return active;
  }

  getIssuedLeaseIds(): string[] {
    return [...this.#leases.keys()];
  }
}
