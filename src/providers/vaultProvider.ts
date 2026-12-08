import { readFile } from "node:fs/promises";
import type { TargetId } from "../registry/targetRegistry.js";
import { SecretProviderError } from "../security/errorSanitizer.js";
import { SecretBoxImpl, type SecretBox } from "../security/secretBox.js";
import type {
  SecretLease,
  SecretProvider,
  TargetSecretResolver,
} from "./secretProvider.js";

export type VaultAuthConfig =
  | {
      readonly method: "token";
      readonly token?: string;
      readonly tokenFile?: string;
    }
  | {
      readonly method: "approle";
      readonly mount?: string;
      readonly roleId: string;
      readonly secretId: string;
    }
  | {
      readonly method: "kubernetes";
      readonly mount?: string;
      readonly role: string;
      readonly jwtFile: string;
    };

export interface VaultProviderOptions {
  readonly address: string;
  readonly namespace?: string;
  readonly auth: VaultAuthConfig;
  readonly targetResolver: TargetSecretResolver;
  readonly requestTimeoutMs?: number;
  /** Default false: enforces HTTPS in production. Enable only for local loopback dev/tests. */
  readonly allowInsecureHttp?: boolean;
  readonly fetchImpl?: typeof fetch;
}

interface CachedAuthToken {
  readonly box: SecretBox;
  readonly expiresAtMs: number;
}

interface VaultKvV2Response {
  data?: {
    data?: Record<string, unknown>;
  };
}

interface VaultDynamicResponse {
  lease_id?: string;
  lease_duration?: number;
  renewable?: boolean;
  data?: Record<string, unknown>;
}

interface VaultLoginResponse {
  auth?: {
    client_token?: string;
    lease_duration?: number;
  };
}

export class VaultProvider implements SecretProvider {
  readonly #baseUrl: string;
  readonly #namespace?: string;
  readonly #auth: VaultAuthConfig;
  readonly #targetResolver: TargetSecretResolver;
  readonly #timeoutMs: number;
  readonly #fetchImpl: typeof fetch;
  #cachedAuthToken: CachedAuthToken | null = null;

  constructor(options: VaultProviderOptions) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(options.address);
    } catch {
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Invalid Vault server address configuration.",
      );
    }

    if (
      parsedUrl.protocol !== "https:" &&
      !(options.allowInsecureHttp === true && parsedUrl.protocol === "http:")
    ) {
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Vault server address must use HTTPS.",
      );
    }

    // Normalize trailing slash out
    this.#baseUrl = parsedUrl.toString().replace(/\/+$/, "");
    this.#namespace = options.namespace;
    this.#auth = options.auth;
    this.#targetResolver = options.targetResolver;
    this.#timeoutMs = options.requestTimeoutMs ?? 5000;
    this.#fetchImpl = options.fetchImpl ?? fetch;
  }

  async getCredential(
    targetId: TargetId,
    signal?: AbortSignal,
  ): Promise<SecretLease> {
    const secretRef = this.#targetResolver.getSecretRef(targetId);
    if (!secretRef) {
      throw new SecretProviderError(
        "SECRET_FETCH_FAILED",
        "No secret reference configured for requested target.",
      );
    }

    const tokenBox = await this.#getAuthTokenBox(signal);

    if (secretRef.engine === "kv-v2") {
      const apiPath = `/v1/${encodeURIComponent(secretRef.mount)}/data/${this.#encodeVaultPath(secretRef.path)}`;
      const payload = await this.#vaultRequest<VaultKvV2Response>(
        "GET",
        apiPath,
        tokenBox,
        undefined,
        signal,
      );

      const rawData = payload?.data?.data;
      if (!rawData || typeof rawData !== "object") {
        throw new SecretProviderError(
          "SECRET_FETCH_FAILED",
          "Vault KV v2 response did not contain secret data.",
        );
      }

      const secretFields = this.#extractExpectedFields(
        rawData,
        secretRef.expectedFields,
      );
      const ttlSeconds = secretRef.ttlSeconds ?? 300;
      return {
        leaseId: `kv2:${secretRef.mount}/${secretRef.path}`,
        targetId,
        renewable: false,
        ttlSeconds,
        expiresAt: new Date(Date.now() + ttlSeconds * 1000),
        secret: new SecretBoxImpl(secretFields),
      };
    }

    // Dynamic engines ("database" or "dynamic")
    const apiPath = `/v1/${encodeURIComponent(secretRef.mount)}/${this.#encodeVaultPath(secretRef.path)}`;
    const payload = await this.#vaultRequest<VaultDynamicResponse>(
      "GET",
      apiPath,
      tokenBox,
      undefined,
      signal,
    );

    if (!payload?.data || typeof payload.data !== "object" || !payload.lease_id) {
      throw new SecretProviderError(
        "SECRET_FETCH_FAILED",
        "Vault dynamic secret response missing lease_id or data.",
      );
    }

    const secretFields = this.#extractExpectedFields(
      payload.data,
      secretRef.expectedFields,
    );
    const ttlSeconds =
      typeof payload.lease_duration === "number" && payload.lease_duration > 0
        ? payload.lease_duration
        : (secretRef.ttlSeconds ?? 120);

    return {
      leaseId: payload.lease_id,
      targetId,
      renewable: Boolean(payload.renewable),
      ttlSeconds,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000),
      secret: new SecretBoxImpl(secretFields),
    };
  }

  async revokeLease(leaseId: string, signal?: AbortSignal): Promise<void> {
    // Static KV v2 paths have no Vault server-side lease to revoke
    if (!leaseId || leaseId.startsWith("kv2:")) {
      return;
    }

    const tokenBox = await this.#getAuthTokenBox(signal);
    await this.#vaultRequest<unknown>(
      "PUT",
      "/v1/sys/leases/revoke",
      tokenBox,
      { lease_id: leaseId },
      signal,
    );
  }

  async healthCheck(
    signal?: AbortSignal,
  ): Promise<{ healthy: boolean; backend: string }> {
    try {
      const url = `${this.#baseUrl}/v1/sys/health`;
      const combinedSignal = this.#combineSignal(signal);
      const res = await this.#fetchImpl(url, {
        method: "GET",
        redirect: "error",
        signal: combinedSignal,
        headers: this.#baseHeaders(),
      });
      // Vault sys/health returns 200 (active), 429 (standby), 472/473 (DR/perf standby)
      const healthy = res.status === 200 || res.status === 429;
      return { healthy, backend: "vault" };
    } catch {
      return { healthy: false, backend: "vault" };
    }
  }

  scrubAuthCache(): void {
    if (this.#cachedAuthToken) {
      this.#cachedAuthToken.box.scrub();
      this.#cachedAuthToken = null;
    }
  }

  #extractExpectedFields(
    rawData: Record<string, unknown>,
    expectedFields: readonly string[],
  ): Record<string, string> {
    const out: Record<string, string> = {};
    for (const field of expectedFields) {
      const val = rawData[field];
      if (typeof val !== "string" || val.length === 0) {
        throw new SecretProviderError(
          "SECRET_FETCH_FAILED",
          `Vault secret missing expected field '${field}'.`,
        );
      }
      out[field] = val;
    }
    return out;
  }

  #encodeVaultPath(path: string): string {
    return path
      .split("/")
      .filter((seg) => seg.length > 0)
      .map((seg) => encodeURIComponent(seg))
      .join("/");
  }

  #baseHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (this.#namespace) {
      headers["X-Vault-Namespace"] = this.#namespace;
    }
    return headers;
  }

  async #getAuthTokenBox(signal?: AbortSignal): Promise<SecretBox> {
    if (this.#auth.method === "token") {
      if (this.#cachedAuthToken && !this.#cachedAuthToken.box.isScrubbed) {
        return this.#cachedAuthToken.box;
      }
      let tokenValue = this.#auth.token;
      if (!tokenValue && this.#auth.tokenFile) {
        try {
          tokenValue = (await readFile(this.#auth.tokenFile, "utf8")).trim();
        } catch {
          throw new SecretProviderError(
            "SECRET_STORE_UNAVAILABLE",
            "Failed to read Vault token file.",
          );
        }
      }
      if (!tokenValue) {
        throw new SecretProviderError(
          "SECRET_STORE_UNAVAILABLE",
          "Vault token credential is not configured.",
        );
      }
      const box = new SecretBoxImpl({ token: tokenValue });
      this.#cachedAuthToken = {
        box,
        expiresAtMs: Number.POSITIVE_INFINITY,
      };
      return box;
    }

    // AppRole / Kubernetes auth with short-lived cached token
    if (
      this.#cachedAuthToken &&
      !this.#cachedAuthToken.box.isScrubbed &&
      Date.now() < this.#cachedAuthToken.expiresAtMs - 10_000
    ) {
      return this.#cachedAuthToken.box;
    }

    this.scrubAuthCache();

    let loginPath: string;
    let body: Record<string, string>;

    if (this.#auth.method === "approle") {
      const mount = encodeURIComponent(this.#auth.mount ?? "approle");
      loginPath = `/v1/auth/${mount}/login`;
      body = {
        role_id: this.#auth.roleId,
        secret_id: this.#auth.secretId,
      };
    } else {
      const mount = encodeURIComponent(this.#auth.mount ?? "kubernetes");
      loginPath = `/v1/auth/${mount}/login`;
      let jwt: string;
      try {
        jwt = (await readFile(this.#auth.jwtFile, "utf8")).trim();
      } catch {
        throw new SecretProviderError(
          "SECRET_STORE_UNAVAILABLE",
          "Failed to read Kubernetes service account JWT.",
        );
      }
      body = {
        role: this.#auth.role,
        jwt,
      };
    }

    const loginRes = await this.#vaultRequest<VaultLoginResponse>(
      "POST",
      loginPath,
      undefined,
      body,
      signal,
    );

    const clientToken = loginRes?.auth?.client_token;
    if (!clientToken) {
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Vault authentication did not return a client token.",
      );
    }

    const leaseDuration = loginRes.auth?.lease_duration ?? 300;
    const box = new SecretBoxImpl({ token: clientToken });
    this.#cachedAuthToken = {
      box,
      expiresAtMs: Date.now() + leaseDuration * 1000,
    };
    return box;
  }

  async #vaultRequest<T>(
    method: "GET" | "POST" | "PUT",
    apiPath: string,
    tokenBox: SecretBox | undefined,
    jsonBody?: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<T> {
    const url = `${this.#baseUrl}${apiPath}`;
    const combinedSignal = this.#combineSignal(signal);

    const doFetch = async (tokenStr?: string): Promise<Response> => {
      const headers = this.#baseHeaders();
      if (tokenStr) {
        headers["X-Vault-Token"] = tokenStr;
      }
      if (jsonBody !== undefined) {
        headers["Content-Type"] = "application/json";
      }
      return await this.#fetchImpl(url, {
        method,
        headers,
        body: jsonBody !== undefined ? JSON.stringify(jsonBody) : undefined,
        redirect: "error",
        signal: combinedSignal,
      });
    };

    let response: Response;
    try {
      if (tokenBox) {
        response = await tokenBox.withSecretBytes(async (secrets) => {
          const tokenBytes = secrets.token;
          const tokenStr = tokenBytes
            ? Buffer.from(
                tokenBytes.buffer,
                tokenBytes.byteOffset,
                tokenBytes.byteLength,
              ).toString("utf8")
            : undefined;
          return await doFetch(tokenStr);
        });
      } else {
        response = await doFetch(undefined);
      }
    } catch (err) {
      if (err instanceof SecretProviderError) {
        throw err;
      }
      // Never wrap or echo raw network/fetch error messages or request headers
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        "Unable to reach secret store endpoint.",
      );
    }

    if (!response.ok) {
      // Drain body safely without echoing any Vault response text or tokens
      try {
        await response.body?.cancel();
      } catch {
        // ignore cancel error
      }
      if (response.status === 401 || response.status === 403) {
        throw new SecretProviderError(
          "SECRET_FETCH_FAILED",
          `Secret store denied request (HTTP ${response.status}).`,
        );
      }
      if (response.status === 404) {
        throw new SecretProviderError(
          "SECRET_FETCH_FAILED",
          "Secret path not found in secret store (HTTP 404).",
        );
      }
      throw new SecretProviderError(
        "SECRET_STORE_UNAVAILABLE",
        `Secret store returned error status (HTTP ${response.status}).`,
      );
    }

    if (response.status === 204) {
      return {} as T;
    }

    try {
      return (await response.json()) as T;
    } catch {
      throw new SecretProviderError(
        "SECRET_FETCH_FAILED",
        "Secret store returned malformed JSON payload.",
      );
    }
  }

  #combineSignal(external?: AbortSignal): AbortSignal {
    const timeout = AbortSignal.timeout(this.#timeoutMs);
    if (!external) {
      return timeout;
    }
    return AbortSignal.any([external, timeout]);
  }
}
