import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import type { AuditLogger } from "../audit/auditLogger.js";
import type { SecretLease, SecretProvider } from "../providers/secretProvider.js";
import type { ProxyHttpMethod, RiskTier } from "../registry/schema.js";
import type {
  ProxyConfig,
  TargetDefinition,
  TargetId,
} from "../registry/targetRegistry.js";
import { BrokerSafeError } from "../security/errorSanitizer.js";
import { Redactor } from "../security/redactor.js";
import type { CallerContext } from "../server/callerContext.js";

export interface EphemeralProxyManagerOptions {
  readonly secretProvider: SecretProvider;
  readonly auditLogger: AuditLogger;
  readonly baseRedactor?: Redactor;
  readonly maxActiveSessionsPerCaller?: number;
  readonly upstreamTimeoutMs?: number;
  readonly maxBodyBytes?: number;
  /** Default 1000ms (1s). Override only in tests for fast deterministic TTL expiration. */
  readonly ttlScaleMs?: number;
  /** Default false. Allows HTTP upstream ONLY for explicit 127.0.0.1 loopback test overrides. */
  readonly allowInsecureLoopbackUpstream?: boolean;
  readonly upstreamOverrides?: ReadonlyMap<TargetId, string>;
}

export interface OpenProxySessionInput {
  readonly caller: CallerContext;
  readonly target: TargetDefinition;
  readonly proxyConfig: ProxyConfig;
  readonly effectiveRiskTier: RiskTier;
  readonly ttlSeconds: number;
  readonly correlationId: string;
  readonly changeTicketId?: string;
  readonly approvedBy?: string;
}

export interface ProxySessionSummary {
  readonly proxyId: string;
  readonly proxyUrl: string;
  readonly targetId: TargetId;
  readonly allowedMethods: readonly ProxyHttpMethod[];
  readonly allowedPathPrefixes: readonly string[];
  readonly expiresAt: string;
}

export interface ClosedProxySummary {
  readonly proxyId: string;
  readonly targetId: TargetId;
  readonly requestCount: number;
  readonly blockedRequestCount: number;
}

export type ProxyCloseReason =
  | "EXPLICIT_CLOSE"
  | "TTL_EXPIRED"
  | "SERVER_SHUTDOWN"
  | "OPEN_FAILED";

interface UpstreamDestination {
  readonly protocol: "https:" | "http:";
  readonly hostname: string;
  readonly port: number;
}

interface ActiveProxySession {
  readonly proxyId: string;
  readonly proxyUrl: string;
  readonly port: number;
  readonly caller: CallerContext;
  readonly target: TargetDefinition;
  readonly proxyConfig: ProxyConfig;
  readonly effectiveRiskTier: RiskTier;
  readonly correlationId: string;
  readonly changeTicketId?: string;
  readonly approvedBy?: string;
  readonly lease: SecretLease;
  readonly scopedRedactor: Redactor;
  readonly upstream: UpstreamDestination;
  readonly server: http.Server;
  readonly expiresAtMs: number;
  readonly expiresAtIso: string;
  timer: ReturnType<typeof setTimeout> | null;
  state: "ACTIVE" | "CLOSING" | "CLOSED";
  requestCount: number;
  blockedRequestCount: number;
  closePromise?: Promise<ClosedProxySummary>;
}

const STRIPPED_INBOUND_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "authorization",
  "x-vault-token",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-forwarded-proto",
  "x-original-url",
  "x-rewrite-url",
  "forwarded",
  "content-length",
]);

const STRIPPED_OUTBOUND_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "location",
  "authorization",
  "www-authenticate",
  "x-vault-token",
]);

const SENSITIVE_RESPONSE_HEADER_NAME =
  /secret|token|api[-_]?key|auth|passwd|password|credential/i;

export class EphemeralProxyManager {
  readonly #sessions = new Map<string, ActiveProxySession>();
  readonly #secretProvider: SecretProvider;
  readonly #auditLogger: AuditLogger;
  readonly #baseRedactor: Redactor;
  readonly #maxActiveSessionsPerCaller: number;
  readonly #upstreamTimeoutMs: number;
  readonly #maxBodyBytes: number;
  readonly #ttlScaleMs: number;
  readonly #allowInsecureLoopbackUpstream: boolean;
  readonly #upstreamOverrides?: ReadonlyMap<TargetId, string>;

  constructor(options: EphemeralProxyManagerOptions) {
    this.#secretProvider = options.secretProvider;
    this.#auditLogger = options.auditLogger;
    this.#baseRedactor = options.baseRedactor ?? new Redactor();
    this.#maxActiveSessionsPerCaller = options.maxActiveSessionsPerCaller ?? 5;
    this.#upstreamTimeoutMs = options.upstreamTimeoutMs ?? 10_000;
    this.#maxBodyBytes = options.maxBodyBytes ?? 5 * 1024 * 1024;
    this.#ttlScaleMs = options.ttlScaleMs ?? 1000;
    this.#allowInsecureLoopbackUpstream =
      options.allowInsecureLoopbackUpstream ?? false;
    this.#upstreamOverrides = options.upstreamOverrides;
  }

  getActiveSessionCount(): number {
    let count = 0;
    for (const s of this.#sessions.values()) {
      if (s.state === "ACTIVE") {
        count += 1;
      }
    }
    return count;
  }

  isSessionActive(proxyId: string): boolean {
    const s = this.#sessions.get(proxyId);
    return Boolean(s && s.state === "ACTIVE" && Date.now() < s.expiresAtMs);
  }

  async openSession(
    input: OpenProxySessionInput,
  ): Promise<ProxySessionSummary> {
    let callerActive = 0;
    for (const session of this.#sessions.values()) {
      if (
        session.state === "ACTIVE" &&
        session.caller.actor === input.caller.actor
      ) {
        callerActive += 1;
      }
    }
    if (callerActive >= this.#maxActiveSessionsPerCaller) {
      throw new BrokerSafeError(
        "POLICY_DENIED",
        `Caller has reached the maximum concurrent ephemeral proxy limit (${this.#maxActiveSessionsPerCaller}).`,
      );
    }

    const upstream = this.#resolveUpstream(input.target);
    const lease = await this.#secretProvider.getCredential(
      input.target.targetId,
    );
    const scopedRedactor = this.#baseRedactor.createScope();
    lease.secret.registerForRedaction((rawBytes) => {
      scopedRedactor.registerSecretBytes(rawBytes);
    });

    const proxyId = `pxy_${randomUUID()}`;
    const ttlMs = input.ttlSeconds * this.#ttlScaleMs;
    const expiresAtMs = Date.now() + ttlMs;
    const expiresAtIso = new Date(expiresAtMs).toISOString();

    let session!: ActiveProxySession;

    const server = http.createServer((req, res) => {
      void this.#handleProxyRequest(session, req, res);
    });

    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.removeListener("error", reject);
          resolve();
        });
      });
    } catch {
      lease.secret.scrub();
      scopedRedactor.clearEphemeral();
      try {
        await this.#secretProvider.revokeLease(lease.leaseId);
      } catch {
        // best-effort cleanup
      }
      throw new BrokerSafeError(
        "INTERNAL_ERROR",
        "Failed to bind local ephemeral proxy listener.",
      );
    }

    const addr = server.address() as AddressInfo;
    const proxyUrl = `http://127.0.0.1:${addr.port}`;

    session = {
      proxyId,
      proxyUrl,
      port: addr.port,
      caller: input.caller,
      target: input.target,
      proxyConfig: input.proxyConfig,
      effectiveRiskTier: input.effectiveRiskTier,
      correlationId: input.correlationId,
      changeTicketId: input.changeTicketId,
      approvedBy: input.approvedBy,
      lease,
      scopedRedactor,
      upstream,
      server,
      expiresAtMs,
      expiresAtIso,
      timer: null,
      state: "ACTIVE",
      requestCount: 0,
      blockedRequestCount: 0,
    };

    session.timer = setTimeout(() => {
      void this.closeSession(proxyId, "TTL_EXPIRED");
    }, ttlMs);
    session.timer.unref();

    this.#sessions.set(proxyId, session);

    try {
      await this.#auditLogger.record(
        {
          correlation_id: input.correlationId,
          actor: input.caller.actor,
          agent_id: input.caller.agentId,
          target_id: input.target.targetId,
          action: "ephemeral_proxy:open",
          risk_tier: input.effectiveRiskTier,
          change_ticket_id: input.changeTicketId ?? null,
          policy_decision: "ALLOW",
          result_status: "SUCCESS",
          approved_by: input.approvedBy ?? null,
          lease_id: lease.leaseId,
          metadata: {
            proxy_id: proxyId,
            ttl_seconds: input.ttlSeconds,
            expires_at: expiresAtIso,
          },
        },
        scopedRedactor,
      );
    } catch (err) {
      await this.closeSession(proxyId, "OPEN_FAILED");
      throw err;
    }

    return {
      proxyId,
      proxyUrl,
      targetId: input.target.targetId,
      allowedMethods: input.proxyConfig.allowedMethods,
      allowedPathPrefixes: input.proxyConfig.allowedPathPrefixes,
      expiresAt: expiresAtIso,
    };
  }

  async closeSession(
    proxyId: string,
    reason: ProxyCloseReason,
    requestingCaller?: CallerContext,
  ): Promise<ClosedProxySummary> {
    const session = this.#sessions.get(proxyId);
    if (!session) {
      throw new BrokerSafeError(
        "TARGET_NOT_FOUND",
        "Ephemeral proxy session was not found or already closed.",
      );
    }

    if (
      requestingCaller &&
      requestingCaller.actor !== session.caller.actor
    ) {
      throw new BrokerSafeError(
        "POLICY_DENIED",
        "Caller is not authorized to close another caller's proxy session.",
      );
    }

    if (session.closePromise) {
      return await session.closePromise;
    }

    session.state = "CLOSING";
    if (session.timer) {
      clearTimeout(session.timer);
      session.timer = null;
    }

    session.closePromise = (async (): Promise<ClosedProxySummary> => {
      try {
        await new Promise<void>((resolve) => {
          session.server.close(() => resolve());
          if (typeof session.server.closeAllConnections === "function") {
            session.server.closeAllConnections();
          }
        });
      } finally {
        session.state = "CLOSED";
        session.lease.secret.scrub();
        this.#sessions.delete(proxyId);
      }

      try {
        await this.#secretProvider.revokeLease(session.lease.leaseId);
      } catch {
        try {
          await this.#auditLogger.record(
            {
              correlation_id: session.correlationId,
              actor: session.caller.actor,
              agent_id: session.caller.agentId,
              target_id: session.target.targetId,
              action: "ephemeral_proxy:lease_revoke",
              risk_tier: session.effectiveRiskTier,
              change_ticket_id: session.changeTicketId ?? null,
              policy_decision: "ALLOW",
              result_status: "FAILED",
              lease_id: session.lease.leaseId,
              metadata: {
                proxy_id: session.proxyId,
                severity: "HIGH",
                warning: "Failed to revoke proxy secret lease during teardown.",
              },
            },
            session.scopedRedactor,
          );
        } catch {
          // ignore secondary audit error during teardown
        }
      }

      if (reason !== "OPEN_FAILED") {
        try {
          await this.#auditLogger.record(
            {
              correlation_id: session.correlationId,
              actor: session.caller.actor,
              agent_id: session.caller.agentId,
              target_id: session.target.targetId,
              action: "ephemeral_proxy:close",
              risk_tier: session.effectiveRiskTier,
              change_ticket_id: session.changeTicketId ?? null,
              policy_decision: "ALLOW",
              result_status: "SUCCESS",
              lease_id: session.lease.leaseId,
              metadata: {
                proxy_id: session.proxyId,
                close_reason: reason,
                request_count: session.requestCount,
                blocked_request_count: session.blockedRequestCount,
              },
            },
            session.scopedRedactor,
          );
        } catch {
          // do not leak unclosed state if close audit fails
        }
      }

      session.scopedRedactor.clearEphemeral();

      return {
        proxyId: session.proxyId,
        targetId: session.target.targetId,
        requestCount: session.requestCount,
        blockedRequestCount: session.blockedRequestCount,
      };
    })();

    return await session.closePromise;
  }

  async closeAll(reason: ProxyCloseReason = "SERVER_SHUTDOWN"): Promise<void> {
    const ids = [...this.#sessions.keys()];
    await Promise.allSettled(ids.map((id) => this.closeSession(id, reason)));
  }

  #resolveUpstream(target: TargetDefinition): UpstreamDestination {
    const override = this.#upstreamOverrides?.get(target.targetId);
    if (override) {
      if (!this.#allowInsecureLoopbackUpstream) {
        throw new BrokerSafeError(
          "INTERNAL_ERROR",
          "Upstream overrides are disabled.",
        );
      }
      const parsed = new URL(override);
      if (parsed.hostname !== "127.0.0.1") {
        throw new BrokerSafeError(
          "INTERNAL_ERROR",
          "Loopback upstream overrides must target 127.0.0.1.",
        );
      }
      return {
        protocol: parsed.protocol === "http:" ? "http:" : "https:",
        hostname: parsed.hostname,
        port: Number(parsed.port || (parsed.protocol === "http:" ? 80 : 443)),
      };
    }

    return {
      protocol: "https:",
      hostname: target.endpoint.host,
      port: target.endpoint.port,
    };
  }

  async #handleProxyRequest(
    session: ActiveProxySession,
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    if (session.state !== "ACTIVE" || Date.now() >= session.expiresAtMs) {
      this.#sendJsonError(res, 410, "PROXY_EXPIRED", "Ephemeral proxy session has expired or closed.");
      void this.closeSession(session.proxyId, "TTL_EXPIRED");
      return;
    }

    const method = (req.method ?? "GET").toUpperCase();
    if (method === "CONNECT") {
      await this.#recordBlocked(session, method, "/", "SSRF_BLOCKED");
      this.#sendJsonError(res, 405, "SSRF_BLOCKED", "HTTP CONNECT tunneling is forbidden.");
      return;
    }

    const rawUrl = req.url ?? "";
    // SSRF Guard 1: reject absolute URIs, protocol-relative paths, or control/backslash characters
    if (
      !rawUrl.startsWith("/") ||
      rawUrl.startsWith("//") ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl) ||
      /[\r\n\0\\]/.test(rawUrl)
    ) {
      await this.#recordBlocked(session, method, "<invalid-url>", "SSRF_BLOCKED");
      this.#sendJsonError(
        res,
        400,
        "SSRF_BLOCKED",
        "Absolute URLs and authority overrides are blocked.",
      );
      return;
    }

    // SSRF Guard 2: reject Host header overrides targeting anything other than the local proxy
    const hostHeader = req.headers.host;
    if (hostHeader !== undefined) {
      const normalizedHost = hostHeader.trim().toLowerCase();
      const allowedHosts = new Set([
        `127.0.0.1:${session.port}`,
        `localhost:${session.port}`,
      ]);
      if (!allowedHosts.has(normalizedHost)) {
        await this.#recordBlocked(session, method, rawUrl, "HOST_OVERRIDE_BLOCKED");
        this.#sendJsonError(
          res,
          400,
          "HOST_OVERRIDE_BLOCKED",
          "Host header override is blocked.",
        );
        return;
      }
    }

    // Path traversal & prefix guard
    const pathPart = rawUrl.split("?")[0] ?? rawUrl;
    if (
      pathPart.includes("..") ||
      /%2e/i.test(pathPart) ||
      /%00/i.test(rawUrl)
    ) {
      await this.#recordBlocked(session, method, "<traversal>", "PATH_TRAVERSAL_BLOCKED");
      this.#sendJsonError(
        res,
        400,
        "PATH_TRAVERSAL_BLOCKED",
        "Path traversal sequences are blocked.",
      );
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      await this.#recordBlocked(session, method, "<malformed>", "INVALID_REQUEST");
      this.#sendJsonError(res, 400, "INVALID_REQUEST", "Malformed request path.");
      return;
    }

    const prefixAllowed = session.proxyConfig.allowedPathPrefixes.some((prefix) =>
      parsedUrl.pathname.startsWith(prefix),
    );
    if (!prefixAllowed) {
      await this.#recordBlocked(
        session,
        method,
        parsedUrl.pathname,
        "PATH_NOT_ALLOWED",
      );
      this.#sendJsonError(
        res,
        403,
        "PATH_NOT_ALLOWED",
        "Requested path prefix is outside the target allow-list.",
      );
      return;
    }

    // HTTP Method guard
    if (
      !session.proxyConfig.allowedMethods.includes(method as ProxyHttpMethod)
    ) {
      await this.#recordBlocked(
        session,
        method,
        parsedUrl.pathname,
        "METHOD_NOT_ALLOWED",
      );
      this.#sendJsonError(
        res,
        405,
        "METHOD_NOT_ALLOWED",
        `HTTP method '${method}' is not allowed on this target.`,
      );
      return;
    }

    let requestBody: Buffer;
    try {
      requestBody = await this.#readStreamWithLimit(req, this.#maxBodyBytes);
    } catch (err) {
      const code =
        err instanceof Error && err.message === "BODY_TOO_LARGE"
          ? 413
          : 400;
      this.#sendJsonError(
        res,
        code,
        code === 413 ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST",
        code === 413
          ? "Request body exceeds proxy size limit."
          : "Failed to read request body.",
      );
      return;
    }

    // Re-check expiry after async body read
    if (session.state !== "ACTIVE" || Date.now() >= session.expiresAtMs) {
      this.#sendJsonError(res, 410, "PROXY_EXPIRED", "Ephemeral proxy session has expired or closed.");
      void this.closeSession(session.proxyId, "TTL_EXPIRED");
      return;
    }

    session.requestCount += 1;

    try {
      await this.#forwardToPinnedUpstream(
        session,
        method,
        parsedUrl.pathname + parsedUrl.search,
        parsedUrl.pathname,
        req.headers,
        requestBody,
        res,
      );
    } catch {
      if (!res.headersSent) {
        this.#sendJsonError(
          res,
          502,
          "TARGET_UNREACHABLE",
          "Upstream target request failed.",
        );
      }
    }
  }

  async #forwardToPinnedUpstream(
    session: ActiveProxySession,
    method: string,
    outboundPathWithQuery: string,
    auditPathOnly: string,
    inboundHeaders: http.IncomingHttpHeaders,
    requestBody: Buffer,
    res: http.ServerResponse,
  ): Promise<void> {
    const outboundHeaders: Record<string, string | string[]> = {};
    const authHeaderLower =
      session.proxyConfig.authInjection.type === "header" ||
      session.proxyConfig.authInjection.type === "mtls_and_header"
        ? session.proxyConfig.authInjection.headerName.toLowerCase()
        : undefined;

    for (const [rawName, val] of Object.entries(inboundHeaders)) {
      const name = rawName.toLowerCase();
      if (
        val === undefined ||
        STRIPPED_INBOUND_HEADERS.has(name) ||
        name === authHeaderLower
      ) {
        continue;
      }
      outboundHeaders[name] = val;
    }

    const defaultPort = session.upstream.protocol === "https:" ? 443 : 80;
    outboundHeaders["host"] =
      session.upstream.port === defaultPort
        ? session.upstream.hostname
        : `${session.upstream.hostname}:${session.upstream.port}`;

    if (requestBody.byteLength > 0) {
      outboundHeaders["content-length"] = String(requestBody.byteLength);
    }

    // Inject credentials strictly on the outbound wire inside SecretBox boundary
    let clientCert: Buffer | undefined;
    let clientKey: Buffer | undefined;

    await session.lease.secret.withSecretBytes((secrets) => {
      const readField = (fieldName: string): string => {
        const bytes = secrets[fieldName];
        if (!bytes || bytes.byteLength === 0) {
          throw new BrokerSafeError(
            "SECRET_FETCH_FAILED",
            `Missing proxy credential field '${fieldName}'.`,
          );
        }
        return Buffer.from(
          bytes.buffer,
          bytes.byteOffset,
          bytes.byteLength,
        ).toString("utf8");
      };

      const readFieldBuffer = (fieldName: string): Buffer => {
        const bytes = secrets[fieldName];
        if (!bytes || bytes.byteLength === 0) {
          throw new BrokerSafeError(
            "SECRET_FETCH_FAILED",
            `Missing proxy mTLS credential field '${fieldName}'.`,
          );
        }
        return Buffer.from(
          bytes.buffer,
          bytes.byteOffset,
          bytes.byteLength,
        );
      };

      const ai = session.proxyConfig.authInjection;
      switch (ai.type) {
        case "bearer":
          outboundHeaders["authorization"] = `Bearer ${readField(ai.field)}`;
          break;
        case "header":
          outboundHeaders[ai.headerName.toLowerCase()] = readField(ai.field);
          break;
        case "basic": {
          const encoded = Buffer.from(
            `${readField(ai.usernameField)}:${readField(ai.passwordField)}`,
            "utf8",
          ).toString("base64");
          outboundHeaders["authorization"] = `Basic ${encoded}`;
          break;
        }
        case "mtls_and_bearer":
          clientCert = readFieldBuffer(ai.certField);
          clientKey = readFieldBuffer(ai.keyField);
          outboundHeaders["authorization"] = `Bearer ${readField(ai.tokenField)}`;
          break;
        case "mtls_and_header":
          clientCert = readFieldBuffer(ai.certField);
          clientKey = readFieldBuffer(ai.keyField);
          outboundHeaders[ai.headerName.toLowerCase()] = readField(ai.field);
          break;
      }
    });

    await new Promise<void>((resolve) => {
      const handleUpstreamResponse = (upstreamRes: http.IncomingMessage) => {
        const status = upstreamRes.statusCode ?? 502;

        // Block ALL upstream redirects (anti-SSRF)
        if (status >= 300 && status < 400) {
          upstreamRes.resume();
          upstreamRes.destroy();
          void this.#recordBlocked(
            session,
            method,
            auditPathOnly,
            "UPSTREAM_REDIRECT_BLOCKED",
          );
          this.#sendJsonError(
            res,
            502,
            "UPSTREAM_REDIRECT_BLOCKED",
            "Upstream redirects are blocked by security policy.",
          );
          resolve();
          return;
        }

        void (async () => {
          try {
            const rawRespBody = await this.#readStreamWithLimit(
              upstreamRes,
              this.#maxBodyBytes,
            );
            const redactedText = session.scopedRedactor.redactString(
              rawRespBody.toString("utf8"),
            );
            const safeRespBody = Buffer.from(redactedText, "utf8");

            const safeRespHeaders: Record<string, string | string[]> = {};
            for (const [rawKey, rawVal] of Object.entries(upstreamRes.headers)) {
              const key = rawKey.toLowerCase();
              if (
                rawVal === undefined ||
                STRIPPED_OUTBOUND_RESPONSE_HEADERS.has(key) ||
                SENSITIVE_RESPONSE_HEADER_NAME.test(key)
              ) {
                continue;
              }
              if (Array.isArray(rawVal)) {
                safeRespHeaders[key] = rawVal.map((v) =>
                  session.scopedRedactor.redactString(v),
                );
              } else {
                safeRespHeaders[key] = session.scopedRedactor.redactString(rawVal);
              }
            }
            safeRespHeaders["content-length"] = String(safeRespBody.byteLength);

            try {
              await this.#auditLogger.record(
                {
                  correlation_id: session.correlationId,
                  actor: session.caller.actor,
                  agent_id: session.caller.agentId,
                  target_id: session.target.targetId,
                  action: "ephemeral_proxy:request",
                  risk_tier: session.effectiveRiskTier,
                  change_ticket_id: session.changeTicketId ?? null,
                  policy_decision: "ALLOW",
                  result_status: status < 500 ? "SUCCESS" : "FAILED",
                  lease_id: session.lease.leaseId,
                  metadata: {
                    proxy_id: session.proxyId,
                    method,
                    path: auditPathOnly,
                    status_code: status,
                  },
                },
                session.scopedRedactor,
              );
            } catch {
              this.#sendJsonError(
                res,
                500,
                "AUDIT_FAILURE",
                "Audit log persistence failed; proxy response aborted.",
              );
              resolve();
              return;
            }

            res.writeHead(status, safeRespHeaders);
            res.end(safeRespBody);
            resolve();
          } catch {
            this.#sendJsonError(
              res,
              502,
              "UPSTREAM_RESPONSE_ERROR",
              "Failed to process upstream response safely.",
            );
            resolve();
          }
        })();
      };

      const upstreamReq =
        session.upstream.protocol === "https:"
          ? https.request(
              {
                hostname: session.upstream.hostname,
                port: session.upstream.port,
                path: outboundPathWithQuery,
                method,
                headers: outboundHeaders,
                rejectUnauthorized: true,
                cert: clientCert,
                key: clientKey,
                timeout: this.#upstreamTimeoutMs,
              },
              handleUpstreamResponse,
            )
          : http.request(
              {
                hostname: session.upstream.hostname,
                port: session.upstream.port,
                path: outboundPathWithQuery,
                method,
                headers: outboundHeaders,
                timeout: this.#upstreamTimeoutMs,
              },
              handleUpstreamResponse,
            );

      upstreamReq.on("timeout", () => {
        upstreamReq.destroy();
        void this.#auditLogger
          .record(
            {
              correlation_id: session.correlationId,
              actor: session.caller.actor,
              agent_id: session.caller.agentId,
              target_id: session.target.targetId,
              action: "ephemeral_proxy:request",
              risk_tier: session.effectiveRiskTier,
              change_ticket_id: session.changeTicketId ?? null,
              policy_decision: "ALLOW",
              result_status: "FAILED",
              lease_id: session.lease.leaseId,
              metadata: {
                proxy_id: session.proxyId,
                method,
                path: auditPathOnly,
                error_code: "UPSTREAM_TIMEOUT",
              },
            },
            session.scopedRedactor,
          )
          .catch(() => {});
        if (!res.headersSent) {
          this.#sendJsonError(
            res,
            504,
            "UPSTREAM_TIMEOUT",
            "Upstream target request timed out.",
          );
        }
        resolve();
      });

      upstreamReq.on("error", () => {
        void this.#auditLogger
          .record(
            {
              correlation_id: session.correlationId,
              actor: session.caller.actor,
              agent_id: session.caller.agentId,
              target_id: session.target.targetId,
              action: "ephemeral_proxy:request",
              risk_tier: session.effectiveRiskTier,
              change_ticket_id: session.changeTicketId ?? null,
              policy_decision: "ALLOW",
              result_status: "FAILED",
              lease_id: session.lease.leaseId,
              metadata: {
                proxy_id: session.proxyId,
                method,
                path: auditPathOnly,
                error_code: "TARGET_UNREACHABLE",
              },
            },
            session.scopedRedactor,
          )
          .catch(() => {});
        if (!res.headersSent) {
          this.#sendJsonError(
            res,
            502,
            "TARGET_UNREACHABLE",
            "Upstream target is unreachable.",
          );
        }
        resolve();
      });

      if (requestBody.byteLength > 0) {
        upstreamReq.write(requestBody);
      }
      upstreamReq.end();
    });
  }

  async #recordBlocked(
    session: ActiveProxySession,
    method: string,
    path: string,
    reasonCode: string,
  ): Promise<void> {
    session.blockedRequestCount += 1;
    try {
      await this.#auditLogger.record(
        {
          correlation_id: session.correlationId,
          actor: session.caller.actor,
          agent_id: session.caller.agentId,
          target_id: session.target.targetId,
          action: "ephemeral_proxy:request",
          risk_tier: session.effectiveRiskTier,
          change_ticket_id: session.changeTicketId ?? null,
          policy_decision: "DENY",
          deny_reason_code: reasonCode,
          result_status: "DENIED",
          lease_id: session.lease.leaseId,
          metadata: {
            proxy_id: session.proxyId,
            method,
            path,
          },
        },
        session.scopedRedactor,
      );
    } catch {
      // keep blocking response deterministic
    }
  }

  async #readStreamWithLimit(
    stream: NodeJS.ReadableStream,
    limitBytes: number,
  ): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > limitBytes) {
        throw new Error("BODY_TOO_LARGE");
      }
      chunks.push(buf);
    }
    return chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks);
  }

  #sendJsonError(
    res: http.ServerResponse,
    statusCode: number,
    errorCode: string,
    message: string,
  ): void {
    if (res.headersSent) {
      return;
    }
    const payload = Buffer.from(
      JSON.stringify({ error_code: errorCode, message }),
      "utf8",
    );
    res.writeHead(statusCode, {
      "Content-Type": "application/json",
      "Content-Length": String(payload.byteLength),
    });
    res.end(payload);
  }
}
