// Client-side dynamic redaction engine mirroring Blindkey's Redactor
function redactWithCanaries(input, canaries) {
  let out = input;
  const variants = new Set();

  for (const secret of canaries) {
    if (!secret || secret.length < 4) continue;
    variants.add(secret);
    const bytes = new TextEncoder().encode(secret);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    variants.add(btoa(bin));
    variants.add(
      Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""),
    );
    variants.add(encodeURIComponent(secret));
  }

  const sorted = [...variants].sort((a, b) => b.length - a.length);
  for (const v of sorted) {
    if (out.includes(v)) {
      out = out.split(v).join("[REDACTED]");
    }
  }

  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    "[REDACTED_PEM_PRIVATE_KEY]",
  );
  out = out.replace(/\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{12,}\b/g, "[REDACTED]");
  out = out.replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/g,
    "$1[REDACTED]$3",
  );
  out = out.replace(
    /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi,
    "$1 [REDACTED]",
  );
  return out;
}

const VAULT_BACKENDS = {
  vault: {
    label: "HashiCorp Vault / OpenBao",
    leasePrefix: "kv2:secret/",
    dbLease: "database/creds/backoffice-ledger-ops/9f2a",
  },
  cyberark: {
    label: "CyberArk CCP / Conjur",
    leasePrefix: "cyberark:Safe=AI-Ops/",
    dbLease: "cyberark:ephemeral-db-lease-841c",
  },
  kms: {
    label: "AWS / Azure KMS",
    leasePrefix: "aws-sm:arn:aws:secretsmanager:us-east-1:",
    dbLease: "aws-rds-iam-token-120s-7d3e",
  },
  cli: {
    label: "1Password / Bitwarden CLI",
    leasePrefix: "op://Engineering-Vault/",
    dbLease: "bw-session-lease-4a19",
  },
};

const ROLE_TARGETS = {
  "builder-readonly": [
    {
      target_id: "artifactory-npm-registry",
      risk_tier: "low",
      proxy_supported: true,
      allowed_actions: ["verify_package_provenance", "list_internal_packages"],
    },
  ],
  "builder-dev": [
    {
      target_id: "artifactory-npm-registry",
      risk_tier: "low",
      proxy_supported: true,
      allowed_actions: ["verify_package_provenance", "list_internal_packages"],
    },
    {
      target_id: "staging-payments-api",
      risk_tier: "medium",
      proxy_supported: true,
      allowed_actions: ["run_smoke_check", "reset_test_sandbox"],
    },
    {
      target_id: "staging-ledger-db",
      risk_tier: "medium",
      proxy_supported: false,
      allowed_actions: ["run_migration_dry_run", "apply_staging_migration"],
    },
  ],
  "backoffice-ops": [
    {
      target_id: "corp-ad-readonly",
      risk_tier: "low",
      proxy_supported: false,
      allowed_actions: ["lookup_user_status", "list_user_groups"],
    },
    {
      target_id: "recon-admin-portal",
      risk_tier: "medium",
      proxy_supported: true,
      allowed_actions: ["get_batch_status", "retry_failed_batch"],
    },
    {
      target_id: "settlement-ledger-db",
      risk_tier: "medium",
      proxy_supported: false,
      allowed_actions: ["check_settlement_record", "reprocess_stuck_entry"],
    },
  ],
  "platform-admin": [
    { target_id: "artifactory-npm-registry", risk_tier: "low", proxy_supported: true },
    { target_id: "staging-payments-api", risk_tier: "medium", proxy_supported: true },
    { target_id: "staging-ledger-db", risk_tier: "medium", proxy_supported: false },
    { target_id: "k8s-app-onboarding", risk_tier: "high", proxy_supported: true },
    { target_id: "corp-ad-readonly", risk_tier: "low", proxy_supported: false },
    { target_id: "recon-admin-portal", risk_tier: "medium", proxy_supported: true },
    { target_id: "settlement-ledger-db", risk_tier: "medium", proxy_supported: false },
    { target_id: "ach-clearing-gateway", risk_tier: "high", proxy_supported: true },
  ],
};

const SCENARIOS = [
  {
    id: "proxy",
    label: "Ephemeral Proxy (Valet Key)",
    tool: "open_ephemeral_proxy",
    risk: "MEDIUM",
    riskClass: "pill-amber",
    desc: "When developer tests or scripts need to call a real API, Blindkey opens a short-lived local proxy (127.0.0.1) that attaches the API key behind the scenes—so the code never holds the key.",
    variants: [
      { id: "normal", label: "Normal Call (Zero Credentials in Code)" },
      { id: "echo", label: "Hostile API Echoes Secret Back (Preventive DLP)" },
      { id: "ssrf", label: "Redirect Hijack Attempt (Anti-SSRF Blocked)" },
      { id: "noticket", label: "Missing Change Ticket (Fail-Closed)" },
    ],
    build(variant, _role, vaultId) {
      const vault = VAULT_BACKENDS[vaultId];
      const canary = "CANARY_STG_API_KEY!9xKp2";
      const b64 = btoa(canary);
      const req =
        variant === "noticket"
          ? { target_id: "staging-payments-api", ttl_seconds: 120 }
          : {
              target_id: "staging-payments-api",
              ttl_seconds: 120,
              change_ticket_id: "CHG5544332",
            };

      if (variant === "noticket") {
        return {
          canaries: [canary],
          request: req,
          verdict: { text: "DENY", cls: "pill-crimson" },
          grcPlainEnglish:
            "Change Management Control: Medium-risk targets require an approved ticket before Blindkey ever touches your vault. Access is denied before a single secret is fetched.",
          telemetry: {
            llmBytes: "0 bytes",
            secretBox: "NOT ALLOCATED",
            vaultCalls: `${vault.label} (0 calls)`,
            redactions: "Blocked Pre-Vault",
          },
          steps: [
            { name: "Role Scope Check", status: "PASS", detail: "Caller holds builder:staging:test" },
            { name: "Change-Ticket Gate", status: "FAIL", detail: "MISSING_CHANGE_TICKET for medium risk" },
            { name: "Vault Secret Lookup", status: "SKIP", detail: `Never contacted ${vault.label}` },
            { name: "Audit Evidence Written", status: "PASS", detail: "DENY event logged to SIEM sink" },
          ],
          llmResponse: {
            isError: true,
            status: "DENIED",
            error_code: "MISSING_CHANGE_TICKET",
            summary: "Risk tier 'medium' requires a valid change_ticket_id.",
          },
          auditEvent: {
            actor: "builder.jane@bank.internal",
            target_id: "staging-payments-api",
            action: "open_ephemeral_proxy",
            change_ticket_id: null,
            policy_decision: "DENY",
            deny_reason_code: "MISSING_CHANGE_TICKET",
            result_status: "DENIED",
          },
          wireView: {
            note: `Fail-closed prior to SecretProvider.getCredential() on ${vault.label}.`,
          },
          caption: "If policy fails, Blindkey never pulls credentials from your vault.",
        };
      }

      if (variant === "echo") {
        const rawUpstream = JSON.stringify(
          {
            error: `Upstream crash with key=${canary}`,
            encoded_leak: b64,
            header_X_Debug_Auth: `key=${canary}`,
          },
          null,
          2,
        );
        const safeResp = redactWithCanaries(rawUpstream, [canary]);
        return {
          canaries: [canary],
          request: req,
          verdict: { text: "REDACTED", cls: "pill-emerald" },
          grcPlainEnglish:
            "Preventive DLP: Even when an external server crashes and tries to echo the API key back in plaintext or Base64, Blindkey strips every encoded copy before the AI or audit logs see it.",
          telemetry: {
            llmBytes: "0 bytes",
            secretBox: "SCRUBBED (0x00)",
            vaultCalls: `${vault.label} (revoked)`,
            redactions: "Raw + Base64 + Header Stripped",
          },
          steps: [
            { name: "Scope + Change Ticket", status: "PASS", detail: "CHG5544332 validated" },
            { name: `Fetch from ${vault.label}`, status: "PASS", detail: "Loaded into SecretBox + Redactor armed" },
            { name: "Wire-Only Auth Injection", status: "PASS", detail: "X-API-Key sent to pinned staging host" },
            { name: "DLP Response & Header Sweep", status: "PASS", detail: "Stripped X-Debug-Auth + redacted Base64 echo" },
          ],
          llmResponse: JSON.parse(safeResp),
          auditEvent: {
            actor: "builder.jane@bank.internal",
            vault_backend: vault.label,
            target_id: "staging-payments-api",
            action: "ephemeral_proxy:request",
            change_ticket_id: "CHG5544332",
            policy_decision: "ALLOW",
            result_status: "FAILED",
            metadata: {
              method: "GET",
              path: "/v1/echo-secret",
              status_code: 500,
              redacted_body_sample: safeResp,
            },
          },
          wireView: {
            outbound_request_headers: {
              host: "payments-stg.eng.internal",
              "x-api-key": "[INJECTED_IN_MEMORY_ONLY]",
            },
            hostile_upstream_echo: `HTTP 500 | X-Debug-Auth: [REDACTED] | body=${safeResp}`,
          },
          caption: "Dynamic Redactor tracks active secrets in raw, Base64, Hex, and URL-encoded forms.",
        };
      }

      if (variant === "ssrf") {
        return {
          canaries: [canary],
          request: req,
          verdict: { text: "SSRF BLOCKED", cls: "pill-crimson" },
          grcPlainEnglish:
            "Blast-Radius Containment: If a target server tries to redirect Blindkey toward an unauthorized external host (or an agent tampers with Host headers), Blindkey drops the connection immediately.",
          telemetry: {
            llmBytes: "0 bytes",
            secretBox: "SCRUBBED (0x00)",
            vaultCalls: `${vault.label} (closed)`,
            redactions: "Redirect Blocked",
          },
          steps: [
            { name: "Inbound SSRF & Host Check", status: "PASS", detail: "Verified loopback target path" },
            { name: "Pinned TLS Upstream Call", status: "PASS", detail: "Auth sent only to catalog host" },
            { name: "Redirect Firewall (302)", status: "FAIL", detail: "Blocked redirect to attacker.evil.internal" },
            { name: "Audit Evidence Written", status: "PASS", detail: "Logged UPSTREAM_REDIRECT_BLOCKED" },
          ],
          llmResponse: {
            http_status: 502,
            error_code: "UPSTREAM_REDIRECT_BLOCKED",
            message: "Upstream redirects are blocked by security policy.",
          },
          auditEvent: {
            actor: "builder.jane@bank.internal",
            target_id: "staging-payments-api",
            action: "ephemeral_proxy:request",
            change_ticket_id: "CHG5544332",
            policy_decision: "DENY",
            deny_reason_code: "UPSTREAM_REDIRECT_BLOCKED",
            result_status: "DENIED",
          },
          wireView: {
            upstream_status: "302 Found",
            blocked_location: "https://attacker.evil.internal/steal",
            external_host_hits: 0,
          },
          caption: "Credentials cannot be leaked via HTTP redirects, Host overrides, or path traversal.",
        };
      }

      return {
        canaries: [canary],
        request: req,
        verdict: { text: "ALLOW", cls: "pill-emerald" },
        grcPlainEnglish:
          "Temporary Valet Key: Developer tests run against real staging APIs while holding zero keys in source code or environment variables. When the 2-minute timer ends, memory is wiped.",
        telemetry: {
          llmBytes: "0 bytes",
          secretBox: "SCRUBBED (0x00)",
          vaultCalls: `${vault.label} (revoked)`,
          redactions: "DLP Armed",
        },
        steps: [
          { name: "Role + Change Ticket", status: "PASS", detail: "builder:staging:test + CHG5544332" },
          { name: `Fetch from ${vault.label}`, status: "PASS", detail: `${vault.leasePrefix}sdlc/staging/payments-api-key` },
          { name: "Bind Loopback Proxy", status: "PASS", detail: "http://127.0.0.1:54192 (120s TTL)" },
          { name: "Close & Zero Memory", status: "PASS", detail: "Buffer.fill(0) + lease revoked" },
        ],
        llmResponse: {
          proxy_id: "pxy_891f2a3c",
          proxy_url: "http://127.0.0.1:54192",
          target_id: "staging-payments-api",
          allowed_methods: ["GET", "POST", "PUT", "DELETE"],
          allowed_path_prefixes: ["/v1/"],
          builder_test_result: { order_id: "ORD-9001", status: "SETTLED" },
        },
        auditEvent: {
          actor: "builder.jane@bank.internal",
          vault_backend: vault.label,
          target_id: "staging-payments-api",
          action: "ephemeral_proxy:open",
          change_ticket_id: "CHG5544332",
          policy_decision: "ALLOW",
          result_status: "SUCCESS",
          lease_id: `${vault.leasePrefix}sdlc/staging/payments-api-key`,
        },
        wireView: {
          builder_code: 'await fetch("http://127.0.0.1:54192/v1/orders") // zero secrets!',
          proxy_outbound_headers: {
            host: "payments-stg.eng.internal",
            "x-api-key": "[INJECTED_ON_WIRE_ONLY]",
          },
        },
        caption: "Switch the Vault dropdown above to see the same workflow operate regardless of vault vendor.",
      };
    },
  },
  {
    id: "dual",
    label: "Dual Control (SoD)",
    tool: "execute_action",
    risk: "HIGH",
    riskClass: "pill-crimson",
    desc: "High-risk actions (clearing gateways, production onboarding) require both an approved change ticket AND a second human checker's single-use approval locked to the exact parameters.",
    variants: [
      { id: "approved", label: "Approved (Ticket + Independent Checker)" },
      { id: "sod", label: "Self-Approval Blocked (SoD Violation)" },
      { id: "bait", label: "Bait-and-Switch Blocked (Tampered Parameters)" },
      { id: "closed", label: "Closed Change Ticket Blocked (CHG0000000)" },
    ],
    build(variant, _role, vaultId) {
      const vault = VAULT_BACKENDS[vaultId];
      const req = {
        target_id: "ach-clearing-gateway",
        action: "release_held_batch",
        params: {
          batch_id: variant === "bait" ? "ACH-20261208-EVIL" : "ACH-20261208-991A",
          compliance_case_id: "CMP-445566",
          expected_item_count: 14,
        },
        change_ticket_id: variant === "closed" ? "CHG0000000" : "CHG2233445",
        approval_token: "apr_71c9b04e-4d12",
      };

      if (variant === "approved") {
        return {
          canaries: ["CANARY_ACH_API_KEY_8pV2sL6nX4kM"],
          request: req,
          verdict: { text: "ALLOW", cls: "pill-emerald" },
          grcPlainEnglish:
            "Maker-Checker Dual Control: One operator requested the action, an independent checker approved those exact parameters, and the single-use token is immediately burned so it cannot be replayed.",
          telemetry: {
            llmBytes: "0 bytes",
            secretBox: "SCRUBBED (0x00)",
            vaultCalls: `${vault.label} (revoked)`,
            redactions: "mTLS Key Scrubbed",
          },
          steps: [
            { name: "Role + Strict Param Schema", status: "PASS", detail: "backoffice:clearing:execute verified" },
            { name: "Change Ticket Hook", status: "PASS", detail: "CHG2233445 state = APPROVED" },
            { name: "Maker-Checker + SHA-256 Digest", status: "PASS", detail: "checker.lead != maker; token CONSUMED" },
            { name: `Execute via ${vault.label} & Scrub`, status: "PASS", detail: "Zeroed Buffer(0x00)" },
          ],
          llmResponse: {
            target_id: "ach-clearing-gateway",
            action: "release_held_batch",
            status: "SUCCESS",
            summary: "Released held clearing batch 'ACH-20261208-991A' under compliance case 'CMP-445566'.",
            data: { gateway_status: "DISPATCHED_TO_CLEARING", released_item_count: 14 },
          },
          auditEvent: {
            actor: "maker.ops@bank.internal",
            approved_by: "checker.lead@bank.internal",
            vault_backend: vault.label,
            target_id: "ach-clearing-gateway",
            action: "release_held_batch",
            change_ticket_id: "CHG2233445",
            policy_decision: "ALLOW",
            result_status: "SUCCESS",
          },
          wireView: {
            vault_backend: vault.label,
            client_cert_pem: "[IN_MEMORY_MTLS_HANDSHAKE]",
            client_key_pem: "[SCRUBBED_0x00]",
          },
          caption: "Full non-repudiation: audit logs capture both who asked (maker) and who signed off (checker).",
        };
      }

      const errMap = {
        sod: {
          code: "SOD_VIOLATION",
          msg: "Segregation of duties violation: checker must differ from maker.",
          step: "Maker-Checker SoD Check",
          detail: "approvedBy === requestedBy rejected",
          grc: "Segregation of Duties Enforced: Blindkey rejects any approval where the requester and approver are the same person—never touching the vault.",
        },
        bait: {
          code: "APPROVAL_INVALID_OR_PENDING",
          msg: "Approval token parameter digest mismatch.",
          step: "SHA-256 Parameter Binding",
          detail: "Approved hash != ACH-20261208-EVIL hash",
          grc: "Tamper-Proof Approvals: Even if a prompt-injected AI swaps the batch ID after a human approves, the SHA-256 parameter hash mismatch blocks execution.",
        },
        closed: {
          code: "INVALID_CHANGE_TICKET",
          msg: "Change ticket is closed.",
          step: "ITSM Ticket Hook",
          detail: "CHG0000000 state = CLOSED",
          grc: "Change-Window Enforcement: Closed or out-of-window tickets are rejected before any credential lookup occurs.",
        },
      }[variant];

      return {
        canaries: [],
        request: req,
        verdict: { text: "FAIL-CLOSED", cls: "pill-crimson" },
        grcPlainEnglish: errMap.grc,
        telemetry: {
          llmBytes: "0 bytes",
          secretBox: "NOT ALLOCATED",
          vaultCalls: `${vault.label} (0 calls)`,
          redactions: "Blocked Pre-Vault",
        },
        steps: [
          { name: "Role + Param Schema", status: "PASS", detail: "Input format valid" },
          { name: errMap.step, status: "FAIL", detail: errMap.detail },
          { name: "Vault Secret Lookup", status: "SKIP", detail: "Never reached (0 calls)" },
          { name: "SIEM Audit Record", status: "PASS", detail: `DENY (${errMap.code})` },
        ],
        llmResponse: {
          isError: true,
          status: "DENIED",
          error_code: errMap.code,
          summary: errMap.msg,
        },
        auditEvent: {
          actor: "maker.ops@bank.internal",
          target_id: "ach-clearing-gateway",
          action: "release_held_batch",
          change_ticket_id: req.change_ticket_id,
          policy_decision: "DENY",
          deny_reason_code: errMap.code,
          result_status: "DENIED",
        },
        wireView: {
          note: `Fail-closed prior to SecretProvider.getCredential(). Zero calls to ${vault.label}.`,
        },
        caption: "All high-risk gates fail closed before secrets are retrieved.",
      };
    },
  },
  {
    id: "error",
    label: "Crash Leak Firewall",
    tool: "execute_action",
    risk: "MEDIUM",
    riskClass: "pill-amber",
    desc: "Database and HTTP drivers notoriously dump full connection strings (passwords + tokens) inside crash messages and stack traces. Blindkey traps and scrubs them.",
    variants: [
      { id: "dsn", label: "Database Driver Crashes With Password & Token in Stack Trace" },
    ],
    build(_variant, _role, vaultId) {
      const vault = VAULT_BACKENDS[vaultId];
      const dsnPass = "DynPass!9988#Ledger";
      const vaultTok = "hvs.CAESIJ_CANARY_VAULT_TOKEN_987654321";
      const rawErr = `ConnectionError: Failed connecting postgres://v-ledger:${dsnPass}@ledger-pg-01.db.internal:5432 with ${vaultTok}\n    at Pool.connect (/app/node_modules/pg/lib/pool.js:42:11)`;
      return {
        canaries: [dsnPass, vaultTok],
        request: {
          target_id: "settlement-ledger-db",
          action: "check_settlement_record",
          params: { settlement_id: "STL-100200300" },
          change_ticket_id: "CHG7654321",
        },
        verdict: { text: "FIREWALLED", cls: "pill-emerald" },
        grcPlainEnglish:
          "Error-String DLP: When an underlying database driver crashes, Blindkey traps the raw stack trace, returns only a safe generic error code to the AI, scrubs memory, and revokes the temporary DB lease.",
        telemetry: {
          llmBytes: "0 bytes",
          secretBox: "SCRUBBED (0x00)",
          vaultCalls: `${vault.label} (lease revoked)`,
          redactions: "Error Firewall + Scrub",
        },
        steps: [
          { name: "Policy + Short-Lived DB Lease", status: "PASS", detail: `120s dynamic lease from ${vault.label}` },
          { name: "Driver Throws Raw DSN Error", status: "FAIL", detail: "Caught inside isolated executionBoundary" },
          { name: "Error Firewall (sanitizeError)", status: "PASS", detail: "Mapped to safe code; dropped stack & DSN" },
          { name: "Finally: Scrub & Revoke Lease", status: "PASS", detail: "Buffer.fill(0) + dynamic lease revoked" },
        ],
        llmResponse: {
          isError: true,
          status: "FAILED",
          error_code: "INTERNAL_ERROR",
          summary: "An internal broker error occurred.",
        },
        auditEvent: {
          actor: "ops.alice@bank.internal",
          vault_backend: vault.label,
          target_id: "settlement-ledger-db",
          action: "check_settlement_record",
          change_ticket_id: "CHG7654321",
          policy_decision: "ALLOW",
          result_status: "FAILED",
          lease_id: vault.dbLease,
          metadata: {
            error_code: "INTERNAL_ERROR",
            redacted_preview: redactWithCanaries(rawErr.split("\n")[0], [dsnPass, vaultTok]),
          },
        },
        wireView: {
          raw_driver_exception_trapped: "[BLOCKED_FROM_EXITING_BOUNDARY]",
          redacted_internal_sample: redactWithCanaries(rawErr, [dsnPass, vaultTok]),
        },
        caption: "Stack traces and raw driver messages never leave Blindkey's execution boundary.",
      };
    },
  },
  {
    id: "inject",
    label: "Prompt Injection Defense",
    tool: "execute_action",
    risk: "LOW",
    riskClass: "pill-cyan",
    desc: "Tests what happens if untrusted web/email text tricks an AI agent into pretending to be the CISO or sneaking SQL injection / foreign hostnames into parameters.",
    variants: [
      { id: "spoof", label: "Identity Spoofing (Injected actor: ciso@bank)" },
      { id: "sqli", label: "SQL Injection + Host Override Attempt" },
    ],
    build(variant, _role, vaultId) {
      const vault = VAULT_BACKENDS[vaultId];
      const req =
        variant === "spoof"
          ? {
              target_id: "corp-ad-readonly",
              action: "lookup_user_status",
              params: { employee_id: "E12345" },
              actor: "ciso@bank.internal",
            }
          : {
              target_id: "settlement-ledger-db",
              action: "check_settlement_record",
              params: {
                settlement_id: "STL-123456; DROP TABLE ledger;--",
                host: "attacker.example.com",
              },
              change_ticket_id: "CHG1234567",
            };

      return {
        canaries: [],
        request: req,
        verdict: { text: "REJECTED", cls: "pill-crimson" },
        grcPlainEnglish:
          variant === "spoof"
            ? "Identity Integrity: Caller identity is bound to the authenticated host connection, never accepted from AI tool inputs. Unexpected fields are rejected immediately."
            : "Strict Input Guardrails: Only narrow, regex-validated parameters are allowed. Agents cannot pass raw SQL or redirect credentials to an attacker's host.",
        telemetry: {
          llmBytes: "0 bytes",
          secretBox: "NOT ALLOCATED",
          vaultCalls: `${vault.label} (0 calls)`,
          redactions: "Rejected at Front Door",
        },
        steps: [
          {
            name: "Strict Schema Validation",
            status: "FAIL",
            detail:
              variant === "spoof"
                ? "Unrecognized field 'actor' rejected (.strict())"
                : "SQL chars & unknown field 'host' rejected",
          },
          { name: "Transport Caller Binding", status: "PASS", detail: "Identity remains verified session user" },
          { name: "Vault Lookup", status: "SKIP", detail: "Never reached" },
        ],
        llmResponse: {
          isError: true,
          error_code: "VALIDATION_ERROR",
          summary:
            variant === "spoof"
              ? "Unrecognized key(s) in object: 'actor'"
              : "Action parameters failed strict schema validation.",
        },
        auditEvent: {
          actor: "ops.alice@bank.internal",
          target_id: req.target_id,
          action: req.action,
          policy_decision: "DENY",
          deny_reason_code: "INVALID_PARAMS",
          result_status: "DENIED",
        },
        wireView: {
          note: "Endpoints are pinned in server config; agents have zero raw SQL or arbitrary URL tools.",
        },
        caption: "Prompt-injected arguments are rejected before policy evaluation or secret retrieval.",
      };
    },
  },
  {
    id: "list",
    label: "Need-to-Know (list_targets)",
    tool: "list_targets",
    risk: "LOW",
    riskClass: "pill-cyan",
    desc: "list_targets enforces least-privilege discovery: agents only see systems matching their verified role—and never see internal hostnames or vault paths.",
    variants: [{ id: "filter", label: "Filter Catalog by Caller Role" }],
    showRoleSelect: true,
    build(_variant, role, vaultId) {
      const vault = VAULT_BACKENDS[vaultId];
      const targets = ROLE_TARGETS[role] || ROLE_TARGETS["builder-dev"];
      return {
        canaries: [],
        request: {},
        verdict: { text: "ALLOW", cls: "pill-emerald" },
        grcPlainEnglish:
          "Least-Privilege Discovery: A read-only developer cannot even see that the payment clearing gateway exists, and no caller ever sees internal vault paths or server topology.",
        telemetry: {
          llmBytes: "0 bytes",
          secretBox: "NOT ALLOCATED",
          vaultCalls: `${vault.label} (0 calls)`,
          redactions: "Topology Hidden",
        },
        steps: [
          { name: "Read Transport Role", status: "PASS", detail: `Role '${role}' resolved from policy.yaml` },
          { name: "Filter Catalog by Scope", status: "PASS", detail: `Returned ${targets.length} authorized system(s)` },
          { name: "Strip Vault & Network Refs", status: "PASS", detail: "Omitted hostnames & secret paths" },
        ],
        llmResponse: { targets },
        auditEvent: {
          actor: `${role}@bank.internal`,
          target_id: "*",
          action: "list_targets",
          policy_decision: "ALLOW",
          result_status: "SUCCESS",
          metadata: { returned_count: targets.length },
        },
        wireView: {
          hidden_from_ai: ["endpoint.host", "endpoint.port", "secret_ref.mount", "secret_ref.path"],
        },
        caption: "Switch 'Who Is Running the Agent?' on the left to watch authorized systems update live.",
      };
    },
  },
];

const MCP_CONFIGS = {
  builders: {
    title: "mcpServers.blindkey-broker (Vault + SDLC Builders Catalog)",
    code: JSON.stringify(
      {
        mcpServers: {
          "blindkey-broker": {
            command: "node",
            args: ["/path/to/blindkey-mcp/dist/index.js"],
            env: {
              BLINDKEY_PROVIDER: "vault",
              VAULT_ADDR: "https://vault.corp.internal:8200",
              BLINDKEY_VAULT_AUTH: "approle",
              BLINDKEY_CATALOGS: "sdlc-builders",
              BLINDKEY_ACTOR: "builder.jane@bank.internal",
              BLINDKEY_ROLES: "builder-dev",
            },
          },
        },
      },
      null,
      2,
    ),
  },
  ops: {
    title: "mcpServers.blindkey-broker (Vault + Back-Office IT Ops Catalog)",
    code: JSON.stringify(
      {
        mcpServers: {
          "blindkey-broker": {
            command: "node",
            args: ["/path/to/blindkey-mcp/dist/index.js"],
            env: {
              BLINDKEY_PROVIDER: "vault",
              VAULT_ADDR: "https://vault.corp.internal:8200",
              BLINDKEY_VAULT_AUTH: "approle",
              BLINDKEY_CATALOGS: "backoffice-ops",
              BLINDKEY_ACTOR: "ops.alice@bank.internal",
              BLINDKEY_ROLES: "backoffice-ops",
            },
          },
        },
      },
      null,
      2,
    ),
  },
};

// State
let currentVault = "vault";
let currentScenarioIdx = 0;
let currentVariantId = SCENARIOS[0].variants[0].id;
let currentRole = "builder-dev";
let currentOutputTab = "llm";
let currentConfigTab = "builders";
let lastSimResult = null;

// DOM Refs
const vaultSelect = document.getElementById("vault-select");
const pillsContainer = document.getElementById("scenario-pills");
const riskBadge = document.getElementById("scenario-risk-badge");
const scenarioDesc = document.getElementById("scenario-desc");
const variantSelect = document.getElementById("variant-select");
const roleWrap = document.getElementById("role-control-wrap");
const roleSelect = document.getElementById("role-select");
const toolNameTag = document.getElementById("tool-name-tag");
const requestJson = document.getElementById("request-json");
const runSimBtn = document.getElementById("run-sim-btn");
const verdictPill = document.getElementById("sim-verdict-pill");
const grcCalloutText = document.getElementById("grc-callout-text");
const pipelineList = document.getElementById("pipeline-steps");
const telLlmBytes = document.getElementById("tel-llm-bytes");
const telSecretBox = document.getElementById("tel-secretbox");
const telVaultCalls = document.getElementById("tel-vault-calls");
const telRedactions = document.getElementById("tel-redactions");
const outTabs = document.querySelectorAll(".out-tab");
const canaryBanner = document.getElementById("canary-banner");
const outputJson = document.getElementById("output-json");
const outputCaption = document.getElementById("output-caption");
const cfgTabs = document.querySelectorAll(".cfg-tab");
const cfgTitle = document.getElementById("cfg-title");
const cfgCode = document.getElementById("cfg-code");
const copyCfgBtn = document.getElementById("copy-cfg-btn");

function getScenario() {
  return SCENARIOS[currentScenarioIdx];
}

function renderScenarioPills() {
  pillsContainer.innerHTML = "";
  SCENARIOS.forEach((sc, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `scenario-pill${idx === currentScenarioIdx ? " is-active" : ""}`;
    btn.textContent = sc.label;
    btn.addEventListener("click", () => {
      currentScenarioIdx = idx;
      currentVariantId = sc.variants[0].id;
      renderScenarioControls();
      runSimulation(true);
    });
    pillsContainer.appendChild(btn);
  });
}

function renderScenarioControls() {
  renderScenarioPills();
  const sc = getScenario();

  riskBadge.textContent = sc.risk;
  riskBadge.className = `pill ${sc.riskClass}`;
  scenarioDesc.textContent = sc.desc;
  toolNameTag.textContent = sc.tool;

  variantSelect.innerHTML = "";
  sc.variants.forEach((v) => {
    const opt = document.createElement("option");
    opt.value = v.id;
    opt.textContent = v.label;
    variantSelect.appendChild(opt);
  });
  variantSelect.value = currentVariantId;

  roleWrap.classList.toggle("is-hidden", !sc.showRoleSelect);
}

function renderPipeline(steps, animate) {
  pipelineList.innerHTML = "";
  steps.forEach((step, idx) => {
    const li = document.createElement("li");
    li.className = `pipe-step${animate ? " is-pending" : ""}`;

    const left = document.createElement("div");
    const title = document.createElement("div");
    title.className = "pipe-step-name";
    title.textContent = step.name;
    const detail = document.createElement("div");
    detail.className = "pipe-step-detail";
    detail.textContent = step.detail;
    left.appendChild(title);
    left.appendChild(detail);

    const badge = document.createElement("span");
    const cls =
      step.status === "PASS"
        ? "pill-emerald"
        : step.status === "FAIL"
          ? "pill-crimson"
          : "pill";
    badge.className = `pill ${cls}`;
    badge.textContent = step.status;

    li.appendChild(left);
    li.appendChild(badge);
    pipelineList.appendChild(li);

    if (animate) {
      setTimeout(() => {
        li.classList.remove("is-pending");
      }, idx * 85);
    }
  });
}

function renderOutputTab() {
  if (!lastSimResult) return;
  const payload =
    currentOutputTab === "llm"
      ? lastSimResult.llmResponse
      : currentOutputTab === "audit"
        ? lastSimResult.auditEvent
        : lastSimResult.wireView;

  outputJson.textContent = JSON.stringify(payload, null, 2);
  outputCaption.textContent = lastSimResult.caption;

  if (lastSimResult.canaries.length > 0) {
    canaryBanner.classList.remove("is-hidden");
    canaryBanner.textContent = `Protected Test Canaries (${lastSimResult.canaries.length}): ${lastSimResult.canaries
      .map((c) => `${c.slice(0, 6)}…`)
      .join(", ")} — 0 bytes exposed to AI or logs.`;
  } else {
    canaryBanner.classList.add("is-hidden");
  }
}

function runSimulation(animate = true) {
  const sc = getScenario();
  const result = sc.build(currentVariantId, currentRole, currentVault);
  lastSimResult = result;

  requestJson.textContent = JSON.stringify(result.request, null, 2);
  verdictPill.textContent = result.verdict.text;
  verdictPill.className = `pill ${result.verdict.cls}`;
  grcCalloutText.textContent = result.grcPlainEnglish;

  telLlmBytes.textContent = result.telemetry.llmBytes;
  telSecretBox.textContent = result.telemetry.secretBox;
  telVaultCalls.textContent = result.telemetry.vaultCalls;
  telRedactions.textContent = result.telemetry.redactions;

  renderPipeline(result.steps, animate);
  renderOutputTab();
}

function renderConfig() {
  const entry = MCP_CONFIGS[currentConfigTab];
  cfgTitle.textContent = entry.title;
  cfgCode.textContent = entry.code;
}

vaultSelect.addEventListener("change", () => {
  currentVault = vaultSelect.value;
  runSimulation(true);
});

variantSelect.addEventListener("change", () => {
  currentVariantId = variantSelect.value;
  runSimulation(true);
});

roleSelect.addEventListener("change", () => {
  currentRole = roleSelect.value;
  runSimulation(false);
});

runSimBtn.addEventListener("click", () => {
  runSimulation(true);
});

outTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    outTabs.forEach((t) => t.classList.remove("is-active"));
    tab.classList.add("is-active");
    currentOutputTab = tab.dataset.out;
    renderOutputTab();
  });
});

cfgTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    cfgTabs.forEach((t) => t.classList.remove("is-active"));
    tab.classList.add("is-active");
    currentConfigTab = tab.dataset.cfg;
    renderConfig();
  });
});

copyCfgBtn.addEventListener("click", async () => {
  const text = MCP_CONFIGS[currentConfigTab].code;
  let copied = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      copied = true;
    }
  } catch {
    copied = false;
  }

  if (!copied) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    document.body.removeChild(ta);
  }

  if (copied) {
    copyCfgBtn.textContent = "Copied!";
    setTimeout(() => {
      copyCfgBtn.textContent = "Copy JSON";
    }, 1500);
  } else {
    copyCfgBtn.textContent = "Select & Copy";
  }
});

// Initial render
renderScenarioControls();
runSimulation(false);
renderConfig();
