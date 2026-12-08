# Project Blindkey — Secretless MCP Credential Broker

An in-house, secretless Model Context Protocol (MCP) credential broker for **internal engineering builders (SDLC)** and **financial services back-office IT operations**.

Instead of pasting `.env` files, static API keys, or service tokens into agent workspaces, Blindkey sits as one thin, composable MCP layer in front of your existing secret stores (HashiCorp Vault / OpenBao, and pluggable PAM/KMS adapters):
- **Internal Builders (SDLC):** Agents and builder test suites authenticate against private registries, staging APIs, staging databases, and platform onboarding APIs via **secretless actions** or **ephemeral wire-level local proxies** (`http://127.0.0.1:<port>`) without ever holding credentials in LLM context, source files, or environment variables.
- **Back-Office IT Ops:** Privileged operational actions against AD/LDAP, admin portals, settlement databases, and clearing gateways are gated behind RBAC scopes, ITSM change tickets, and maker-checker dual control.

## Core Security Invariants

- **Zero plaintext exposure:** Credentials (`SecretBox`) are never returned in MCP tool responses, error messages, stack traces, or audit logs.
- **Wire-level secretless proxy (`open_ephemeral_proxy`):** Spawns a short-lived loopback HTTP proxy (`127.0.0.1:<ephemeral-port>`) that injects `Authorization` / API keys / mTLS client certificates strictly on the outbound wire to a pinned catalog host—blocking redirects, `Host` overrides, path traversal, and SSRF while scrubbing & revoking leases on expiry or close.
- **No custom cryptography:** Wraps enterprise secret stores (`VaultProvider` for HashiCorp Vault / OpenBao, `MockProvider` for local dev and CI) behind `SecretProvider`.
- **Fail-closed policy enforcement:** `PolicyEngine` checks caller scopes, strict parameter schemas, ITSM change tickets (`medium` / `high`), and maker-checker approvals (`high` + parameter digest binding + Segregation of Duties) prior to any `getCredential()` call.
- **Dual-layer redaction:** Static regex patterns plus per-execution dynamic byte/variant redaction (raw UTF-8, Base64, Base64URL, hex, URL-encoded, JSON-escaped, and PEM inner lines) sweep tool outputs, proxy responses/headers, errors, and SIEM logs.

---

## Prerequisites & Setup

- **Node.js 22+ LTS**

```bash
npm install
npm run typecheck
npm run build
npm test
```

---

## Dual-Persona Target Catalogs (`config/catalogs/`)

Select which persona catalog(s) to load using `BLINDKEY_CATALOGS` (defaults to both):

- **`sdlc-builders`** ([config/catalogs/sdlc-builders.yaml](config/catalogs/sdlc-builders.yaml)):
  - `artifactory-npm-registry` (`low`, proxy-enabled)
  - `staging-payments-api` (`medium`, proxy-enabled)
  - `staging-ledger-db` (`medium`, with `apply_staging_migration` escalated to `high`)
  - `k8s-app-onboarding` (`high`, proxy-enabled mTLS + Bearer)
- **`backoffice-ops`** ([config/catalogs/backoffice-ops.yaml](config/catalogs/backoffice-ops.yaml)):
  - `corp-ad-readonly` (`low`)
  - `recon-admin-portal` (`medium`, proxy-enabled)
  - `settlement-ledger-db` (`medium`, with `reprocess_stuck_entry` escalated to `high`)
  - `ach-clearing-gateway` (`high`, proxy-enabled mTLS + header)

```bash
# Lead with SDLC Builders only
BLINDKEY_CATALOGS=sdlc-builders \
BLINDKEY_PROVIDER=mock \
BLINDKEY_ACTOR=builder.jane@bank.internal \
BLINDKEY_AGENT_ID=dev-coding-agent-01 \
BLINDKEY_ROLES=builder-dev \
node dist/index.js
```

> **Note:** `stdio` reserves `stdout` strictly for MCP JSON-RPC frames. All structured audit logs and startup diagnostics are written to `stderr` (and optionally to `BLINDKEY_AUDIT_LOG_PATH`).

### Host Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `BLINDKEY_CATALOGS` | Comma-separated catalog names under `config/catalogs/` or `.yaml` paths | `sdlc-builders,backoffice-ops` |
| `BLINDKEY_TARGETS_PATH` | Explicit comma-separated override path(s) to target YAML file(s) | *(uses `BLINDKEY_CATALOGS`)* |
| `BLINDKEY_POLICY_PATH` | Path to policy YAML | `config/policy.yaml` |
| `BLINDKEY_PROVIDER` | Secret backend (`mock` \| `vault`) | `mock` |
| `BLINDKEY_AUDIT_LOG_PATH` | Optional append-only NDJSON audit log file (`0600`) | *(stderr only)* |
| `BLINDKEY_ACTOR` | Trusted caller principal (never supplied by LLM) | `local-operator@corp.internal` |
| `BLINDKEY_AGENT_ID` | Calling agent identifier | `local-stdio-agent` |
| `BLINDKEY_ROLES` | Comma-separated role names from `config/policy.yaml` | `backoffice-readonly` |
| `BLINDKEY_SCOPES` | Optional comma-separated extra scopes | *(empty)* |

---

## Ephemeral Secretless Local Proxy Flow (For Builders)

When a builder's integration test needs to hit a staging API without embedding credentials in `.env` or source files:

1. Agent calls `open_ephemeral_proxy(target_id="staging-payments-api", change_ticket_id="CHG1234567", ttl_seconds=120)`.
2. Policy passes -> Blindkey fetches `api_key` into `SecretBox` and returns `{ proxy_id, proxy_url: "http://127.0.0.1:<port>", allowed_methods, allowed_path_prefixes, expires_at }`.
3. Builder test script calls `fetch("${proxy_url}/v1/orders")` with **zero credentials in code, headers, or env vars**. Blindkey injects `X-API-Key` on the outbound TLS wire to the pinned catalog host, blocks redirects/SSRF, and scrubs any leaked secret bytes from responses.
4. Agent calls `close_ephemeral_proxy(proxy_id)` (or TTL expires automatically) -> listener closes, `SecretBox` zeroes memory, and the secret lease is revoked.

---

## Connecting to HashiCorp Vault / OpenBao (`VaultProvider`)

```bash
BLINDKEY_PROVIDER=vault \
VAULT_ADDR="https://vault.corp.internal:8200" \
VAULT_NAMESPACE="eng-platform-prod" \
BLINDKEY_VAULT_AUTH=approle \
VAULT_ROLE_ID="<approle-role-id>" \
VAULT_SECRET_ID="<approle-secret-id>" \
BLINDKEY_CATALOGS=sdlc-builders,backoffice-ops \
BLINDKEY_ACTOR=builder.jane@bank.internal \
BLINDKEY_ROLES=builder-platform \
BLINDKEY_AUDIT_LOG_PATH=./logs/blindkey-audit.ndjson \
node dist/index.js
```

Supported Vault auth modes (`BLINDKEY_VAULT_AUTH`):
- `token`: uses `VAULT_TOKEN` or `VAULT_TOKEN_FILE`
- `approle`: uses `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (optional `VAULT_AUTH_MOUNT`)
- `kubernetes`: uses `VAULT_K8S_ROLE` + `VAULT_K8S_JWT_FILE` (optional `VAULT_AUTH_MOUNT`)

*(Set `BLINDKEY_VAULT_ALLOW_INSECURE_HTTP=true` only for local loopback HTTP Vault dev servers.)*

---

## Connecting an MCP Client (`stdio`)

```json
{
  "mcpServers": {
    "blindkey-broker": {
      "command": "node",
      "args": [
        "/path/to/blindkey-mcp/dist/index.js"
      ],
      "env": {
        "BLINDKEY_PROVIDER": "mock",
        "BLINDKEY_CATALOGS": "sdlc-builders,backoffice-ops",
        "BLINDKEY_POLICY_PATH": "/path/to/blindkey-mcp/config/policy.yaml",
        "BLINDKEY_ACTOR": "builder.jane@bank.internal",
        "BLINDKEY_AGENT_ID": "dev-coding-agent-01",
        "BLINDKEY_ROLES": "builder-dev"
      }
    }
  }
}
```

### Exposed MCP Tools

1. `list_targets(filter?)` — Returns authorized targets (`target_id`, `description`, `risk_tier`, `allowed_actions`, `proxy_supported`).
2. `request_approval(target_id, action, change_ticket_id, justification, params?)` — Initiates dual-control approval for `high`-risk actions or `action: "open_ephemeral_proxy"`.
3. `execute_action(target_id, action, params, change_ticket_id?, approval_token?)` — Executes a vetted parameterized action inside the isolated secret boundary.
4. `open_ephemeral_proxy(target_id, ttl_seconds?, change_ticket_id?, approval_token?)` — Opens a short-lived loopback HTTP proxy for secretless builder/integration traffic.
5. `close_ephemeral_proxy(proxy_id)` — Immediately tears down an active proxy session, scrubs memory, and revokes leases.

---

## SIEM & AI Monitoring Integration (Splunk / Sentinel / Varonis)

Every tool invocation and every proxy open/request/block/close event emits a single-line NDJSON record containing:
`event_id`, `timestamp`, `correlation_id`, `actor`, `agent_id`, `target_id`, `action`, `risk_tier`, `change_ticket_id`, `policy_decision`, `deny_reason_code`, `result_status`, `approved_by`, `lease_id`, `duration_ms`, and `metadata`.

This structured telemetry pairs directly with SIEM pipelines (Splunk HEC / Microsoft Sentinel) and AI/data governance platforms (such as Varonis) to correlate agent intent with credentialed target access—while guaranteeing zero plaintext secrets ever appear in logs. If the audit sink fails to persist a record, privileged execution fails closed with `AUDIT_FAILURE`.
