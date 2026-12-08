# Project Blindkey — Secretless MCP Credential Broker

An in-house, secretless Model Context Protocol (MCP) credential broker for financial services back-office IT operations. Agents pass an intent (`target_id`, `action`, `params`, optional `change_ticket_id` and `approval_token`); Blindkey enforces RBAC, change-management validation, and maker-checker dual control **before** retrieving credentials in memory, executing the pre-approved parameterized action, scrubbing secret bytes, revoking dynamic leases, and emitting redacted SIEM-ready NDJSON audit records.

## Core Security Invariants

- **Zero plaintext exposure:** Credentials (`SecretBox`) are never returned in MCP tool responses, error messages, stack traces, or audit logs.
- **No custom cryptography:** Wraps enterprise secret stores (`VaultProvider` for HashiCorp Vault / OpenBao, `MockProvider` for local dev and CI) behind `SecretProvider`.
- **Fail-closed policy enforcement:** `PolicyEngine` checks caller scopes, strict parameter schemas, ITSM change tickets (`medium` / `high`), and maker-checker approvals (`high` + parameter digest binding + Segregation of Duties) prior to any `getCredential()` call.
- **Dual-layer redaction:** Static regex patterns plus per-execution dynamic byte/variant redaction (raw UTF-8, Base64, Base64URL, hex, URL-encoded, JSON-escaped, and PEM inner lines) sweep tool outputs, errors, and SIEM logs.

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

## Running Locally with `MockProvider` (Development / Sandbox)

By default, `blindkey-mcp` starts over `stdio` using `MockProvider` and defaults to least-privilege `backoffice-readonly` role unless configured by the host runtime environment:

```bash
# Least-privilege read-only AD queries
BLINDKEY_PROVIDER=mock \
BLINDKEY_ACTOR=ops.jdoe@bank.internal \
BLINDKEY_AGENT_ID=backoffice-triage-agent-01 \
BLINDKEY_ROLES=backoffice-ops \
node dist/index.js
```

> **Note:** `stdio` reserves `stdout` strictly for MCP JSON-RPC frames. All structured audit logs and startup diagnostics are written to `stderr` (and optionally to `BLINDKEY_AUDIT_LOG_PATH`).

### Host Environment Variables

| Variable | Description | Default |
| :--- | :--- | :--- |
| `BLINDKEY_PROVIDER` | Secret backend (`mock` \| `vault`) | `mock` |
| `BLINDKEY_TARGETS_PATH` | Path to target catalog YAML | `config/targets.yaml` |
| `BLINDKEY_POLICY_PATH` | Path to policy YAML | `config/policy.yaml` |
| `BLINDKEY_AUDIT_LOG_PATH` | Optional append-only NDJSON audit log file (`0600`) | *(stderr only)* |
| `BLINDKEY_ACTOR` | Trusted caller principal (never supplied by LLM) | `local-operator@corp.internal` |
| `BLINDKEY_AGENT_ID` | Calling agent identifier | `local-stdio-agent` |
| `BLINDKEY_ROLES` | Comma-separated role names from `config/policy.yaml` | `backoffice-readonly` |
| `BLINDKEY_SCOPES` | Optional comma-separated extra scopes | *(empty)* |

---

## Connecting to HashiCorp Vault / OpenBao (`VaultProvider`)

### 1. Local Dev Vault Example (KV v2 + Dynamic Database Engine)

```bash
# Start a local dev Vault / OpenBao server (dev only)
vault server -dev -dev-root-token-id="dev-only-token"

export VAULT_ADDR="http://127.0.0.1:8200"
export VAULT_TOKEN="dev-only-token"

# Seed KV v2 secrets matching config/targets.yaml
vault kv put secret/backoffice/ad/readonly-bind \
  bind_dn="cn=svc-blindkey-ad-ro,ou=ServiceAccounts,dc=corp,dc=internal" \
  bind_password="<service-bind-password>"

vault kv put secret/backoffice/portals/recon-admin-service-token \
  api_token="<portal-service-token>"
```

Run Blindkey against Vault (HTTPS is enforced by default; set `BLINDKEY_VAULT_ALLOW_INSECURE_HTTP=true` **only** for local loopback HTTP dev servers):

```bash
BLINDKEY_PROVIDER=vault \
VAULT_ADDR="https://vault.corp.internal:8200" \
VAULT_NAMESPACE="backoffice-prod" \
BLINDKEY_VAULT_AUTH=approle \
VAULT_ROLE_ID="<approle-role-id>" \
VAULT_SECRET_ID="<approle-secret-id>" \
BLINDKEY_ACTOR=ops.jdoe@bank.internal \
BLINDKEY_ROLES=backoffice-ops \
BLINDKEY_AUDIT_LOG_PATH=./logs/blindkey-audit.ndjson \
node dist/index.js
```

Supported Vault auth modes (`BLINDKEY_VAULT_AUTH`):
- `token`: uses `VAULT_TOKEN` or `VAULT_TOKEN_FILE`
- `approle`: uses `VAULT_ROLE_ID` + `VAULT_SECRET_ID` (optional `VAULT_AUTH_MOUNT`)
- `kubernetes`: uses `VAULT_K8S_ROLE` + `VAULT_K8S_JWT_FILE` (optional `VAULT_AUTH_MOUNT`)

---

## Connecting an MCP Client (`stdio`)

Add the compiled server to your MCP client configuration (e.g., Claude Desktop `claude_desktop_config.json`, Cursor `.cursor/mcp.json`, or an internal agent runner):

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
        "BLINDKEY_TARGETS_PATH": "/path/to/blindkey-mcp/config/targets.yaml",
        "BLINDKEY_POLICY_PATH": "/path/to/blindkey-mcp/config/policy.yaml",
        "BLINDKEY_ACTOR": "ops.jdoe@bank.internal",
        "BLINDKEY_AGENT_ID": "backoffice-triage-agent-01",
        "BLINDKEY_ROLES": "backoffice-ops"
      }
    }
  }
}
```

### Exposed MCP Tools

1. `list_targets(filter?)` — Returns only authorized targets (`target_id`, `description`, `risk_tier`, `allowed_actions`).
2. `request_approval(target_id, action, change_ticket_id, justification, params?)` — Initiates dual-control approval for `high`-risk actions (`params` required on mutating actions to lock the SHA-256 parameter digest).
3. `execute_action(target_id, action, params, change_ticket_id?, approval_token?)` — Evaluates policy, fetches/injects credentials inside the execution boundary, scrubs & revokes leases, and returns sanitized output.

---

## SIEM Audit Log Format (Splunk HEC / Microsoft Sentinel)

Every tool call emits a single-line NDJSON object containing:
`event_id`, `timestamp`, `correlation_id`, `actor`, `agent_id`, `target_id`, `action`, `risk_tier`, `change_ticket_id`, `policy_decision`, `deny_reason_code`, `result_status`, `approved_by`, `lease_id`, `duration_ms`, and `metadata`.

If the audit sink fails to persist a record, privileged execution fails closed with `AUDIT_FAILURE`.
