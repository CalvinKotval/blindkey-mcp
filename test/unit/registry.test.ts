import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";

describe("TargetRegistry", () => {
  it("loads config/targets.yaml and projects only safe metadata within caller scopes", async () => {
    const registry = await FileTargetRegistry.fromFile(
      resolve("config/targets.yaml"),
    );

    const readonlyTargets = registry.listTargets(
      new Set(["backoffice:directory:read"]),
    );
    expect(readonlyTargets).toHaveLength(1);
    expect(readonlyTargets[0]).toEqual({
      target_id: "corp-ad-readonly",
      description:
        "Internal AD/LDAP directory for back-office account status and group membership lookups.",
      risk_tier: "low",
      allowed_actions: ["lookup_user_status", "list_user_groups"],
    });

    // Ensure no secret_ref, endpoint, or required_scopes leak onto safe projection
    expect("secret_ref" in readonlyTargets[0]!).toBe(false);
    expect("endpoint" in readonlyTargets[0]!).toBe(false);
    expect("required_scopes" in readonlyTargets[0]!).toBe(false);

    // Filter by risk_tier & search
    const allScopes = new Set([
      "backoffice:directory:read",
      "backoffice:recon:operate",
      "backoffice:ledger:query",
      "backoffice:clearing:execute",
    ]);
    const highTargets = registry.listTargets(allScopes, { risk_tier: "high" });
    expect(highTargets.map((t) => t.target_id)).toEqual(["ach-clearing-gateway"]);
  });

  it("rejects targets.yaml containing inline secret keys or credential patterns", () => {
    const withInlineKey = `
version: "1.0"
targets:
  - target_id: bad-target
    display_name: Bad
    description: Bad target
    category: directory
    risk_tier: low
    required_scopes: ["backoffice:directory:read"]
    endpoint:
      protocol: ldaps
      host: ldaps.corp.internal
      port: 636
      tls_verify: true
    secret_ref:
      engine: kv-v2
      mount: secret
      path: backoffice/ad
      expected_fields: ["bind_password"]
    allowed_actions:
      - name: lookup_user_status
        description: Lookup
        handler: directory.lookup_user_status
        param_schema_id: directory.lookup_user_status.v1
        read_only: true
        password: "inline-secret-not-allowed"
`;
    expect(() => FileTargetRegistry.fromYamlString(withInlineKey)).toThrow(
      /forbidden secret key/i,
    );

    const withDsnPattern = `
version: "1.0"
targets:
  - target_id: bad-target-2
    display_name: Bad
    description: "postgres://admin:supersecret@db.internal:5432/app"
    category: database
    risk_tier: low
    required_scopes: ["backoffice:ledger:query"]
    endpoint:
      protocol: postgres
      host: db.internal
      port: 5432
      tls_verify: true
    secret_ref:
      engine: database
      mount: database
      path: creds/db
      expected_fields: ["username", "password"]
    allowed_actions:
      - name: check_settlement_record
        description: Query
        handler: database.check_settlement_record
        param_schema_id: database.check_settlement_record.v1
        read_only: true
`;
    expect(() => FileTargetRegistry.fromYamlString(withDsnPattern)).toThrow(
      /inline credential pattern/i,
    );
  });

  it("rejects tls_verify: false and action risk_override downgrades", () => {
    const insecureTls = `
version: "1.0"
targets:
  - target_id: insecure-target
    display_name: Insecure
    description: Insecure
    category: admin_portal
    risk_tier: medium
    required_scopes: ["backoffice:recon:operate"]
    endpoint:
      protocol: https
      host: portal.internal
      port: 443
      tls_verify: false
    secret_ref:
      engine: kv-v2
      mount: secret
      path: backoffice/portal
      expected_fields: ["api_token"]
    allowed_actions:
      - name: get_batch_status
        description: Status
        handler: admin_portal.get_batch_status
        param_schema_id: admin_portal.get_batch_status.v1
        read_only: true
`;
    expect(() => FileTargetRegistry.fromYamlString(insecureTls)).toThrow();

    const downgradeRisk = `
version: "1.0"
targets:
  - target_id: downgrade-target
    display_name: Downgrade
    description: Downgrade
    category: clearing_gateway
    risk_tier: high
    required_scopes: ["backoffice:clearing:execute"]
    endpoint:
      protocol: https
      host: gw.internal
      port: 8443
      tls_verify: true
    secret_ref:
      engine: kv-v2
      mount: secret
      path: backoffice/gw
      expected_fields: ["api_key"]
    allowed_actions:
      - name: get_gateway_health
        description: Health
        handler: clearing_gateway.get_gateway_health
        param_schema_id: clearing_gateway.get_gateway_health.v1
        risk_override: low
        read_only: true
`;
    expect(() => FileTargetRegistry.fromYamlString(downgradeRisk)).toThrow(
      /cannot downgrade risk_tier/i,
    );
  });
});
