import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { FileTargetRegistry } from "../../src/registry/targetRegistry.js";

describe("TargetRegistry", () => {
  it("loads dual-persona catalogs and projects only safe metadata within caller scopes", async () => {
    const registry = await FileTargetRegistry.fromFiles([
      resolve("config/catalogs/sdlc-builders.yaml"),
      resolve("config/catalogs/backoffice-ops.yaml"),
    ]);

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
      proxy_supported: false,
    });

    // Builder scopes see only builder targets
    const builderTargets = registry.listTargets(
      new Set([
        "builder:packages:read",
        "builder:staging:test",
        "builder:staging:db",
      ]),
    );
    expect(builderTargets.map((t) => t.target_id)).toEqual([
      "artifactory-npm-registry",
      "staging-payments-api",
      "staging-ledger-db",
    ]);
    expect(builderTargets.map((t) => t.proxy_supported)).toEqual([
      true,
      true,
      false,
    ]);

    // Ensure no secret_ref, endpoint, or required_scopes leak onto safe projection
    expect("secret_ref" in readonlyTargets[0]!).toBe(false);
    expect("endpoint" in readonlyTargets[0]!).toBe(false);
    expect("required_scopes" in readonlyTargets[0]!).toBe(false);

    // Filter by risk_tier
    const allScopes = new Set([
      "backoffice:directory:read",
      "backoffice:recon:operate",
      "backoffice:ledger:query",
      "backoffice:clearing:execute",
    ]);
    const highTargets = registry.listTargets(allScopes, { risk_tier: "high" });
    expect(highTargets.map((t) => t.target_id)).toEqual(["ach-clearing-gateway"]);
  });

  it("rejects duplicate target_id across merged catalogs and invalid proxy configs", () => {
    const sampleCatalog = `
version: "1.0"
targets:
  - target_id: dup-target
    display_name: Dup
    description: Duplicate test
    category: package_registry
    risk_tier: low
    required_scopes: ["builder:packages:read"]
    endpoint:
      protocol: https
      host: artifactory.eng.internal
      port: 443
      tls_verify: true
    secret_ref:
      engine: kv-v2
      mount: secret
      path: sdlc/artifactory
      expected_fields: ["api_token"]
    allowed_actions:
      - name: list_internal_packages
        description: List
        handler: builders.list_internal_packages
        param_schema_id: builders.list_internal_packages.v1
        read_only: true
`;
    expect(() =>
      FileTargetRegistry.fromYamlStrings([sampleCatalog, sampleCatalog]),
    ).toThrow(/Duplicate target_id/i);

    const nonHttpsProxy = `
version: "1.0"
targets:
  - target_id: bad-proxy-target
    display_name: Bad Proxy
    description: Non-HTTPS proxy should fail
    category: database
    risk_tier: medium
    required_scopes: ["builder:staging:db"]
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
    proxy:
      enabled: true
      auth_injection:
        type: bearer
        field: username
      allowed_methods: ["GET"]
      allowed_path_prefixes: ["/v1/"]
    allowed_actions:
      - name: run_migration_dry_run
        description: Dry run
        handler: builders.run_migration_dry_run
        param_schema_id: builders.run_migration_dry_run.v1
        read_only: true
`;
    expect(() => FileTargetRegistry.fromYamlString(nonHttpsProxy)).toThrow(
      /requires endpoint\.protocol 'https'/i,
    );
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
