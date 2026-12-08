import { readFile } from "node:fs/promises";
import { parse as parseYaml } from "yaml";
import {
  assertNoInlineSecrets,
  maxRiskTier,
  TargetsConfigSchema,
  type EndpointProtocol,
  type ProxyHttpMethod,
  type RiskTier,
  type SecretEngine,
  type TargetCategory,
} from "./schema.js";

export type TargetId = string;

export interface SecretRef {
  readonly engine: SecretEngine;
  readonly mount: string;
  readonly path: string;
  readonly expectedFields: readonly string[];
  readonly ttlSeconds?: number;
}

export interface ActionDefinition {
  readonly name: string;
  readonly description: string;
  readonly handler: string;
  readonly paramSchemaId: string;
  readonly riskOverride?: RiskTier;
  readonly readOnly: boolean;
}

export interface PinnedEndpoint {
  readonly host: string;
  readonly port: number;
  readonly protocol: EndpointProtocol;
  readonly tlsVerify: true;
  readonly basePath?: string;
}

export type ProxyAuthInjection =
  | { readonly type: "bearer"; readonly field: string }
  | { readonly type: "header"; readonly headerName: string; readonly field: string }
  | {
      readonly type: "basic";
      readonly usernameField: string;
      readonly passwordField: string;
    }
  | {
      readonly type: "mtls_and_bearer";
      readonly certField: string;
      readonly keyField: string;
      readonly tokenField: string;
    }
  | {
      readonly type: "mtls_and_header";
      readonly certField: string;
      readonly keyField: string;
      readonly headerName: string;
      readonly field: string;
    };

export interface ProxyConfig {
  readonly enabled: boolean;
  readonly authInjection: ProxyAuthInjection;
  readonly allowedMethods: readonly ProxyHttpMethod[];
  readonly allowedPathPrefixes: readonly string[];
  readonly maxTtlSeconds?: number;
  readonly riskOverride?: RiskTier;
}

export interface TargetDefinition {
  readonly targetId: TargetId;
  readonly displayName: string;
  readonly description: string;
  readonly category: TargetCategory;
  readonly riskTier: RiskTier;
  readonly requiredScopes: readonly string[];
  readonly allowedActions: readonly ActionDefinition[];
  readonly endpoint: PinnedEndpoint;
  readonly secretRef: SecretRef;
  readonly proxy?: ProxyConfig;
}

/** Safe projection returned by list_targets — zero internal topology or Vault paths. */
export interface SafeTargetMetadata {
  readonly target_id: TargetId;
  readonly description: string;
  readonly risk_tier: RiskTier;
  readonly allowed_actions: readonly string[];
  readonly proxy_supported: boolean;
}

export interface TargetFilter {
  readonly risk_tier?: RiskTier;
  readonly category?: TargetCategory;
  readonly search?: string;
}

export interface TargetRegistry {
  listTargets(
    callerScopes: ReadonlySet<string>,
    filter?: TargetFilter,
  ): SafeTargetMetadata[];
  getTarget(targetId: TargetId): TargetDefinition | undefined;
  getAction(targetId: TargetId, actionName: string): ActionDefinition | undefined;
  getEffectiveRiskTier(targetId: TargetId, actionName: string): RiskTier | undefined;
  getEffectiveProxyRiskTier(targetId: TargetId): RiskTier | undefined;
}

export class FileTargetRegistry implements TargetRegistry {
  readonly #targets = new Map<TargetId, TargetDefinition>();

  private constructor(targets: TargetDefinition[]) {
    for (const t of targets) {
      if (this.#targets.has(t.targetId)) {
        throw new Error(
          `Duplicate target_id '${t.targetId}' across loaded catalogs.`,
        );
      }
      this.#targets.set(t.targetId, t);
    }
  }

  static async fromFile(filePath: string): Promise<FileTargetRegistry> {
    return FileTargetRegistry.fromFiles([filePath]);
  }

  static async fromFiles(
    filePaths: readonly string[],
  ): Promise<FileTargetRegistry> {
    if (filePaths.length === 0) {
      throw new Error("At least one target catalog file must be provided.");
    }
    const yamlTexts = await Promise.all(
      filePaths.map((p) => readFile(p, "utf8")),
    );
    return FileTargetRegistry.fromYamlStrings(yamlTexts);
  }

  static fromYamlString(yamlText: string): FileTargetRegistry {
    return FileTargetRegistry.fromYamlStrings([yamlText]);
  }

  static fromYamlStrings(yamlTexts: readonly string[]): FileTargetRegistry {
    if (yamlTexts.length === 0) {
      throw new Error("At least one YAML catalog must be provided.");
    }
    const allTargets: TargetDefinition[] = [];
    for (const yamlText of yamlTexts) {
      const parsed: unknown = parseYaml(yamlText);
      assertNoInlineSecrets(parsed);
      const validated = TargetsConfigSchema.parse(parsed);

      for (const t of validated.targets) {
        let proxy: ProxyConfig | undefined;
        if (t.proxy) {
          let authInjection: ProxyAuthInjection;
          const ai = t.proxy.auth_injection;
          switch (ai.type) {
            case "bearer":
              authInjection = Object.freeze({ type: "bearer", field: ai.field });
              break;
            case "header":
              authInjection = Object.freeze({
                type: "header",
                headerName: ai.header_name,
                field: ai.field,
              });
              break;
            case "basic":
              authInjection = Object.freeze({
                type: "basic",
                usernameField: ai.username_field,
                passwordField: ai.password_field,
              });
              break;
            case "mtls_and_bearer":
              authInjection = Object.freeze({
                type: "mtls_and_bearer",
                certField: ai.cert_field,
                keyField: ai.key_field,
                tokenField: ai.token_field,
              });
              break;
            case "mtls_and_header":
              authInjection = Object.freeze({
                type: "mtls_and_header",
                certField: ai.cert_field,
                keyField: ai.key_field,
                headerName: ai.header_name,
                field: ai.field,
              });
              break;
          }
          proxy = Object.freeze({
            enabled: t.proxy.enabled,
            authInjection,
            allowedMethods: Object.freeze([...t.proxy.allowed_methods]),
            allowedPathPrefixes: Object.freeze([...t.proxy.allowed_path_prefixes]),
            maxTtlSeconds: t.proxy.max_ttl_seconds,
            riskOverride: t.proxy.risk_override,
          });
        }

        allTargets.push(
          Object.freeze({
            targetId: t.target_id,
            displayName: t.display_name,
            description: t.description,
            category: t.category,
            riskTier: t.risk_tier,
            requiredScopes: Object.freeze([...t.required_scopes]),
            endpoint: Object.freeze({
              protocol: t.endpoint.protocol,
              host: t.endpoint.host,
              port: t.endpoint.port,
              tlsVerify: true as const,
              basePath: t.endpoint.base_path,
            }),
            secretRef: Object.freeze({
              engine: t.secret_ref.engine,
              mount: t.secret_ref.mount,
              path: t.secret_ref.path,
              expectedFields: Object.freeze([...t.secret_ref.expected_fields]),
              ttlSeconds: t.secret_ref.ttl_seconds,
            }),
            allowedActions: Object.freeze(
              t.allowed_actions.map((a) =>
                Object.freeze({
                  name: a.name,
                  description: a.description,
                  handler: a.handler,
                  paramSchemaId: a.param_schema_id,
                  riskOverride: a.risk_override,
                  readOnly: a.read_only,
                }),
              ),
            ),
            ...(proxy ? { proxy } : {}),
          }),
        );
      }
    }

    return new FileTargetRegistry(allTargets);
  }

  listTargets(
    callerScopes: ReadonlySet<string>,
    filter?: TargetFilter,
  ): SafeTargetMetadata[] {
    const searchLower = filter?.search?.trim().toLowerCase();
    const results: SafeTargetMetadata[] = [];

    for (const target of this.#targets.values()) {
      // Least-privilege discovery: caller must hold all required scopes
      const hasAllScopes = target.requiredScopes.every((s) =>
        callerScopes.has(s),
      );
      if (!hasAllScopes) {
        continue;
      }

      if (filter?.risk_tier && target.riskTier !== filter.risk_tier) {
        continue;
      }
      if (filter?.category && target.category !== filter.category) {
        continue;
      }
      if (
        searchLower &&
        !target.targetId.toLowerCase().includes(searchLower) &&
        !target.description.toLowerCase().includes(searchLower)
      ) {
        continue;
      }

      results.push({
        target_id: target.targetId,
        description: target.description,
        risk_tier: target.riskTier,
        allowed_actions: target.allowedActions.map((a) => a.name),
        proxy_supported: Boolean(target.proxy?.enabled),
      });
    }

    return results;
  }

  getTarget(targetId: TargetId): TargetDefinition | undefined {
    return this.#targets.get(targetId);
  }

  getAction(targetId: TargetId, actionName: string): ActionDefinition | undefined {
    const target = this.#targets.get(targetId);
    if (!target) {
      return undefined;
    }
    return target.allowedActions.find((a) => a.name === actionName);
  }

  getEffectiveRiskTier(targetId: TargetId, actionName: string): RiskTier | undefined {
    const target = this.#targets.get(targetId);
    if (!target) {
      return undefined;
    }
    const action = target.allowedActions.find((a) => a.name === actionName);
    if (!action) {
      return undefined;
    }
    return maxRiskTier(target.riskTier, action.riskOverride);
  }

  getEffectiveProxyRiskTier(targetId: TargetId): RiskTier | undefined {
    const target = this.#targets.get(targetId);
    if (!target || !target.proxy?.enabled) {
      return undefined;
    }
    return maxRiskTier(target.riskTier, target.proxy.riskOverride);
  }
}
