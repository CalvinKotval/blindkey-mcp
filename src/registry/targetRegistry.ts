import { readFile } from "node:fs/promises";
import { parse as parseYaml } from "yaml";
import {
  assertNoInlineSecrets,
  maxRiskTier,
  TargetsConfigSchema,
  type EndpointProtocol,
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
}

/** Safe projection returned by list_targets — zero internal topology or Vault paths. */
export interface SafeTargetMetadata {
  readonly target_id: TargetId;
  readonly description: string;
  readonly risk_tier: RiskTier;
  readonly allowed_actions: readonly string[];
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
}

export class FileTargetRegistry implements TargetRegistry {
  readonly #targets = new Map<TargetId, TargetDefinition>();

  private constructor(targets: TargetDefinition[]) {
    for (const t of targets) {
      this.#targets.set(t.targetId, t);
    }
  }

  static async fromFile(filePath: string): Promise<FileTargetRegistry> {
    const raw = await readFile(filePath, "utf8");
    return FileTargetRegistry.fromYamlString(raw);
  }

  static fromYamlString(yamlText: string): FileTargetRegistry {
    const parsed: unknown = parseYaml(yamlText);
    assertNoInlineSecrets(parsed);
    const validated = TargetsConfigSchema.parse(parsed);

    const targets: TargetDefinition[] = validated.targets.map((t) =>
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
      }),
    );

    return new FileTargetRegistry(targets);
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
}
