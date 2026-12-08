import { z } from "zod";

export const RiskTierSchema = z.enum(["low", "medium", "high"]);
export type RiskTier = z.infer<typeof RiskTierSchema>;

export const TargetCategorySchema = z.enum([
  "database",
  "admin_portal",
  "directory",
  "clearing_gateway",
  "package_registry",
  "internal_api",
  "platform_onboarding",
]);
export type TargetCategory = z.infer<typeof TargetCategorySchema>;

export const ProtocolSchema = z.enum([
  "postgres",
  "https",
  "ldaps",
  "sftp",
  "fix-tls",
]);
export type EndpointProtocol = z.infer<typeof ProtocolSchema>;

export const SecretEngineSchema = z.enum(["kv-v2", "database", "dynamic"]);
export type SecretEngine = z.infer<typeof SecretEngineSchema>;

export const ProxyHttpMethodSchema = z.enum([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);
export type ProxyHttpMethod = z.infer<typeof ProxyHttpMethodSchema>;

export const ProxyAuthInjectionSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("bearer"),
      field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("header"),
      header_name: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z0-9-]+$/),
      field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("basic"),
      username_field: z.string().min(1).max(64),
      password_field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("mtls_and_bearer"),
      cert_field: z.string().min(1).max(64),
      key_field: z.string().min(1).max(64),
      token_field: z.string().min(1).max(64),
    })
    .strict(),
  z
    .object({
      type: z.literal("mtls_and_header"),
      cert_field: z.string().min(1).max(64),
      key_field: z.string().min(1).max(64),
      header_name: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[A-Za-z0-9-]+$/),
      field: z.string().min(1).max(64),
    })
    .strict(),
]);
export type ProxyAuthInjectionYaml = z.infer<typeof ProxyAuthInjectionSchema>;

export const ProxyConfigYamlSchema = z
  .object({
    enabled: z.boolean(),
    auth_injection: ProxyAuthInjectionSchema,
    allowed_methods: z.array(ProxyHttpMethodSchema).min(1),
    allowed_path_prefixes: z
      .array(z.string().regex(/^\/[A-Za-z0-9/_.-]*$/))
      .min(1),
    max_ttl_seconds: z.number().int().min(10).max(600).optional(),
    risk_override: RiskTierSchema.optional(),
  })
  .strict();

const FORBIDDEN_SECRET_KEY_PATTERN =
  /^(?:password|passwd|pwd|api_key|apiKey|private_key|privateKey|secret_value|secretValue|access_token|accessToken|refresh_token|vault_token|bind_password|client_key_pem|dsn|connection_string|connectionString)$/i;

const FORBIDDEN_SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{12,}\b/,
  /\bs\.[A-Za-z0-9]{16,}\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]+:[^@\s/]+@/,
];

export function assertNoInlineSecrets(value: unknown, path = "$"): void {
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === "string") {
    for (const pattern of FORBIDDEN_SECRET_VALUE_PATTERNS) {
      if (pattern.test(value)) {
        throw new Error(
          `Configuration security violation at ${path}: inline credential pattern detected.`,
        );
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertNoInlineSecrets(item, `${path}[${idx}]`));
    return;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_SECRET_KEY_PATTERN.test(k)) {
        throw new Error(
          `Configuration security violation at ${path}.${k}: forbidden secret key in config.`,
        );
      }
      assertNoInlineSecrets(v, `${path}.${k}`);
    }
  }
}

const RISK_ORDER: Record<RiskTier, number> = {
  low: 0,
  medium: 1,
  high: 2,
};

export function maxRiskTier(base: RiskTier, override?: RiskTier): RiskTier {
  if (!override) {
    return base;
  }
  return RISK_ORDER[override] >= RISK_ORDER[base] ? override : base;
}

export const EndpointYamlSchema = z
  .object({
    protocol: ProtocolSchema,
    host: z.string().min(1).max(253),
    port: z.number().int().min(1).max(65535),
    tls_verify: z.literal(true),
    base_path: z
      .string()
      .regex(/^\/[A-Za-z0-9/_-]*$/)
      .optional(),
  })
  .strict();

export const SecretRefYamlSchema = z
  .object({
    engine: SecretEngineSchema,
    mount: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/),
    path: z
      .string()
      .min(1)
      .max(256)
      .refine((p) => !p.startsWith("/") && !p.includes(".."), {
        message: "secret_ref.path must be relative without '..' traversal",
      }),
    expected_fields: z.array(z.string().min(1).max(64)).min(1),
    ttl_seconds: z.number().int().min(10).max(86400).optional(),
  })
  .strict();

export const ActionYamlSchema = z
  .object({
    name: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-z][a-z0-9_]*$/),
    description: z.string().min(1).max(300),
    handler: z
      .string()
      .min(1)
      .max(100)
      .regex(/^[a-z_]+\.[a-z0-9_]+$/),
    param_schema_id: z.string().min(1).max(100),
    risk_override: RiskTierSchema.optional(),
    read_only: z.boolean(),
  })
  .strict();

function getAuthInjectionFieldRefs(auth: ProxyAuthInjectionYaml): string[] {
  switch (auth.type) {
    case "bearer":
    case "header":
      return [auth.field];
    case "basic":
      return [auth.username_field, auth.password_field];
    case "mtls_and_bearer":
      return [auth.cert_field, auth.key_field, auth.token_field];
    case "mtls_and_header":
      return [auth.cert_field, auth.key_field, auth.field];
  }
}

export const TargetYamlSchema = z
  .object({
    target_id: z
      .string()
      .min(2)
      .max(64)
      .regex(/^[a-z0-9][a-z0-9-]*$/),
    display_name: z.string().min(1).max(120),
    description: z.string().min(1).max(500),
    category: TargetCategorySchema,
    risk_tier: RiskTierSchema,
    required_scopes: z.array(z.string().min(1).max(100)).min(1),
    endpoint: EndpointYamlSchema,
    secret_ref: SecretRefYamlSchema,
    allowed_actions: z.array(ActionYamlSchema).min(1),
    proxy: ProxyConfigYamlSchema.optional(),
  })
  .strict()
  .superRefine((target, ctx) => {
    const seenActions = new Set<string>();
    for (const action of target.allowed_actions) {
      if (seenActions.has(action.name)) {
        ctx.addIssue({
          code: "custom",
          message: `Duplicate action '${action.name}' on target '${target.target_id}'`,
        });
      }
      seenActions.add(action.name);

      if (
        action.risk_override &&
        RISK_ORDER[action.risk_override] < RISK_ORDER[target.risk_tier]
      ) {
        ctx.addIssue({
          code: "custom",
          message: `Action '${action.name}' on '${target.target_id}' cannot downgrade risk_tier from '${target.risk_tier}' to '${action.risk_override}'`,
        });
      }
    }

    if (target.proxy) {
      if (
        target.proxy.risk_override &&
        RISK_ORDER[target.proxy.risk_override] < RISK_ORDER[target.risk_tier]
      ) {
        ctx.addIssue({
          code: "custom",
          message: `Proxy on '${target.target_id}' cannot downgrade risk_tier from '${target.risk_tier}' to '${target.proxy.risk_override}'`,
        });
      }

      if (target.proxy.enabled && target.endpoint.protocol !== "https") {
        ctx.addIssue({
          code: "custom",
          message: `Proxy on '${target.target_id}' requires endpoint.protocol 'https' (got '${target.endpoint.protocol}')`,
        });
      }

      const expectedSet = new Set(target.secret_ref.expected_fields);
      for (const fieldRef of getAuthInjectionFieldRefs(
        target.proxy.auth_injection,
      )) {
        if (!expectedSet.has(fieldRef)) {
          ctx.addIssue({
            code: "custom",
            message: `Proxy auth_injection field '${fieldRef}' on '${target.target_id}' must exist in secret_ref.expected_fields`,
          });
        }
      }
    }
  });

export const TargetsConfigSchema = z
  .object({
    version: z.literal("1.0"),
    targets: z.array(TargetYamlSchema).min(1),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    const seenTargets = new Set<string>();
    for (const target of cfg.targets) {
      if (seenTargets.has(target.target_id)) {
        ctx.addIssue({
          code: "custom",
          message: `Duplicate target_id '${target.target_id}'`,
        });
      }
      seenTargets.add(target.target_id);
    }
  });

export const PolicyConfigSchema = z
  .object({
    version: z.literal("1.0"),
    change_ticket: z
      .object({
        patterns: z.array(z.string().min(1)).min(1),
        required_for_tiers: z.array(RiskTierSchema),
      })
      .strict(),
    approval: z
      .object({
        required_for_tiers: z.array(RiskTierSchema),
        ttl_seconds: z.number().int().min(30).max(86400),
        enforce_sod: z.literal(true),
        require_params_for_mutating: z.boolean(),
      })
      .strict(),
    proxy: z
      .object({
        default_ttl_seconds: z.number().int().min(10).max(600),
        max_ttl_seconds: z.number().int().min(10).max(600),
        max_active_sessions_per_caller: z.number().int().min(1).max(50),
      })
      .strict()
      .optional(),
    roles: z.record(
      z.string().min(1),
      z.array(z.string().min(1).max(100)),
    ),
  })
  .strict();

export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;
export type TargetsConfig = z.infer<typeof TargetsConfigSchema>;
