import { z } from "zod";

const EMPLOYEE_ID_REGEX = /^[A-Za-z0-9._-]{2,64}$/;
const BATCH_ID_REGEX = /^BATCH-[A-Z0-9-]{4,40}$/;
const SETTLEMENT_ID_REGEX = /^STL-[0-9]{6,16}$/;
const CLEARING_BATCH_ID_REGEX = /^ACH-[0-9]{8}-[0-9A-Z]{4,12}$/;

const NoControlCharsString = (maxLen: number) =>
  z
    .string()
    .min(1)
    .max(maxLen)
    .refine((s) => !/[\u0000-\u001F\u007F]/.test(s), {
      message: "Control characters are not allowed",
    });

export const PARAM_SCHEMAS: ReadonlyMap<string, z.ZodType<Record<string, unknown>>> =
  new Map<string, z.ZodType<Record<string, unknown>>>([
    [
      "directory.lookup_user_status.v1",
      z
        .object({
          employee_id: z.string().regex(EMPLOYEE_ID_REGEX),
        })
        .strict(),
    ],
    [
      "directory.list_user_groups.v1",
      z
        .object({
          employee_id: z.string().regex(EMPLOYEE_ID_REGEX),
        })
        .strict(),
    ],
    [
      "admin_portal.get_batch_status.v1",
      z
        .object({
          batch_id: z.string().regex(BATCH_ID_REGEX),
        })
        .strict(),
    ],
    [
      "admin_portal.retry_failed_batch.v1",
      z
        .object({
          batch_id: z.string().regex(BATCH_ID_REGEX),
          reason_code: z.enum([
            "TRANSIENT_TIMEOUT",
            "UPSTREAM_FEED_DELAY",
            "MANUAL_RECON_RETRY",
          ]),
        })
        .strict(),
    ],
    [
      "database.check_settlement_record.v1",
      z
        .object({
          settlement_id: z.string().regex(SETTLEMENT_ID_REGEX),
        })
        .strict(),
    ],
    [
      "database.reprocess_stuck_entry.v1",
      z
        .object({
          settlement_id: z.string().regex(SETTLEMENT_ID_REGEX),
          expected_current_state: z.literal("STUCK"),
          operator_note: NoControlCharsString(200),
        })
        .strict(),
    ],
    [
      "clearing_gateway.get_gateway_health.v1",
      z
        .object({
          rail: z.enum(["ACH", "FEDNOW"]),
        })
        .strict(),
    ],
    [
      "clearing_gateway.release_held_batch.v1",
      z
        .object({
          batch_id: z.string().regex(CLEARING_BATCH_ID_REGEX),
          compliance_case_id: z.string().regex(/^CMP-[0-9]{6,12}$/),
          expected_item_count: z.number().int().min(1).max(100000),
        })
        .strict(),
    ],
    // SDLC Builders catalog schemas
    [
      "builders.verify_package_provenance.v1",
      z
        .object({
          package_name: z
            .string()
            .regex(/^(@[a-z0-9-]+\/)?[a-z0-9._-]{1,100}$/),
          version: z
            .string()
            .regex(/^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$/),
        })
        .strict(),
    ],
    [
      "builders.list_internal_packages.v1",
      z
        .object({
          scope: z.string().regex(/^@[a-z0-9-]{1,40}$/),
        })
        .strict(),
    ],
    [
      "builders.run_smoke_check.v1",
      z
        .object({
          endpoint_suite: z.enum(["health", "orders", "webhooks"]),
        })
        .strict(),
    ],
    [
      "builders.reset_test_sandbox.v1",
      z
        .object({
          sandbox_id: z.string().regex(/^SBX-[A-Z0-9-]{4,32}$/),
        })
        .strict(),
    ],
    [
      "builders.run_migration_dry_run.v1",
      z
        .object({
          migration_id: z.string().regex(/^MIG-[0-9]{4,12}$/),
        })
        .strict(),
    ],
    [
      "builders.apply_staging_migration.v1",
      z
        .object({
          migration_id: z.string().regex(/^MIG-[0-9]{4,12}$/),
          git_sha: z.string().regex(/^[0-9a-f]{7,40}$/),
        })
        .strict(),
    ],
    [
      "builders.generate_workload_identity_binding.v1",
      z
        .object({
          app_name: z.string().regex(/^[a-z][a-z0-9-]{2,48}$/),
          namespace: z.string().regex(/^[a-z][a-z0-9-]{1,48}$/),
        })
        .strict(),
    ],
    [
      "builders.register_app_secret_binding.v1",
      z
        .object({
          app_name: z.string().regex(/^[a-z][a-z0-9-]{2,48}$/),
          namespace: z.string().regex(/^[a-z][a-z0-9-]{1,48}$/),
          vault_role: z.string().regex(/^[a-z0-9_-]{3,64}$/),
        })
        .strict(),
    ],
  ]);

export function validateActionParams(
  paramSchemaId: string,
  params: unknown,
): { ok: true; data: Record<string, unknown> } | { ok: false; message: string } {
  const schema = PARAM_SCHEMAS.get(paramSchemaId);
  if (!schema) {
    return { ok: false, message: "No parameter schema registered for action." };
  }
  const parsed = schema.safeParse(params);
  if (!parsed.success) {
    return {
      ok: false,
      message: "Action parameters failed strict schema validation.",
    };
  }
  return { ok: true, data: parsed.data };
}
