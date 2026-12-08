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
