import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  SecretBoxImpl,
  SecretScrubbedError,
} from "../../src/security/secretBox.js";

describe("SecretBox", () => {
  it("never exposes plaintext via serialization, string coercion, or util.inspect", () => {
    const canary = "SUPER_SECRET_VAULT_VALUE_987654";
    const box = new SecretBoxImpl({ api_key: canary });

    expect(JSON.stringify(box)).toBe('"[REDACTED]"');
    expect(String(box)).toBe("[REDACTED]");
    expect(`${box}`).toBe("[REDACTED]");
    expect(box.valueOf()).toBe("[REDACTED]");
    expect(inspect(box)).toBe("[SecretBox: REDACTED]");
    expect(Object.keys(box)).toEqual([]);
    expect(JSON.stringify({ nested: box })).not.toContain(canary);
    expect(box.fields).toEqual(["api_key"]);
  });

  it("scrubs backing memory buffers and rejects subsequent reads", async () => {
    const canary = "CANARY_SECRET_BYTES_12345";
    const box = new SecretBoxImpl({ password: canary });

    let capturedView: Readonly<Uint8Array> | undefined;
    await box.withSecretBytes((secrets) => {
      capturedView = secrets.password;
      expect(Buffer.from(capturedView!).toString("utf8")).toBe(canary);
    });

    expect(box.isScrubbed).toBe(false);
    box.scrub();
    expect(box.isScrubbed).toBe(true);

    // Backing buffer must be zero-filled
    expect([...capturedView!].every((b) => b === 0)).toBe(true);

    // Idempotent second scrub
    box.scrub();
    expect(box.isScrubbed).toBe(true);

    // Further reads fail closed
    await expect(box.withSecretBytes(() => "nope")).rejects.toThrow(
      SecretScrubbedError,
    );
  });
});
