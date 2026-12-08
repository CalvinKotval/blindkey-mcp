import { inspect } from "node:util";

export class SecretScrubbedError extends Error {
  constructor(message = "SecretBox has already been scrubbed") {
    super(message);
    this.name = "SecretScrubbedError";
  }
}

/**
 * Non-serializable secret container backed by mutable Buffers.
 * toJSON(), toString(), valueOf(), and util.inspect.custom all return "[REDACTED]".
 */
export interface SecretBox extends Disposable {
  readonly fields: readonly string[];
  readonly isScrubbed: boolean;

  /** Controlled access strictly inside trusted ActionExecutor leaf handlers. */
  withSecretBytes<T>(
    fn: (secrets: Readonly<Record<string, Readonly<Uint8Array>>>) => Promise<T> | T,
  ): Promise<T>;

  /** Registers raw + encoded representations with a RedactionFilter. */
  registerForRedaction(registerFn: (rawBytes: Uint8Array) => void): void;

  /** Overwrites all backing buffers with 0x00 and locks future reads. */
  scrub(): void;
}

export class SecretBoxImpl implements SecretBox {
  readonly #entries = new Map<string, Buffer>();
  #scrubbed = false;

  constructor(secrets: Readonly<Record<string, string | Uint8Array>>) {
    for (const [key, value] of Object.entries(secrets)) {
      if (typeof value === "string") {
        this.#entries.set(key, Buffer.from(value, "utf8"));
      } else if (value instanceof Uint8Array) {
        const copy = Buffer.allocUnsafe(value.byteLength);
        Buffer.from(value.buffer, value.byteOffset, value.byteLength).copy(copy);
        this.#entries.set(key, copy);
      }
    }
  }

  get fields(): readonly string[] {
    return Object.freeze([...this.#entries.keys()]);
  }

  get isScrubbed(): boolean {
    return this.#scrubbed;
  }

  async withSecretBytes<T>(
    fn: (secrets: Readonly<Record<string, Readonly<Uint8Array>>>) => Promise<T> | T,
  ): Promise<T> {
    if (this.#scrubbed) {
      throw new SecretScrubbedError();
    }
    const view: Record<string, Readonly<Uint8Array>> = {};
    for (const [key, buf] of this.#entries.entries()) {
      // Pass a Buffer view over the backing buffer (read-only contract at TS level)
      view[key] = buf;
    }
    Object.freeze(view);
    return await fn(view);
  }

  registerForRedaction(registerFn: (rawBytes: Uint8Array) => void): void {
    if (this.#scrubbed) {
      return;
    }
    for (const buf of this.#entries.values()) {
      registerFn(buf);
    }
  }

  scrub(): void {
    if (this.#scrubbed) {
      return;
    }
    for (const buf of this.#entries.values()) {
      buf.fill(0);
    }
    this.#entries.clear();
    this.#scrubbed = true;
  }

  [Symbol.dispose](): void {
    this.scrub();
  }

  toJSON(): string {
    return "[REDACTED]";
  }

  toString(): string {
    return "[REDACTED]";
  }

  valueOf(): string {
    return "[REDACTED]";
  }

  get [Symbol.toStringTag](): string {
    return "REDACTED";
  }

  [inspect.custom](): string {
    return "[SecretBox: REDACTED]";
  }
}

export function isSecretBox(value: unknown): value is SecretBox {
  return (
    typeof value === "object" &&
    value !== null &&
    value instanceof SecretBoxImpl
  );
}
