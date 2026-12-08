import { isSecretBox } from "./secretBox.js";

const REDACTED = "[REDACTED]";
const REDACTED_BINARY = "[REDACTED_BINARY]";

const SENSITIVE_KEY_PATTERN =
  /^(?:.*(?:password|passwd|pwd|secret|api[_-]?key|private[_-]?key|client[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|vault[_-]?token|bind[_-]?password|authorization|dsn|connection[_-]?string).*)$/i;

const STATIC_SECRET_PATTERNS: ReadonlyArray<{
  readonly regex: RegExp;
  readonly replacement: string;
}> = [
  // Multi-line PEM private key blocks (must run early)
  {
    regex:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PEM_PRIVATE_KEY]",
  },
  // Vault tokens (service, batch, recovery, legacy s.)
  {
    regex: /\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{12,}\b/g,
    replacement: REDACTED,
  },
  {
    regex: /\bs\.[A-Za-z0-9]{16,}\b/g,
    replacement: REDACTED,
  },
  // JWTs
  {
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: REDACTED,
  },
  // AWS access key IDs
  {
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: REDACTED,
  },
  // Bearer / Basic authorization headers or strings
  {
    regex: /\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: `$1 ${REDACTED}`,
  },
  // DSN / URL embedded credentials: scheme://user:pass@host
  {
    regex: /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/g,
    replacement: `$1${REDACTED}$3`,
  },
  // Header or key=value pairs for common secret fields
  {
    regex:
      /\b(password|passwd|pwd|secret|api_key|apiKey|token|access_token|bind_password|client_key_pem|x-vault-token|authorization)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
    replacement: `$1$2${REDACTED}`,
  },
];

export interface RedactionFilter {
  /** Registers exact ephemeral secret values for the active execution scope (plus encoded variants). */
  registerSecretBytes(rawBytes: Uint8Array): void;
  /** Recursively redacts strings, objects, arrays, and Errors without mutating caller inputs. */
  redactValue<T>(value: T): T;
  redactString(input: string): string;
  /** Clears ephemeral secret fingerprints after the execution scope closes. */
  clearEphemeral(): void;
}

export class Redactor implements RedactionFilter {
  readonly #ephemeralVariants = new Set<string>();
  #sortedVariants: string[] = [];
  #dirty = false;

  createScope(): Redactor {
    return new Redactor();
  }

  registerSecretBytes(rawBytes: Uint8Array): void {
    if (rawBytes.byteLength === 0) {
      return;
    }

    const buf = Buffer.from(
      rawBytes.buffer,
      rawBytes.byteOffset,
      rawBytes.byteLength,
    );
    const utf8 = buf.toString("utf8");

    this.#addVariant(utf8);
    this.#addVariant(utf8.trim());

    // Encodings (only register if non-trivial length so short fields don't cause false positives)
    if (buf.byteLength >= 4) {
      this.#addVariant(buf.toString("base64"));
      this.#addVariant(buf.toString("base64url"));
      const hexLower = buf.toString("hex");
      this.#addVariant(hexLower);
      this.#addVariant(hexLower.toUpperCase());
    }

    const urlEncoded = encodeURIComponent(utf8);
    if (urlEncoded !== utf8) {
      this.#addVariant(urlEncoded);
    }

    const jsonEscaped = JSON.stringify(utf8).slice(1, -1);
    if (jsonEscaped !== utf8) {
      this.#addVariant(jsonEscaped);
    }

    // For multi-line secrets (such as PEM private keys), also register individual inner lines
    if (utf8.includes("\n")) {
      for (const rawLine of utf8.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (line.length >= 16) {
          this.#addVariant(line);
        }
      }
    }
  }

  #addVariant(candidate: string): void {
    // Require >= 4 chars so trivial single-char strings don't corrupt normal prose
    if (candidate.length >= 4) {
      this.#ephemeralVariants.add(candidate);
      this.#dirty = true;
    }
  }

  #getSortedVariants(): readonly string[] {
    if (this.#dirty) {
      this.#sortedVariants = [...this.#ephemeralVariants].sort(
        (a, b) => b.length - a.length,
      );
      this.#dirty = false;
    }
    return this.#sortedVariants;
  }

  redactString(input: string): string {
    if (!input) {
      return input;
    }

    let out = input;

    // 1. Dynamic active-secret exact + encoded variants first (longest-first)
    for (const secretVariant of this.#getSortedVariants()) {
      if (out.includes(secretVariant)) {
        out = out.split(secretVariant).join(REDACTED);
      }
    }

    // 2. Static pattern sweep
    for (const { regex, replacement } of STATIC_SECRET_PATTERNS) {
      regex.lastIndex = 0;
      out = out.replace(regex, replacement);
    }

    return out;
  }

  redactValue<T>(value: T): T {
    const seen = new WeakSet<object>();
    return this.#redactInternal(value, seen) as T;
  }

  #redactInternal(value: unknown, seen: WeakSet<object>): unknown {
    if (value === null || value === undefined) {
      return value;
    }
    if (typeof value === "string") {
      return this.redactString(value);
    }
    if (
      typeof value === "number" ||
      typeof value === "boolean" ||
      typeof value === "bigint"
    ) {
      return value;
    }
    if (typeof value === "symbol" || typeof value === "function") {
      return "[REDACTED_NON_SERIALIZABLE]";
    }

    if (isSecretBox(value)) {
      return REDACTED;
    }

    if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
      return REDACTED_BINARY;
    }

    if (value instanceof Date) {
      return value.toISOString();
    }

    if (value instanceof Error) {
      // Strip .stack, .cause, axios/fetch config/response metadata unconditionally
      return {
        name: this.redactString(value.name),
        message: this.redactString(value.message),
      };
    }

    if (typeof value === "object") {
      if (seen.has(value)) {
        return "[CIRCULAR]";
      }
      seen.add(value);

      if (Array.isArray(value)) {
        return value.map((item) => this.#redactInternal(item, seen));
      }

      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        if (SENSITIVE_KEY_PATTERN.test(k)) {
          out[k] = REDACTED;
        } else {
          out[k] = this.#redactInternal(v, seen);
        }
      }
      return out;
    }

    return REDACTED;
  }

  clearEphemeral(): void {
    this.#ephemeralVariants.clear();
    this.#sortedVariants = [];
    this.#dirty = false;
  }
}
