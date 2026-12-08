import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";

export interface AuditSink {
  write(ndjsonLine: string): Promise<void>;
}

/** Writes NDJSON audit records strictly to stderr (never stdout, preserving MCP stdio framing). */
export class StderrAuditSink implements AuditSink {
  async write(ndjsonLine: string): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      process.stderr.write(`${ndjsonLine}\n`, "utf8", (err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
    });
  }
}

export class FileAuditSink implements AuditSink {
  readonly #filePath: string;
  #dirEnsured = false;

  constructor(filePath: string) {
    this.#filePath = filePath;
  }

  async write(ndjsonLine: string): Promise<void> {
    if (!this.#dirEnsured) {
      await mkdir(dirname(this.#filePath), { recursive: true, mode: 0o700 });
      this.#dirEnsured = true;
    }
    await appendFile(this.#filePath, `${ndjsonLine}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  }
}

export class MemoryAuditSink implements AuditSink {
  readonly lines: string[] = [];

  async write(ndjsonLine: string): Promise<void> {
    this.lines.push(ndjsonLine);
  }

  getEvents<T = Record<string, unknown>>(): T[] {
    return this.lines.map((line) => JSON.parse(line) as T);
  }
}

export class MultiAuditSink implements AuditSink {
  readonly #sinks: readonly AuditSink[];

  constructor(sinks: readonly AuditSink[]) {
    if (sinks.length === 0) {
      throw new Error("MultiAuditSink requires at least one sink");
    }
    this.#sinks = [...sinks];
  }

  async write(ndjsonLine: string): Promise<void> {
    // Fail-closed: if any sink fails, propagate rejection
    await Promise.all(this.#sinks.map((s) => s.write(ndjsonLine)));
  }
}
