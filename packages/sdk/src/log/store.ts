import fs from 'node:fs';
import path from 'node:path';
import {
  type LogEntry,
  type LogEntryBody,
  GENESIS_PREV,
  makeEntry,
  linkOk,
  verifyChain,
} from './hashchain.js';

/**
 * The receipt-specific part of a log entry: its `attId`, the "sha256:<64 hex>" hash of its core
 * (`coreHash`), and its `actorSig`. The store fills in `logId`, `seq` and the chain hashes.
 */
export interface AppendInput {
  attId: string;
  coreHash: string;
  actorSig: string;
}

/**
 * An append-only, hash-chained log of receipt entries (`MemoryLogStore`, `FileLogStore`).
 * `append()` chains a new entry onto the head, numbering from `seq` 0; `verify()` walks the
 * whole chain and reports the first `seq` where it breaks.
 */
export interface LogStore {
  readonly logId: string;
  head(): Promise<LogEntry | null>;
  append(input: AppendInput): Promise<LogEntry>;
  get(seq: number): Promise<LogEntry | null>;
  /** inclusive range [fromSeq, toSeq]; toSeq defaults to head. */
  range(fromSeq: number, toSeq?: number): Promise<LogEntry[]>;
  all(): Promise<LogEntry[]>;
  verify(): Promise<{ ok: boolean; brokenAt?: number | undefined; reason?: string | undefined }>;
}

function nextEntry(prev: LogEntry | null, logId: string, input: AppendInput): LogEntry {
  const body: LogEntryBody = {
    logId,
    seq: prev ? prev.seq + 1 : 0,
    prevHash: prev ? prev.entryHash : GENESIS_PREV,
    attId: input.attId,
    coreHash: input.coreHash,
    actorSig: input.actorSig,
  };
  return makeEntry(body);
}

/** In-memory log - tests, ephemeral runs. */
export class MemoryLogStore implements LogStore {
  readonly logId: string;
  #entries: LogEntry[] = [];

  constructor(logId: string) {
    this.logId = logId;
  }

  async head(): Promise<LogEntry | null> {
    return this.#entries.length ? this.#entries[this.#entries.length - 1]! : null;
  }
  async append(input: AppendInput): Promise<LogEntry> {
    const entry = nextEntry(await this.head(), this.logId, input);
    this.#entries.push(entry);
    return entry;
  }
  async get(seq: number): Promise<LogEntry | null> {
    return this.#entries[seq] ?? null;
  }
  async range(fromSeq: number, toSeq?: number): Promise<LogEntry[]> {
    const end = toSeq ?? this.#entries.length - 1;
    return this.#entries.slice(fromSeq, end + 1);
  }
  async all(): Promise<LogEntry[]> {
    return [...this.#entries];
  }
  async verify(): Promise<{ ok: boolean; brokenAt?: number | undefined; reason?: string | undefined }> {
    return verifyChain(this.#entries);
  }
}

/**
 * File-backed JSONL log - local-first, append-only, air-gap friendly. One JSON
 * object per line; the file IS the tamper-evident ledger and can be shipped to a
 * hospital SIEM. Appends are synchronous, so within one process the chain head is
 * always consistent with the file.
 *
 * Limits: one writer process per file (the chain is cached in memory, so a second
 * writer is not seen); appends are not fsync'd, so a crash can lose or truncate the
 * last line, and a truncated line makes the next load fail rather than be skipped.
 * Not a production store.
 */
export class FileLogStore implements LogStore {
  readonly logId: string;
  readonly #file: string;
  #cache: LogEntry[] | null = null;

  constructor(logId: string, file: string) {
    this.logId = logId;
    this.#file = file;
    const dir = path.dirname(file);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }

  #load(): LogEntry[] {
    if (this.#cache) return this.#cache;
    if (!fs.existsSync(this.#file)) {
      this.#cache = [];
      return this.#cache;
    }
    const lines = fs.readFileSync(this.#file, 'utf8').split('\n').filter((l) => l.trim().length > 0);
    this.#cache = lines.map((l) => JSON.parse(l) as LogEntry);
    return this.#cache;
  }

  async head(): Promise<LogEntry | null> {
    const e = this.#load();
    return e.length ? e[e.length - 1]! : null;
  }
  async append(input: AppendInput): Promise<LogEntry> {
    const entries = this.#load();
    const prev = entries.length ? entries[entries.length - 1]! : null;
    const entry = nextEntry(prev, this.logId, input);
    // Guard: never corrupt the chain even under a race.
    const link = linkOk(prev, entry);
    if (!link.ok) throw new Error(`refusing to append non-chaining entry: ${link.reason}`);
    fs.appendFileSync(this.#file, JSON.stringify(entry) + '\n');
    entries.push(entry);
    return entry;
  }
  async get(seq: number): Promise<LogEntry | null> {
    return this.#load()[seq] ?? null;
  }
  async range(fromSeq: number, toSeq?: number): Promise<LogEntry[]> {
    const entries = this.#load();
    const end = toSeq ?? entries.length - 1;
    return entries.slice(fromSeq, end + 1);
  }
  async all(): Promise<LogEntry[]> {
    return [...this.#load()];
  }
  async verify(): Promise<{ ok: boolean; brokenAt?: number | undefined; reason?: string | undefined }> {
    return verifyChain(this.#load());
  }
}
