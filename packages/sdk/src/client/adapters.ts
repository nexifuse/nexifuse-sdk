/**
 * Adapter seams. The SDK is the engine; everything that touches the on-prem Hub,
 * Core, Vault, or Midnight is behind an interface so the engine never hard-codes
 * infrastructure. The LocalRecordSource is an in-memory implementation for tests,
 * demos, and air-gapped dev; a real HttpRecordSource (talking to the Hub) drops in
 * without changing any engine code.
 */

export interface RecordHandle {
  drawId: number;
  recordType?: string;
  /**
   * The record as the Hub returns it - encrypted. This is NOT plaintext PHI; it
   * is the envelope-encrypted payload the caller decrypts locally with a key the
   * SDK never sees. Carried only between the caller and the local Hub.
   */
  ciphertext: string;
}

/**
 * Where `NexiFuse.access` fetches a record by draw id, after it has minted the access
 * attestation. `fetch` returns `null` for an unknown draw. `LocalRecordSource` is the
 * in-memory version.
 */
export interface RecordSource {
  /** Fetch a record from the on-prem Hub. PHI never leaves the Hub↔caller path. */
  fetch(drawId: number): Promise<RecordHandle | null>;
}

/** In-memory record source - tests / demos / air-gapped dev. */
export class LocalRecordSource implements RecordSource {
  #records = new Map<number, RecordHandle>();
  put(rec: RecordHandle): void {
    this.#records.set(rec.drawId, rec);
  }
  async fetch(drawId: number): Promise<RecordHandle | null> {
    return this.#records.get(drawId) ?? null;
  }
}

/**
 * TransportRecorder - an egress guard. Every outbound payload to a non-Hub host
 * (proof server, anchor witness, telemetry) is routed through `send`, which
 * records (host, payload). Tests assert that no record bytes ever appear in a
 * non-Hub payload (tenet §5: zero PHI egress).
 */
export interface OutboundCall {
  host: string;
  kind: 'hub' | 'proof-server' | 'anchor' | 'telemetry' | 'other';
  payload: unknown;
}

/**
 * Appends every `OutboundCall` passed to `send` to `calls`; it records only and sends nothing.
 * `nonHubPayloads()` returns what went to non-Hub hosts, for zero-PHI-egress assertions.
 */
export class TransportRecorder {
  readonly calls: OutboundCall[] = [];
  send(call: OutboundCall): void {
    this.calls.push(call);
  }
  /** All payloads sent to non-Hub destinations. */
  nonHubPayloads(): unknown[] {
    return this.calls.filter((c) => c.kind !== 'hub').map((c) => c.payload);
  }
}
