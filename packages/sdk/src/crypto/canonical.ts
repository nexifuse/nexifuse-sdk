/**
 * Deterministic JSON canonicalization (RFC 8785 / JCS subset).
 *
 * Every signature and every log entry-hash is computed over the canonical form,
 * so two independent implementations of verify() must agree byte-for-byte. Rules:
 *   - object keys sorted by UTF-16 code unit (JS default string sort)
 *   - no insignificant whitespace
 *   - `undefined` object members are dropped (never emitted)
 *   - numbers must be finite; we use ECMAScript number rendering (our values are
 *     integers - drawId, seq - so this is exact)
 *
 * We deliberately do NOT depend on a third-party JCS library (supply-chain
 * hygiene, tenet §5). This implementation is small enough to audit.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  const t = typeof value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('canonicalize: non-finite number is not representable');
    }
    return String(value);
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalize(v === undefined ? null : v)).join(',') + ']';
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k]));
    return '{' + parts.join(',') + '}';
  }
  throw new Error(`canonicalize: unsupported type ${t}`);
}

/** UTF-8 bytes of the canonical form - the exact input to hashing/signing. */
export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), 'utf8');
}
