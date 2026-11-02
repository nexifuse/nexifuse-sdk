/**
 * base58btc (the Bitcoin alphabet), as multibase "z…" values in W3C Data Integrity proofs
 * and did:key identifiers use it. Checked against Bitcoin Core's vectors
 * (vectors/base58-bitcoin.json).
 */

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const INDEX = new Map(Array.from(ALPHABET, (c, i) => [c, i]));

/** base58btc-encodes `bytes`; each leading zero byte becomes a leading "1". */
export function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)]! + out;
    n /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

/** Decodes base58btc; throws on a character outside the Bitcoin alphabet. */
export function base58Decode(text: string): Buffer {
  let zeros = 0;
  while (zeros < text.length && text[zeros] === '1') zeros++;
  let n = 0n;
  for (const c of text) {
    const v = INDEX.get(c);
    if (v === undefined) throw new Error(`base58: invalid character ${JSON.stringify(c)}`);
    n = n * 58n + BigInt(v);
  }
  const body: number[] = [];
  while (n > 0n) {
    body.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  return Buffer.from([...new Array<number>(zeros).fill(0), ...body]);
}

/** Multibase base58btc: "z" + base58. */
export function multibaseEncode(bytes: Uint8Array): string {
  return 'z' + base58Encode(bytes);
}

/** Decodes multibase base58btc ("z" + base58); throws on another prefix or an invalid character. */
export function multibaseDecode(value: string): Buffer {
  if (!value.startsWith('z')) throw new Error('multibase: only base58btc ("z") is supported');
  return base58Decode(value.slice(1));
}
