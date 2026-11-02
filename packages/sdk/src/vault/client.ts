/**
 * Real HashiCorp Vault transit client. Zero dependencies (global fetch).
 *
 * Transit holds `aes256-gcm96` keys that WRAP each DID's RSA private-key PEM.
 * It does not do RSA math; callers transit-decrypt the PEM, use it, and drop it.
 */
import { NexiFuseError } from '../errors.js';
import type { VaultTransit } from './ports.js';

/**
 * Options for `VaultTransitClient`. Its constructor throws a `vault_config` `NexiFuseError`
 * unless `token` is non-empty and `addr` is `https://`, or `http://` on a loopback host.
 */
export interface VaultClientOptions {
  addr: string;
  token: string;
  /** transit mount path; default "transit". */
  mount?: string;
  /** inject for tests; defaults to global fetch. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Every request carries the Vault token in an `X-Vault-Token` header, so a plaintext
 * address hands a network observer full transit access. Refuse it rather than trust
 * the operator to notice — except for loopback, where there is no network to observe
 * and developers legitimately run `vault server -dev`.
 */
function assertSecureAddr(addr: string): void {
  let url: URL;
  try {
    url = new URL(addr);
  } catch {
    throw new NexiFuseError('vault_config', `Vault address is not a valid URL: ${addr}`);
  }
  if (url.protocol === 'https:') return;
  if (url.protocol !== 'http:') {
    throw new NexiFuseError('vault_config', `Vault address must be http(s), got ${url.protocol}`);
  }
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1' || url.hostname === '[::1]';
  if (!loopback) {
    throw new NexiFuseError(
      'vault_config',
      `Refusing a plaintext Vault address (${addr}): the Vault token would travel in clear. ` +
        'Use https://, or loopback for local development.',
    );
  }
}

/**
 * HTTP client for a Vault Transit secrets engine (`mount`, default `transit`). The address must
 * be https, or loopback http for development: the token is sent with every request.
 */
export class VaultTransitClient implements VaultTransit {
  readonly addr: string;
  readonly mount: string;
  readonly #token: string;
  readonly #fetch: typeof globalThis.fetch;

  constructor(addrOrOpts: string | VaultClientOptions, token?: string, mount = 'transit') {
    if (typeof addrOrOpts === 'string') {
      this.addr = addrOrOpts.replace(/\/$/, '');
      this.#token = token ?? '';
      this.mount = mount;
      this.#fetch = globalThis.fetch.bind(globalThis);
    } else {
      this.addr = addrOrOpts.addr.replace(/\/$/, '');
      this.#token = addrOrOpts.token;
      this.mount = addrOrOpts.mount ?? 'transit';
      this.#fetch = (addrOrOpts.fetch ?? globalThis.fetch).bind(globalThis);
    }
    if (!this.addr) throw new NexiFuseError('vault_config', 'Vault address is required');
    if (!this.#token) throw new NexiFuseError('vault_config', 'Vault token is required');
    assertSecureAddr(this.addr);
  }

  /**
   * Build from host environment. The host project sets secrets; the SDK only reads them.
   *
   *   VAULT_ADDR           - e.g. https://vault.internal:8200
   *   VAULT_TOKEN          - token with transit encrypt/decrypt
   *   VAULT_TRANSIT_MOUNT  - optional, default "transit"
   */
  static fromEnv(env: NodeJS.ProcessEnv = process.env, opts?: { fetch?: typeof globalThis.fetch }): VaultTransitClient {
    const addr = env.VAULT_ADDR?.trim();
    const token = env.VAULT_TOKEN?.trim();
    if (!addr || !token) {
      throw new NexiFuseError(
        'vault_config',
        'VAULT_ADDR and VAULT_TOKEN must be set (host project provides Vault env)',
      );
    }
    return new VaultTransitClient({
      addr,
      token,
      // eslint-disable-next-line @typescript-eslint/prefer-nullish-coalescing -- '' must fall back to the default; ?? would keep the empty string.
      mount: env.VAULT_TRANSIT_MOUNT?.trim() || 'transit',
      ...(opts?.fetch ? { fetch: opts.fetch } : {}),
    });
  }

  async #post(path: string, body: unknown): Promise<any> {
    const res = await this.#fetch(`${this.addr}/v1/${this.mount}/${path}`, {
      method: 'POST',
      headers: { 'X-Vault-Token': this.#token, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw new NexiFuseError(
        'vault_http',
        `vault ${path}: HTTP ${res.status} ${await res.text()}`,
        { path, status: res.status },
      );
    }
    // create-key may return 204 with empty body
    if (res.status === 204) return {};
    const text = await res.text();
    return text ? JSON.parse(text) : {};
  }

  async encrypt(keyName: string, plaintext: Buffer): Promise<string> {
    const out = await this.#post(`encrypt/${keyName}`, { plaintext: plaintext.toString('base64') });
    return out.data.ciphertext as string;
  }

  async decrypt(keyName: string, ciphertext: string): Promise<Buffer> {
    const out = await this.#post(`decrypt/${keyName}`, { ciphertext });
    return Buffer.from(out.data.plaintext as string, 'base64');
  }

  /**
   * Native asymmetric sign - the signature is produced INSIDE Vault; the key never
   * leaves. RS256 -> RSASSA-PKCS1-v1_5 over SHA-256 (matches JWS RS256); EdDSA ->
   * Ed25519 over the raw input. Returns raw signature bytes for the JWS.
   */
  async sign(keyName: string, input: Buffer, alg: 'RS256' | 'EdDSA'): Promise<Buffer> {
    const body =
      alg === 'RS256'
        ? { input: input.toString('base64'), hash_algorithm: 'sha2-256', signature_algorithm: 'pkcs1v15', prehashed: false }
        : { input: input.toString('base64') };
    const out = await this.#post(`sign/${keyName}`, body);
    const sig = out.data.signature as string; // "vault:v1:<base64>"
    return Buffer.from(sig.slice(sig.lastIndexOf(':') + 1), 'base64');
  }

  /**
   * Native RSA decrypt - unwraps inside Vault; the private key never leaves.
   * `padding_scheme: 'oaep'` matches the envelope's RSA-OAEP-256 wrap (verified: Vault
   * decrypts a Node-created RSA-OAEP/SHA-256 ciphertext, so no envelope migration).
   */
  async decryptAsymmetric(keyName: string, ciphertext: string): Promise<Buffer> {
    const out = await this.#post(`decrypt/${keyName}`, { ciphertext, padding_scheme: 'oaep' });
    return Buffer.from(out.data.plaintext as string, 'base64');
  }

  /** Create a native asymmetric transit key (rsa-* / ed25519) if missing. Idempotent. */
  async ensureAsymmetricKey(keyName: string, type: 'rsa-2048' | 'rsa-3072' | 'rsa-4096' | 'ed25519'): Promise<void> {
    const exists = await this.#fetch(`${this.addr}/v1/${this.mount}/keys/${keyName}`, {
      headers: { 'X-Vault-Token': this.#token },
    });
    if (exists.ok) return;
    await this.#post(`keys/${keyName}`, { type });
  }

  /** Fetch a transit asymmetric key's public half (PEM for RSA). */
  async getPublicKey(keyName: string): Promise<string> {
    const res = await this.#fetch(`${this.addr}/v1/${this.mount}/keys/${keyName}`, {
      headers: { 'X-Vault-Token': this.#token },
    });
    if (!res.ok) throw new NexiFuseError('vault_http', `vault keys/${keyName}: HTTP ${res.status}`, { path: `keys/${keyName}`, status: res.status });
    const body = (await res.json()) as any;
    const keys = body?.data?.keys ?? {};
    const latest = String(body?.data?.latest_version ?? Math.max(...Object.keys(keys).map(Number)));
    const pub = keys[latest]?.public_key;
    if (!pub) throw new NexiFuseError('vault_key', `key ${keyName} has no public_key (not asymmetric?)`);
    return pub as string;
  }

  /** Create an aes256-gcm96 transit key if missing (idempotent). */
  async ensureKey(keyName: string): Promise<void> {
    const res = await this.#fetch(`${this.addr}/v1/${this.mount}/keys/${keyName}`, {
      method: 'POST',
      headers: { 'X-Vault-Token': this.#token, 'content-type': 'application/json' },
      body: JSON.stringify({ type: 'aes256-gcm96' }),
    });
    // 200/204 = created; 400 with "already exists" is fine
    if (res.ok || res.status === 204) return;
    const body = await res.text();
    if (res.status === 400 && /already exists/i.test(body)) return;
    throw new NexiFuseError('vault_http', `vault keys/${keyName}: HTTP ${res.status} ${body}`, {
      path: `keys/${keyName}`,
      status: res.status,
    });
  }

  /** Preflight: is Vault reachable, unsealed, and authed? */
  async health(): Promise<{ ok: boolean; sealed?: boolean; reason?: string }> {
    try {
      const h = (await this.#fetch(`${this.addr}/v1/sys/health`).then((r) => r.json())) as {
        sealed?: boolean;
      };
      if (h.sealed) return { ok: false, sealed: true, reason: 'vault is sealed' };
      const who = await this.#fetch(`${this.addr}/v1/auth/token/lookup-self`, {
        headers: { 'X-Vault-Token': this.#token },
      });
      if (!who.ok) return { ok: false, reason: 'vault token invalid' };
      return { ok: true, sealed: false };
    } catch (e) {
      return { ok: false, reason: `vault unreachable: ${(e as Error).message}` };
    }
  }
}
