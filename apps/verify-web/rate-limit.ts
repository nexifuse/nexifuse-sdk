/**
 * Per-client request limits for the web verifier. Every POST /api/verify runs signature
 * checks and spawns the Python reference verifier, so an unthrottled caller can pin the
 * host. Dependency-free on purpose: this server uses node:http, not Express.
 *
 * In memory, one process. Several instances behind a balancer each count separately;
 * put a shared limiter in front for that.
 */
import type http from 'node:http';

/** Clients tracked at once. Past this, new clients share one bucket, so memory stays bounded under a flood. */
const MAX_CLIENTS = 10_000;
const OVERFLOW = '*';

/** Fixed-window counter per client key. */
export class FixedWindowLimiter {
  readonly #windows = new Map<string, { count: number; resetAt: number }>();

  constructor(
    readonly limit: number,
    readonly windowMs: number,
    readonly maxClients = MAX_CLIENTS,
  ) {
    if (!Number.isInteger(limit) || limit < 1) throw new Error('limit must be a positive whole number');
    if (!Number.isFinite(windowMs) || windowMs <= 0) throw new Error('windowMs must be positive');
  }

  /** Count one request from `key`. Returns 0 when it is allowed, else the seconds until it would be. */
  take(key: string, now = Date.now()): number {
    if (!this.#windows.has(key) && this.#windows.size >= this.maxClients) {
      this.#sweep(now);
      if (this.#windows.size >= this.maxClients) key = OVERFLOW;
    }
    let w = this.#windows.get(key);
    if (!w || now >= w.resetAt) {
      w = { count: 0, resetAt: now + this.windowMs };
      this.#windows.set(key, w);
    }
    if (w.count >= this.limit) return Math.max(1, Math.ceil((w.resetAt - now) / 1000));
    w.count++;
    return 0;
  }

  /** Clients currently tracked (for tests). */
  get size(): number {
    return this.#windows.size;
  }

  #sweep(now: number): void {
    for (const [k, w] of this.#windows) if (now >= w.resetAt) this.#windows.delete(k);
  }
}

/**
 * The key one client is counted under. IPv6 clients usually hold a whole /64, so they are
 * counted per /64 rather than per address; IPv4-mapped IPv6 counts as the IPv4 address.
 */
export function clientKey(address: string): string {
  const a = address.replace(/%.*$/, '').toLowerCase(); // drop an IPv6 zone id
  if (!a.includes(':')) return a;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (mapped) return mapped[1]!;
  const [head = '', tail] = a.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = tail === undefined ? h : [...h, ...Array<string>(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

/**
 * The client's address: the socket peer, or with `trustProxyHops` reverse proxies in
 * front, the address that many hops back in X-Forwarded-For. Entries further left were
 * written by the client itself and are never trusted.
 */
export function clientAddress(req: http.IncomingMessage, trustProxyHops: number): string {
  const peer = req.socket.remoteAddress ?? 'unknown';
  if (trustProxyHops <= 0) return peer;
  const forwarded = String(req.headers['x-forwarded-for'] ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const chain = [peer, ...forwarded.reverse()]; // nearest hop first
  return chain[Math.min(trustProxyHops, chain.length - 1)]!;
}
