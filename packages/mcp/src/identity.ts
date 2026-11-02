/**
 * authenticated principal enforcement for public routes.
 *
 * The acting identity is fixed by AUTHENTICATION, never chosen by the caller. A
 * request that asks to act as a different DID is rejected, unless an explicit
 * internal/test-only escape hatch is set (which refuses to load in production).
 *
 * Pure and dependency-free so it can be unit-tested in isolation. The patient
 * `subject` is deliberately NOT governed here: it is data about whom an access
 * concerns, not a claim about who the caller is.
 */
export type Env = Record<string, string | undefined>;

export function unsafeCallerIdentityAllowed(env: Env = process.env): boolean {
  const on = env.NEXIFUSE_UNSAFE_CALLER_IDENTITY === '1';
  if (on && env.NODE_ENV === 'production') {
    throw new Error('NEXIFUSE_UNSAFE_CALLER_IDENTITY must not be set in production');
  }
  return on;
}

export interface ResolveActingResult {
  did: string;
  /** true only when the unsafe override actually changed the acting identity. */
  overridden: boolean;
}

export function resolveActingDid(
  authenticated: string | undefined,
  requested: string | undefined,
  env: Env = process.env,
): ResolveActingResult {
  if (!authenticated) {
    throw new Error('no authenticated identity (run: nxf login --identity <did> or nxf demo)');
  }
  if (requested && requested !== authenticated) {
    if (!unsafeCallerIdentityAllowed(env)) {
      throw new Error(
        `caller-selected identity is not permitted on this route: authenticated as ${authenticated}, ` +
        `request asked to act as ${requested}. The acting principal is fixed by authentication.`,
      );
    }
    return { did: requested, overridden: true };
  }
  return { did: authenticated, overridden: false };
}
