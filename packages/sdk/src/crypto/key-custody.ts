/**
 * Production key-custody guard.
 *
 * The Local* signer/decryptor hold a private key IN-PROCESS (a PKCS#8 string / Node
 * KeyObject). That is fine for dev, tests, and vector generation, but must never run
 * in production - production uses a VaultTransitSigner/Decryptor (or an HSM) so the
 * key never leaves the boundary.
 *
 * This refuses to construct a Local* custody in production. The escape hatch
 * (NEXIFUSE_ALLOW_LOCAL_KEYS=1) exists only for a deliberate, audited exception and
 * should never be set on a real deployment.
 */
export function assertLocalKeyCustodyAllowed(
  what: string,
  env: Record<string, string | undefined> = typeof process !== 'undefined' ? process.env : {},
): void {
  if (env.NODE_ENV === 'production' && env.NEXIFUSE_ALLOW_LOCAL_KEYS !== '1') {
    throw new Error(
      `${what} materializes a private key in-process and must not be used in production. ` +
        `Use a VaultTransitSigner / VaultTransitDecryptor (or an HSM) so the key never leaves ` +
        `the boundary. Set NEXIFUSE_ALLOW_LOCAL_KEYS=1 only for a deliberate, audited exception.`,
    );
  }
}
