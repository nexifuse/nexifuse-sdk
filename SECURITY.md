# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue.

- GitHub: use **Report a vulnerability** on this repository's Security tab
  (private vulnerability reporting).
- Email: [gem@nexifuse.com](mailto:gem@nexifuse.com)

Include the affected package and version, the steps to reproduce, and the impact you
expect. We aim to acknowledge reports within 3 business days and to agree a disclosure
date with you.

## Supported versions

This is a developer preview. Only the latest published version receives fixes.

## Scope

In scope: `@nexifuse/sdk`, `@nexifuse/cli`, `@nexifuse/mcp`, the Python reference
verifier in `conformance/`, the web verifier in `apps/verify-web`, and the release
signing and verification scripts.

Especially valuable: a receipt that `verify()` accepts but should reject; a difference
between the TypeScript and Python verifiers on the same input; PHI or key material
reaching an attestation, log entry or outbound call; a way around consent, scope or
approval checks.

The threat model is in [`security/threat-model.json`](security/threat-model.json), and
`packages/sdk/test/threat-model.test.ts` keeps it tied to the code.

## Not a production deployment

Demo keys in this repository (`createLocalDeployment()`, the CLI workspace, the evidence
bundle, the web verifier's demos) are public. A report that a demo key can sign a
passing receipt is expected behavior, not a vulnerability.

## Verifying a release

Each GitHub release carries `SHA256SUMS`, its Ed25519 signature `SHA256SUMS.sig`, and
`RELEASE-PUBKEY.pem`. Check that the key matches `release/RELEASE-PUBKEY.pem` in the
tagged commit, then run `npm run release:verify`. npm packages are published with
provenance: check it with `npm audit signatures`.
