# NexiFuse SDK — developer preview

First public release of `@nexifuse/sdk`, `@nexifuse/cli` and `@nexifuse/mcp` under the
Apache License 2.0.

## Included

- NXID identities: every actor, subject and approver is a permanent `did:nxid:<uuid>`
  ([docs/did-nxid.md](docs/did-nxid.md)).

- Receipt (attestation) issue and verification, identity, consent, policy, signed human
  approvals (each for one action on one record, until it expires, accepted once, and only
  from human reviewers you list in `authorizedReviewers`), envelope encryption to
  recipient DIDs, hash-chained logs, Vault Transit adapters, FHIR AuditEvent and W3C receipt-credential export.
- Merkle utilities, signed-notary anchoring, and the Midnight publisher interface.
- `nxf` CLI, `nexifuse-mcp` server and the `nexifuse-compliance` agent skill, as a local
  development setup.
- The Python reference verifier, golden and third-party test vectors, a reproducible
  synthetic evidence bundle, and the web verifier.

## Limitations

- Local, synthetic-data use only. Not a production healthcare deployment, and the SDK
  alone does not make a system compliant with HIPAA or the EU AI Act.
- The CLI and MCP server do not connect to a production Hub.
- On-chain anchoring is an interface: the submitter, the anchoring contract and its
  proving configuration are not included. The default Midnight endpoints are served by
  Blockfrost and need your own project id (`blockfrostProjectId`).
- Bundled stores are in-memory or single-writer files. Database adapters and an
  authenticated HTTP router are planned.
- Demo keys are public. A passing demo check does not establish that a real issuer is
  trusted.
- Services remember used approvals in memory by default. Several instances, or one that
  restarts, need a shared store (`approvalNonces`). `verify()` checks one receipt at a
  time, so it cannot detect an approval reused across receipts.

## Verify this release

See [SECURITY.md](SECURITY.md#verifying-a-release).
