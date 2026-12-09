# @nexifuse/cli

**`nxf`, the NexiFuse command line.** A thin adapter over [`@nexifuse/sdk`](https://www.npmjs.com/package/@nexifuse/sdk) for ops, CI/CD and security reviewers.

> **Developer preview.** Runs locally with synthetic data. See the
> [main README](https://github.com/nexifuse/nexifuse-sdk#readme) for what works where and the limits of this preview.

## Install

Requires Node.js 22 or later.

```bash
npm install -g @nexifuse/cli
nxf selftest     # exit 0 = healthy
```

## Commands

```
login     --hub <url> [--identity <ref>]
demo                                       seed a local patient/agent/record/grant
access    --subject <did> --draw <n> --type <t> --purpose <p> --scope <csv> [--as <did>] [--out <f>] [--approval <signed.json,>]
attest    action --draw <n> --action <a> --purpose <p> --inputs-file <f> [--commit-key-env <VAR>] [--as <did>] [--scope <csv>] [--subject <did>]
attest    verify <attestation.json>         exit 0 = compliant (CI gate)
audit     tail [--record <n>] [--json]
policy    lint <policy.json>
doctor                                     preflight checks
selftest                                   in-memory happy-path + fail-closed check (exit 0 = healthy)
reviewers [--add <did>] [--remove <did>]   who may sign approvals for high-risk actions
whoami
```

Records and PHI never leave the Hub. Attestations carry refs, hashes and codes only.

## Use as a CI gate

```bash
nxf attest verify ./attestation.json   # non-zero exit fails the build
```

## Links

- Docs and source: [github.com/nexifuse/nexifuse-sdk](https://github.com/nexifuse/nexifuse-sdk)
- Report vulnerabilities privately: [SECURITY.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/SECURITY.md)
- License: Apache-2.0
