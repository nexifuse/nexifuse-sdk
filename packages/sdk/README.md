# @nexifuse/sdk

**The receipt layer for provable, PHI‑blind compliance.**

> **Developer preview.** Everything here runs locally with synthetic data. It is not a
> production healthcare deployment, and the SDK alone does not make a system HIPAA- or
> EU AI Act-compliant.

NexiFuse lets *any actor* — a hospital system, a clinician tool, or an LLM agent —
**prove that a data access or action was done safely and compliantly**, and lets
*anyone* verify that proof later **without ever seeing the patient data**.

The unit of value is the **Attestation**: a small, signed, tamper‑evident receipt that
says *"actor X did action Y on resource Z, under consent C and policy P, at time T,"*
verifiable offline by anyone.

## Install

Requires Node.js 22 or later.

```bash
npm install @nexifuse/sdk
```

## Three lines to a verified attestation

```ts
import { createLocalDeployment } from '@nexifuse/sdk';

// createLocalDeployment() runs the whole stack in-process with synthetic data:
// no account, no network, no blockchain wallet.
const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human' });
const agent   = dep.registerIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT',   kind: 'agent' });
dep.putRecord({ drawId: 1423, recordType: 'laboratory', ciphertext: 'ENC(...)' });
await dep.issueGrant({ patient, grantee: agent.did, drawId: 1423, scope: ['Observation'], purpose: ['treatment'] });

const nxf = dep.clientFor(agent);

const { record, attestation } = await nxf.access({
  subject: patient.did,
  resource: { drawId: 1423, recordType: 'laboratory' },
  purpose: 'treatment',
  scope: { fhir: ['Observation'] },
});

const verdict = await nxf.selfVerify(attestation); // { ok: true, checks: [...] }
```

## Related packages

| Package | Role |
|---|---|
| `@nexifuse/sdk` | Engine (this package) |
| [`@nexifuse/cli`](https://www.npmjs.com/package/@nexifuse/cli) | `nxf` CLI |
| [`@nexifuse/mcp`](https://www.npmjs.com/package/@nexifuse/mcp) | MCP server for agents |

## Docs

- Full project README: https://github.com/nexifuse/nexifuse-sdk#readme
- `did:nxid` method: https://github.com/nexifuse/nexifuse-sdk/blob/main/docs/did-nxid.md
- Issues: https://github.com/nexifuse/nexifuse-sdk/issues

## License

Apache-2.0
