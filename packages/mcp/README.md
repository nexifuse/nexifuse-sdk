# @nexifuse/mcp

**`nexifuse-mcp`, a minimal and safe NexiFuse toolset for LLM agents.** A zero-dependency stdio MCP (JSON-RPC) server, built as a thin adapter over [`@nexifuse/sdk`](https://www.npmjs.com/package/@nexifuse/sdk).

> **Developer preview.** Runs against a local workspace with synthetic data. See the
> [main README](https://github.com/nexifuse/nexifuse-sdk#readme) for what works where and the limits of this preview.

## Install

Requires Node.js 22 or later.

```bash
npm install -g @nexifuse/mcp
```

Add it to your MCP client config:

```json
{
  "mcpServers": {
    "nexifuse": {
      "command": "nexifuse-mcp",
      "env": { "NEXIFUSE_HOME": "/path/to/a/dev/workspace" }
    }
  }
}
```

## Tools

| Tool | What it does |
|---|---|
| `nexifuse.check_consent` | Read-only consent check. Call it before reasoning over any record. Returns `{allowed, reasons}` and never mints anything. |
| `nexifuse.request_access` | Gated access. Returns a record handle (never plaintext PHI) plus an attestation proving the access was authenticated, consented, minimized and logged. Fails closed. |
| `nexifuse.attest_action` | Attests to a derived action (for example, "summarized labs") without revealing its inputs, by binding the claim to a hash or keyed commitment of the inputs. Needs the patient's DID (`subject`), an explicit `scope`, and a grant covering the action. Fails closed. |
| `nexifuse.verify` | Verifies an attestation and returns `{ok, checks[], reasons[]}`. Deterministic and offline. |

## Links

- Docs and source: [github.com/nexifuse/nexifuse-sdk](https://github.com/nexifuse/nexifuse-sdk)
- Agent skill: [skill/nexifuse-compliance](https://github.com/nexifuse/nexifuse-sdk/tree/main/skill/nexifuse-compliance)
- Report vulnerabilities privately: [SECURITY.md](https://github.com/nexifuse/nexifuse-sdk/blob/main/SECURITY.md)
- License: Apache-2.0
