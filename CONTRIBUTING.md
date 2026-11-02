# Contributing

Thanks for helping. This is a compliance and cryptography engine, so the bar is
correctness first: every change must keep verification fail-closed.

## Setup

Node.js 22 or later, and Python 3.11+ with `cryptography` for the reference verifier.

```bash
npm ci
pip install cryptography
```

## Before you open a pull request

```bash
npm run build
npm run typecheck
npm run lint
npm test
npm run api:check
npm run conformance:py
npm run verify:evidence
```

- **Public API.** If you change an export of `@nexifuse/sdk`, run `npm run api:update`
  and commit `packages/sdk/api-surface.json`. A breaking change needs a major version.
- **Verification rules.** A change to `verify()` or the receipt format must also change
  the Python verifier in `conformance/`, and add or update vectors in
  `vectors/conformance.json`. The two implementations must agree.
- **Threat model.** If you rename or remove code, tests or vectors that
  `security/threat-model.json` names, update the model. Its test fails otherwise.
- **No real data.** Use synthetic identifiers only. Never commit patient data, keys,
  credentials or production settings.
- **Third-party material.** Say where it came from and under which license, and add it
  to `NOTICE`.

## Licensing

By contributing you agree that your contribution is licensed under the Apache License
2.0, as stated in section 5 of the license.

## Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
