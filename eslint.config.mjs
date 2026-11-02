// @ts-check
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

/**
 * Lint policy for a compliance/crypto engine.
 *
 * The bar is highest for `packages/sdk/src` — the code that actually ships and
 * that third parties re-verify against. Two rules are load-bearing there:
 *
 *   no-floating-promises  an unawaited verify()/log-append silently degrades a
 *                         security control, so it is an error, never a warning.
 *   no-misused-promises   a promise in a boolean position is always a bug in
 *                         fail-closed code — it is truthy even when it resolves false.
 *
 * Deliberately OFF repo-wide:
 *   require-await         the in-memory GrantStore/LogStore/AnchorPublisher must be
 *                         `async` to satisfy their interfaces; awaiting nothing is
 *                         correct, not a smell.
 *   no-unnecessary-condition
 *                         the codebase intentionally types optionals as
 *                         `?: T | undefined` and re-checks untrusted input.
 */
export default tseslint.config(
  {
    ignores: [
      '**/dist/**',
      '**/node_modules/**',
      '**/__pycache__/**',
      'conformance/**',
      // mutation testing (stryker): sandbox copies of the repo and generated reports
      '.stryker-tmp/**',
      'reports/**',
      // generated API docs (npm run docs)
      'docs/api/**',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  ...tseslint.configs.stylisticTypeChecked,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      'no-console': ['error', { allow: ['error', 'warn'] }],

      '@typescript-eslint/require-await': 'off',
      '@typescript-eslint/no-unnecessary-condition': 'off',
      // `x !== true` on untrusted input is deliberate: it stays fail-closed even if
      // a refactor ever lets a non-boolean reach the check. Terseness is not worth that.
      '@typescript-eslint/no-unnecessary-boolean-literal-compare': 'off',
      '@typescript-eslint/consistent-type-definitions': 'off',
      // tsconfig sets noUncheckedIndexedAccess, so every array index is `T | undefined`.
      // The Merkle/log code indexes behind explicit bounds checks; `!` there is the
      // consequence of the STRICTER setting, not laxness. Removing it would mean
      // adding unreachable branches to security-critical loops.
      '@typescript-eslint/no-non-null-assertion': 'off',
      // `void x` is the idiomatic marker for a deliberately unused binding, and
      // stripping it turns the statement into a bare unused expression instead.
      '@typescript-eslint/no-meaningless-void-operator': 'off',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_', caughtErrors: 'none' },
      ],
      '@typescript-eslint/restrict-template-expressions': [
        'error',
        { allowNumber: true, allowBoolean: true, allowNever: true, allowAny: true, allowNullish: true },
      ],
    },
  },
  {
    // These parse untrusted or externally-typed JSON (attestation shapes, JSON-RPC
    // frames, Vault/indexer responses): `any` at the boundary is the honest type.
    // Everything downstream of the boundary is still fully typed.
    files: [
      'packages/sdk/src/schema/**/*.ts',
      'packages/sdk/src/vault/**/*.ts',
      'packages/sdk/src/midnight/**/*.ts',
      'packages/mcp/src/**/*.ts',
      // the CLI reads arbitrary user-supplied JSON files (bundles, policy docs)
      'packages/cli/src/**/*.ts',
      // the web front door parses posted JSON and shells out to the Python verifier
      'apps/verify-web/**/*.ts',
    ],
    rules: {
      '@typescript-eslint/no-unsafe-member-access': 'off',
      '@typescript-eslint/no-unsafe-assignment': 'off',
      '@typescript-eslint/no-unsafe-argument': 'off',
      '@typescript-eslint/no-unsafe-call': 'off',
      '@typescript-eslint/no-unsafe-return': 'off',
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/use-unknown-in-catch-callback-variable': 'off',
    },
  },
  {
    // User-facing programs and build tooling: printing is the whole point.
    files: [
      'packages/cli/**/*.ts',
      'examples/**/*.mts',
      'scripts/**/*.{ts,mts}',
      'apps/verify-web/**/*.ts',
    ],
    rules: { 'no-console': 'off' },
  },
  {
    // Examples and scripts drive externally-typed APIs (Midnight, express).
    rules: {
      '@typescript-eslint/no-unsafe-member-access': 'off',
      '@typescript-eslint/no-unsafe-assignment': 'off',
      '@typescript-eslint/no-unsafe-argument': 'off',
      '@typescript-eslint/no-unsafe-call': 'off',
      '@typescript-eslint/no-unsafe-return': 'off',
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
      '@typescript-eslint/use-unknown-in-catch-callback-variable': 'off',
      // Examples destructure values purely to show what an API returns, and the
      // wiring helpers pass factory-returned closures (no `this` to lose).
      '@typescript-eslint/no-unused-vars': 'off',
      '@typescript-eslint/unbound-method': 'off',
    },
  },
  {
    // node:test's `test()` returns a promise that callers are meant to drop.
    files: ['**/test/**/*.ts', '**/*.test.ts'],
    rules: {
      '@typescript-eslint/no-base-to-string': 'off',
      'no-console': 'off',
      '@typescript-eslint/no-floating-promises': 'off',
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-unsafe-member-access': 'off',
      '@typescript-eslint/no-unsafe-assignment': 'off',
      '@typescript-eslint/no-unsafe-argument': 'off',
      '@typescript-eslint/no-unsafe-call': 'off',
      '@typescript-eslint/no-unsafe-return': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    files: ['eslint.config.mjs'],
    extends: [tseslint.configs.disableTypeChecked],
  },
);
