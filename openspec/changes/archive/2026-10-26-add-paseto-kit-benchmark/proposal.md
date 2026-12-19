# Proposal

## Why

The Node benchmark's JavaScript baseline is `panva/paseto`, which has been archived since March 2025. `paseto-kit` is its maintained successor: pure JS on the `@noble/*` primitives, with both v3 and v4 public APIs and browser support. Adding it gives the benchmark a current, maintained comparison point without changing the library's runtime surface.

## What Changes

- Add `paseto-kit@^0.2.1` as a benchmark-only `devDependency` in the root package and in `examples/benchmark`. It is not added to the published package's runtime dependencies.
- Extend `benchmark.mjs` with `paseto-kit` rows in the existing V4 public sign, V4 public verify, V3 public sign, V3 public verify, and key-generation groups. `panva/paseto` stays as the archived baseline; `paseto-wasm` rows are unchanged.
- Extend `examples/benchmark` with `paseto-kit` in the V4 public sign and verify groups, giving the browser comparison three implementations.
- Rework the browser result presentation from a single wasm-vs-ts badge to pairwise badges against `paseto-wasm`, with `paseto-wasm` treated as the reference. This includes the result tag union, tag styling, subtitle, and fastest-card highlight.
- Update `pnpm-lock.yaml` only. The stale `package-lock.json` is left untouched.
- No local encrypt/decrypt groups, no v5/v6 comparison, and no protocol, WASM export, or public API changes.

## Capabilities

### New Capabilities

- None. This is benchmark tooling and does not introduce spec-level system behavior.

### Modified Capabilities

- None. Existing PASETO v3/v4/v5/v6 behavior and requirements are unchanged.

The change sets `skip_specs: true` in `.openspec.yaml` because no capability requirements change.

## Impact

- Affected files: `benchmark.mjs`, `examples/benchmark/src/workers/benchmark.worker.ts`, `examples/benchmark/src/main.ts`, `examples/benchmark/src/style.css`, `examples/benchmark/index.html`, `package.json`, `examples/benchmark/package.json`, `pnpm-lock.yaml`.
- New dependency: `paseto-kit@0.2.1` (MIT, pre-1.0, not independently audited, requires Node >= 20). Used only by benchmark code, never shipped to consumers.
- No change to `src/`, `pkg/`, build outputs, or published package contents.
- Risk: `paseto-kit` is 0.x, so minor releases may change performance; benchmark labels should identify the measured version. Node and browser numbers remain separate and are not directly comparable.
- Verification: `node benchmark.mjs` completes with the new rows, and `examples/benchmark` type-checks and builds. Benchmarks are not part of the test suite or CI.
