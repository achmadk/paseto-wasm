# Proposal

## Why

The existing `benchmark.mjs` is a preliminary single-process microbenchmark. It compares different API semantics without normalizing them, measures the local `pkg/` build instead of a published artifact, and reports point estimates without confidence intervals or an environment-scoped claim. That is not enough to support a neutral performance statement about `panva/paseto`, `paseto-kit`, and `paseto-wasm`.

`paseto-wasm` HEAD also contains `V3Signer`/`V3Verifier` and the V5/V6 work, none of which is published. Benchmarking the local build against published `panva@4.0.1` and `paseto-kit@0.2.1` would compare an installable artifact with an unreleased one. Publishing `2.1.0` first makes the cached V3 API part of the headline evidence.

## What Changes

- Publish `paseto-wasm@2.1.0` from HEAD with the existing V3/V4 rewrite, `V3Signer`/`V3Verifier`, and the V5/V6 entry points. Release work includes:
  - bump `package.json`, `Cargo.toml`, `Cargo.lock`, and `package-lock.json` to `2.1.0`;
  - add V5/V6 web and Node builds to the release build graph;
  - build before testing the artifact, and preserve generated `.d.ts` files;
  - document `V3Signer`/`V3Verifier`, V5/V6 draft status, and the release contents;
  - tag `v2.1.0`, publish the npm artifact, and record its integrity hash and wasm hashes.
- Add a `bench/` suite that compares the published headline set:
  - `panva/paseto@4.0.1` (archived reference);
  - `paseto-kit@0.2.1`;
  - `paseto-wasm@2.1.0` (`/v3` and `/v4` entry points).
- Cover V4 and V3 public sign, verify, and key generation independently, with equivalent fixtures and explicit stateful/stateless API tiers.
- Add canonical fixtures, a mandatory correctness/cross-verification gate, tamper cases, key bridging, and a capability matrix before any timing.
- Add cold/warm start, payload sweep, throughput and percentile latency, memory/allocation, concurrency, event-loop lag, HTTP server, and profiling measurements.
- Add randomized interleaved blocks, process isolation, warmup plateau detection, hierarchical bootstrap confidence intervals, coefficient of variation, A/A noise floor, minimum detectable effect, TOST equivalence margins, and Holm correction.
- Add environment-scoped CI for WSL2 x86-64, GitHub `ubuntu-24.04` x64, `ubuntu-24.04-arm` ARM64, and `macos-14` Apple Silicon, with no cross-environment pooling.
- Add `results.jsonl`, `results.json`, `results.csv`, Markdown tables, non-truncated charts, raw data, analysis scripts, and a report with explicit negative results and threats to validity.
- Keep `memory64`/`v3-fiat` as locally built experimental configurations for profiling and build-configuration comparison; they are not published npm entry points in `2.1.0`.
- No PASETO protocol behavior, cryptographic primitive, or existing v5/v6 requirement changes.

## Capabilities

### New Capabilities

- `paseto-benchmark`: a reproducible, correctness-gated, environment-scoped benchmark and report for published PASETO v3/v4 public implementations, including measurement tiers, statistics, memory/scaling/server evidence, and neutrality constraints.

### Modified Capabilities

- None. The release republishes existing HEAD behavior and build outputs; it does not change the requirements of `paseto-v5-local`, `paseto-v6-local`, or `paseto-v6-public`.

## Impact

- New `bench/` tree: adapters, fixtures, benchmark drivers, analysis, profiles, results, report, and reproduction scripts.
- New root `package.json` scripts for `bench`, `bench:v3`, `bench:v4`, `bench:cold`, `bench:warm`, `bench:concurrent`, `bench:server`, `verify`, `profile`, and `report`.
- New benchmark-only dependencies for statistics, process orchestration, HTTP load generation, and charting; exact versions are pinned in the lockfile.
- New CI workflows under `.github/workflows/` for the environment matrix, artifact upload, and report generation.
- Release changes to `package.json`, `Cargo.toml`, `Cargo.lock`, `package-lock.json`, `readme.md`, generated `pkg/`, and release documentation.
- New published artifact: `paseto-wasm@2.1.0` with npm integrity and per-entry-point wasm hashes.
- No browser, Android, bare-metal, or pooled cross-environment claims. `panva/paseto` is included as an archived reference, not as a maintenance recommendation.
- `paseto-ts@2.0.7` is V4-only, so it is excluded from the v3/v4 headline ranking; a V4-only appendix row may be added without changing the headline set.
