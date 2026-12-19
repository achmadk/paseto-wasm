# Tasks

## 1. Release `paseto-wasm@2.1.0`

- [x] 1.1 Preserve the existing benchmark/example work by committing it on a separate branch or stashing it, then confirm `git status` on the release branch shows only intended release files and no `.omo/`, `benchmark.mjs`, `examples/benchmark/*`, or lockfile benchmark changes.
- [x] 1.2 Bump `package.json`, `Cargo.toml`, `Cargo.lock`, and `package-lock.json` to `2.1.0`, sync the root version in `pnpm-lock.yaml`, and verify `node -p "require('./package.json').version"` and `cargo metadata --no-deps --format-version 1` both report `2.1.0`.
- [x] 1.3 Add `build:wasm:web:v5`, `build:wasm:node:v5`, `build:wasm:web:v6`, and `build:wasm:node:v6` to `build:wasm`, and verify a clean build produces `pkg/v5`, `pkg/v5/cjs`, `pkg/v6`, and `pkg/v6/cjs` with the expected `.wasm` and `.cjs` files.
- [x] 1.4 Reorder `prepublishOnly` to build before testing, and change `removeDirsBeforePrepublish` so it preserves the top-level and per-entry-point `.d.ts` files declared in `exports`; verify `pnpm run prepublishOnly` on a clean `pkg/` runs the build first and leaves all five declared type entries present.
- [x] 1.5 Run the full Node test suite against the freshly built `pkg/` and verify `pnpm run test:wasm:node` passes, including `V3Signer`/`V3Verifier`, v4, v5, and v6, with `test-cross-impl.mjs` resolving `pkg/v6/cjs/paseto_wasm.cjs`.
- [x] 1.6 Document `V3Signer`/`V3Verifier`, the V5/V6 draft entry points, the 64 KiB token limit, and the `2.1.0` release contents in `readme.md`; verify each documented import path and example runs against the built `pkg/`.
- [x] 1.7 Pack the package and install the tarball into a fresh temporary project; verify ESM and CJS imports of `.`, `./v3`, `./v4`, `./v5`, and `./v6` load, `V3Signer`/`V3Verifier` round-trip a token, and every declared `types` file exists in the tarball.
- [ ] 1.8 Tag `v2.1.0` on the release commit, publish to npm, and record `dist.integrity`, `dist.tarball`, the published file list, and SHA-256 hashes of every shipped `.wasm` and `.d.ts` in release notes and `bench/` provenance fixtures; verify a fresh registry install of `paseto-wasm@2.1.0` matches the recorded hashes.

## 2. Benchmark scaffold and provenance

- [x] 2.1 Create `bench/` as a private workspace package with pinned benchmark-only dependencies for statistics, process orchestration, HTTP load generation, and charting; verify `pnpm install` from a clean lockfile succeeds and `bench/package.json` is not referenced by the published package.
- [x] 2.2 Add the root scripts `bench`, `bench:v3`, `bench:v4`, `bench:cold`, `bench:warm`, `bench:concurrent`, `bench:server`, `verify`, `profile`, and `report`, delegating to `bench/`; verify each script resolves and `pnpm run bench -- --help` prints the CLI usage.
- [x] 2.3 Implement the CLI config schema and validation for environment ID, replica ID, seed, protocol, operation, tier, payload sizes, repetitions, and output directory; verify invalid configs fail with a non-zero exit and a named field error.
- [x] 2.4 Implement `bench/src/provenance.mjs` to resolve `npm view` integrity and tarball, install each headline participant into a fresh temporary project, reject file/link/workspace/git resolutions, and hash shipped wasm and type files; verify unit tests cover a valid registry fixture and a rejected local-path fixture.
- [x] 2.5 Implement `bench/src/environment.mjs` to capture CPU, cores, memory, kernel, OS image, virtualization/WSL, cgroup limits, Node and package-manager versions, Rust/wasm toolchain, flags, and repository commit; verify a captured environment document validates against the schema and contains no empty required fields.
- [x] 2.6 Add the `paseto-wasm@2.1.0` release gate that resolves the version from the registry and records its entry points; verify it exits non-zero with a clear message when run against a fake registry without `2.1.0`, and proceeds when the published fixture is present.
- [x] 2.7 Write `bench/README.md` covering install, provenance, environment capture, and the release gate; verify every documented command runs as written in a clean checkout.

## 3. Fixtures and adapters

- [x] 3.1 Create `bench/fixtures/keys.json`, `payloads.json`, `claims.json`, `footer.txt`, and `manifest.json` with fixed v3/v4 keys, the claim order `exp, iat, nbf, aud, sub, iss, jti` then extras alphabetically, RFC 3339 dates, a fixed footer, and payload sizes `0, 64 B, 256 B, 1 KiB, 4 KiB, 16 KiB, 32 KiB, 44 KiB`; verify the fixture validator accepts the set.
- [x] 3.2 Implement fixture hash validation against `manifest.json` and canonical expected message bytes; verify a modified fixture fails before measurement with the changed file and hash reported.
- [x] 3.3 Define the adapter contract and capability descriptor (versions, operations, key tiers, serialization, sync, optional wasm memory reporting); verify the contract is documented and a conformance test rejects an adapter missing a required method.
- [x] 3.4 Implement the `panva/paseto` adapter using `PublicProtocol` with v4 and v3 factories, async sign/verify, and setup outside the timed region; verify it passes the adapter conformance suite and round-trips canonical fixtures.
- [x] 3.5 Implement the `paseto-kit` adapter using top-level v4 and the `v3` namespace, synchronous sign/verify, and documented key conversion; verify it passes conformance and round-trips canonical fixtures.
- [x] 3.6 Implement the `paseto-wasm` v4 adapter against the published `./v4` entry point; verify it passes conformance and round-trips canonical fixtures.
- [x] 3.7 Implement the `paseto-wasm` v3 adapter with separate `stateful` (`V3Signer`/`V3Verifier`) and `stateless` (`sign_v3_public`/`verify_v3_public`) tiers; verify both tiers pass conformance and produce tokens each other can verify.
- [x] 3.8 Implement key bridging between raw hex, PASERK/PEM where supported, and each adapter's key type, recording conversions that occur inside the timed region; verify a key-bridge test signs with one representation and verifies with another for v3 and v4.
- [x] 3.9 Add adapter conformance tests that run every adapter against the same fixture for all supported protocol/operation/tier combinations; verify the test output includes a capability matrix and no unsupported combination is reported as a time.
- [x] 3.10 Document how to add an adapter, including key normalization, setup hooks, capability gaps, and tier rules in `bench/adapters/README.md`; verify the documented template produces a passing conformance test.

## 4. Correctness and compatibility gate

- [x] 4.1 Implement the gate harness that runs all checks before timing, writes a machine-readable gate report, and exits 2 on failure; verify a passing fixture exits 0 and an intentionally failing check exits 2 with no timing records written.
- [x] 4.2 Implement the v3/v4 cross-verification matrix where every participant verifies every other participant's tokens; verify the matrix records producer, verifier, protocol, result, and failure reason.
- [x] 4.3 Implement v4 token byte equality across implementations and explicitly skip byte equality for randomized v3 ECDSA signatures while still cross-verifying v3; verify a deliberately altered v4 token fails and a valid v3 token passes cross-verification.
- [x] 4.4 Implement the tamper suite covering payload, footer, signature, wrong key, expired token, and malformed token cases; verify every participant that claims the operation rejects each tampered input.
- [x] 4.5 Implement the 64 KiB token and 1024-byte footer boundary checks; verify the 44 KiB payload passes for every headline participant, an oversized payload is recorded as a functional limitation, and no oversized point enters headline timing.
- [x] 4.6 Generate the capability matrix and gate report in JSON and Markdown, including versions, operations, key tiers, serialization formats, and gaps; verify the report is linked from the final benchmark report.
- [x] 4.7 Add gate tests using a deliberately broken fake adapter to prove each check fails independently and that the run aborts before measurement; verify the test suite covers pass, fail, and capability-gap paths.
- [x] 4.8 Document the gate methodology, cross-verification rules, tamper cases, and abort semantics in `bench/README.md`; verify the documented `pnpm run verify` command reproduces the gate report.

## 5. Measurement runner

- [x] 5.1 Implement the orchestrator and isolated worker process model, with one adapter per worker and atomic JSONL appends; verify a two-participant smoke run produces two records and a killed worker leaves no partial record.
- [x] 5.2 Implement the seeded block scheduler with randomized interleaved participant order, so each block contains all participants in a shuffled order; verify the same seed reproduces the same schedule and a different seed changes it.
- [x] 5.3 Implement warmup with plateau detection and unstable-block marking; verify a synthetic adapter with rising timings is marked unstable and excluded from equivalence claims.
- [x] 5.4 Implement cold-start and warm-start measurements with fresh processes for cold runs and initialized processes for warm runs; verify the two produce distinct records and cold-start records include module load and first-operation timing.
- [x] 5.5 Implement batched latency and throughput sampling with `process.hrtime.bigint()`, adaptive batch sizes, and per-block statistics; verify a known-delay fake adapter produces medians and percentiles within the expected tolerance.
- [x] 5.6 Implement the payload sweep over the canonical sizes with the 44 KiB cap and functional-limit handling; verify every generated token is under 64 KiB and oversized requests are excluded from headline results.
- [x] 5.7 Implement memory measurement for baseline, peak, retained RSS, and WASM linear memory under `--expose-gc`; verify a synthetic allocator shows a higher retained value than a non-allocating adapter.
- [x] 5.8 Implement in-process concurrency levels `1, 4, 16, 64` with a bounded pool, sequential-only labeling for synchronous adapters, and event-loop lag via `monitorEventLoopDelay`; verify async and sync adapters are reported with the correct concurrency semantics.
- [x] 5.9 Implement the per-adapter HTTP server harness with identical `/sign` and `/verify` routes, a separate pinned load-generator process, optional `taskset` pinning, and T3 labeling; verify a smoke run reports server requests per second and event-loop lag separately from T2 results.
- [x] 5.10 Implement CPU profiling with `node --cpu-prof`, raw `.cpuprofile` storage, top self-time summaries, and explicit partial-symbolization labels; verify a sign and a verify profile are produced for each headline adapter and no profile is used in rankings.
- [x] 5.11 Add runner tests with a deterministic fake adapter covering isolation, scheduling, warmup, cold/warm, memory, concurrency, and interruption; verify the tests run without the published packages.
- [x] 5.12 Document measurement tiers T0-T3, cold/warm definitions, sampling, memory, concurrency, server, and profiling in `bench/README.md`; verify the documented commands produce the described outputs.

## 6. Statistical analysis

- [x] 6.1 Define the versioned results schema shared by JSONL, JSON, and CSV, and add a schema validator; verify a complete record validates and a record missing a required field is rejected.
- [x] 6.2 Implement hierarchical bootstrap confidence intervals over runs, blocks, and samples, with a documented fallback when only one replica exists; verify against a synthetic dataset with a known mean and skewed distribution.
- [x] 6.3 Implement the A/A noise-floor estimate and minimum detectable effect at 80% power per environment; verify the A/A distribution is centered near zero and the MDE is reported in absolute and relative units.
- [x] 6.4 Implement TOST equivalence tests with 5% microbenchmark and 10% server margins, plus Holm correction within pre-registered families; verify raw and adjusted p-values and the equivalence decision are all stored.
- [x] 6.5 Implement coefficient of variation, first-versus-last block drift, CPU steal-time capture, and unstable-block counts; verify each diagnostic appears in analysis output with a documented unit.
- [x] 6.6 Implement tie labeling so differences below the MDE or within the equivalence margin are reported as “statistically tied”, including a reason field; verify synthetic equal, clearly different, and ambiguous datasets get the correct label.
- [x] 6.7 Add analysis tests with fixed synthetic datasets for the bootstrap, A/A, TOST, Holm, drift, and tie rules; verify the tests are deterministic under a fixed seed.
- [x] 6.8 Document the statistical method, pre-registered metrics, margins, multiplicity control, and tie rule in `bench/README.md`; verify the documented `pnpm run report` command reproduces the analysis from committed results.

## 7. Outputs and report

- [x] 7.1 Implement the JSONL, normalized JSON, and CSV writers with a shared schema version, stable ordering, and atomic writes; verify all three outputs contain the same block IDs and row count.
- [x] 7.2 Generate Markdown tables per environment, protocol, operation, tier, and payload size with units, sample counts, and confidence intervals; verify no table mixes environments or protocol versions.
- [x] 7.3 Generate SVG charts from Vega-Lite specs with non-truncated absolute axes, ratio charts centered at 1.0, and captions stating unit, n, and CI; verify the SVG renders without a native canvas dependency and axis labels are present.
- [x] 7.4 Generate the final report with the capability matrix, gate report, A/A noise floor, MDE, tie labels, negative results, experimental-build labels, and threats to validity; verify every section is present and links to raw data and profiles.
- [x] 7.5 Add golden-file tests for tables, charts, and the report structure; verify the tests fail when a schema field is removed or a chart axis is changed to a truncated scale.
- [x] 7.6 Document the results schema, output files, chart conventions, and report structure in `bench/README.md`; verify a reader can locate the raw record behind any table or chart.

## 8. CI, environments, and replicas

- [x] 8.1 Add `.github/workflows/bench.yml` with `workflow_dispatch`, a nightly schedule, and a matrix for `ubuntu-24.04` x64, `ubuntu-24.04-arm`, and `macos-14` arm64; verify the workflow parses and each job records its environment metadata.
- [x] 8.2 Upload per-environment artifacts containing `results.jsonl`, `results.json`, `results.csv`, profiles, environment metadata, and logs; verify an artifact from a dry run contains all required files.
- [x] 8.3 Add a report job that groups artifacts by environment and renders one section per environment with no pooled table, chart, or ranking; verify a mixed-environment fixture produces separate sections and no combined metric.
- [x] 8.4 Add a reduced pull-request smoke job that runs the gate and one short block; verify it completes within the configured budget and does not run the full measurement matrix.
- [x] 8.5 Write the WSL2 E1 runbook using the same CLI and environment ID `e1-wsl-i5-1235u`; verify the documented commands reproduce a local run and record steal time and virtualization metadata.
- [x] 8.6 Document the CI matrix, artifact layout, replica rules, and per-environment reporting in `bench/README.md`; verify the workflow and runbook commands match the documentation.
- [ ] 8.7 Run three replicas across different days for each available environment and verify each artifact is complete, dated, and carries a distinct replica ID.
- [x] 8.8 Verify the generated report keeps all environments separate and includes an A/A noise floor and MDE for each; confirm no cross-environment ranking appears anywhere in the output.

## 9. Integration verification

- [ ] 9.1 From a clean checkout, run the documented install, verify, and benchmark commands end to end against the published `2.1.0`; verify the run completes without local `pkg/`, workspace links, or unpublished code.
- [ ] 9.2 Audit provenance records for every headline participant and verify the installed versions are `panva/paseto@4.0.1`, `paseto-kit@0.2.1`, and `paseto-wasm@2.1.0`, with matching integrity and wasm hashes.
- [x] 9.3 Audit neutrality by confirming identical fixtures, warmup, sampling, statistics, and reporting rules for every participant, and that any asymmetric tuning is labeled non-equivalent and excluded from the headline.
- [x] 9.4 Run `openspec validate --strict add-paseto-benchmark-suite` and verify the change validates with no warnings.
- [ ] 9.5 Publish the report and committed results, including negative results, experimental-build exclusions, and threats to validity; verify every headline table and chart is traceable to a raw JSONL record.

## Workflow follow-up

- Archive the change after the project's review requirements are satisfied.
- Verify the archived specs and report links after archive.
