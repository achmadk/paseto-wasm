# Design

## Context

See `proposal.md` — Why, and `specs/paseto-benchmark/spec.md` for the behavior contract. The current state that shapes the approach:

- `benchmark.mjs` is a single-process mitata script. It imports the local `pkg/` tree, creates keys and verify tokens outside the timed loops, and prints point estimates with no confidence intervals, process isolation, or provenance. It mixes `panva/paseto` (async, WebCrypto), `paseto-kit` (sync, noble), and `paseto-wasm` (sync, WASM) in the same groups.
- `paseto-wasm` HEAD is `add7436` on `memory64-v5-v6-support`, five commits ahead of `main`. `package.json` and `Cargo.toml` are still `2.0.1`. `./v5` and `./v6` are declared exports but are not in the build graph, and `test-cross-impl.mjs` already imports the missing `pkg/v6/cjs/paseto_wasm.cjs`.
- `prepublishOnly` runs `test:wasm:node` before `build:wasm`, so it tests a stale `pkg/`. `removeDirsBeforePrepublish` deletes every `paseto_wasm.d.ts`, including the top-level type entry.
- `pkg/` is untracked and was built before the release version exists. A release must rebuild from the exact tag and record hashes.
- The published `2.0.1` V3 signer returns `v3.public.<payload>` without appending the footer, although the footer is in the PAE input. HEAD fixes this. A benchmark headline must not silently depend on a different local build.
- V4 public signing is deterministic (Ed25519), so token bytes can be compared. V3 public signing is randomized (P-384 ECDSA), so v3 can only be cross-verified, not byte-compared.
- `paseto-wasm` rejects tokens over 64 KiB and footers over 1024 bytes (`src/common.rs`). Payload sizes must be capped below the token limit.
- The primary environment is WSL2 on an Intel i5-1235U, where `perf` is unavailable and clock/steal behavior differs from native Linux. CI adds `ubuntu-24.04` x64, `ubuntu-24.04-arm`, and `macos-14` Apple Silicon.
- `panva/paseto@4.0.1` is archived and its public API is async/WebCrypto. `paseto-kit@0.2.1` is synchronous pure JS. `paseto-wasm@2.1.0` is synchronous WASM with a Node CJS entry point. Their per-call work is not identical.

## Goals / Non-Goals

**Goals:**

- Publish `paseto-wasm@2.1.0` from the exact HEAD commit before any headline timing, with the V3/V4 rewrite, `V3Signer`/`V3Verifier`, and the V5/V6 entry points installable from the registry.
- Build a benchmark that measures the published artifacts, normalizes equivalent work, gates on correctness and compatibility, and reports environment-scoped statistics.
- Keep the benchmark harness installable and reproducible without adding benchmark dependencies to the published package or altering its runtime behavior.
- Produce outputs that a reviewer can audit: raw JSONL, normalized JSON/CSV, fixture hashes, provenance, gate report, profiles, statistics, charts, and a report with negative results.

**Non-Goals:**

- No pooled cross-environment ranking, no single “fastest library” claim, and no interpolation across machines.
- No benchmark of local HEAD, a workspace link, or an unpublished experimental build in the headline.
- No browser, Android, bare-metal, or wasm64 headline results. Browser examples may remain separate.
- No changes to PASETO protocol behavior, cryptographic primitives, or existing V5/V6 requirements.
- No optimization of any participant as part of the benchmark. Adapters only translate APIs; tuning is recorded, never applied asymmetrically.
- No attempt to make sync and async APIs artificially equivalent. The tier and API semantics are measured as shipped and disclosed.

## Decisions

### 1. Release `2.1.0` first, from a tag, and gate the benchmark on it

The release is the first implementation milestone, not a side effect of benchmarking.

- Create a release commit on `memory64-v5-v6-support` after separating benchmark-only work (`benchmark.mjs`, `examples/benchmark/*`, benchmark dependencies) from release changes.
- Bump `package.json`, `Cargo.toml`, `Cargo.lock`, and `package-lock.json` to `2.1.0`, and keep `pnpm-lock.yaml` in sync where it records the root version.
- Extend `build:wasm` with `build:wasm:web:v5`, `build:wasm:node:v5`, `build:wasm:web:v6`, and `build:wasm:node:v6`, in that order, so `pkg/v5` and `pkg/v6` exist before packaging.
- Reorder `prepublishOnly` to `build:wasm && test:wasm:node && removeDirsBeforePrepublish`. Testing must run against the artifact that is about to be published.
- Change `removeDirsBeforePrepublish` so it removes nested package metadata but preserves the top-level `pkg/paseto_wasm.d.ts` and each entry point's `.d.ts` declared in `exports`.
- Add a tarball smoke test: `npm pack`, install the tarball into a fresh temporary project, and import `.`, `./v3`, `./v4`, `./v5`, `./v6` from both ESM and CJS where declared. Verify `V3Signer`/`V3Verifier`, v4 sign/verify, and v5/v6 exports load.
- Tag `v2.1.0` on the release commit, publish, then record `dist.integrity`, `dist.tarball`, the published file list, and a SHA-256 for every shipped `.wasm` and `.d.ts`.
- Document `V3Signer`/`V3Verifier`, the V5/V6 draft status, and the exact published entry points in `readme.md`.

**Alternatives considered:** benchmark local HEAD directly (rejected: not installable evidence and mixes unreleased code with published baselines); benchmark `2.0.1` (rejected: no `V3Signer`, and the V3 footer bug would contaminate results); publish only V3/V4 and keep V5/V6 unreleased (rejected: `package.json` already advertises `./v5` and `./v6`, so the package would ship broken exports).

### 2. Isolate the benchmark as a private workspace package

Create `bench/` as a private package with its own `package.json` and lockfile entry, included in the existing pnpm workspace. Root scripts delegate to it.

```text
bench/
  package.json          private; pinned benchmark-only dependencies
  fixtures/             keys, payloads, claims, footer, manifest.json
  adapters/             panva.mjs, kit.mjs, wasm-v3.mjs, wasm-v4.mjs
  src/
    cli.mjs             command dispatch and config validation
    provenance.mjs      registry resolution, install, hashes
    environment.mjs     host and toolchain capture
    gate/               correctness, cross-verify, tamper, capability matrix
    runner/             orchestrator, worker, block scheduler, warmup
    measure/            latency, throughput, memory, cold/warm, concurrency, server
    analyze/            bootstrap, equivalence, Holm, drift, A/A, MDE
    output/             jsonl, json, csv, markdown, charts
  results/              generated; committed only for published runs
  profiles/             generated CPU profiles
  report/               generated report and SVGs
```

Why a separate package: it keeps statistics, process orchestration, HTTP load generation, and charting out of the published artifact, and it gives the runner a lockfile that is independent of the library's runtime dependencies. Installing the published packages into `bench/node_modules` also makes provenance checks meaningful.

Root scripts are thin wrappers:

```text
bench, bench:v3, bench:v4, bench:cold, bench:warm,
bench:concurrent, bench:server, verify, profile, report
```

**Alternatives considered:** add everything to root `devDependencies` (rejected: muddies the published package and makes it easy to accidentally benchmark the workspace copy); a standalone repository (rejected: separation makes fixture and version drift likely).

### 3. Uniform adapter contract with explicit capabilities

Each participant implements the same adapter interface. The interface is about normalized inputs and outputs, not about hiding differences.

```text
capabilities() -> { versions, operations, keyTiers, serialization, sync }
createKeys(version) -> opaque handle
importKeys(version, fixtureKeys) -> opaque handle
sign(version, keys, message, footer, implicit, tier) -> token string
verify(version, keys, token, footer, implicit, tier) -> message string
wasmMemoryBytes?() -> number | null
```

Rules:

- All adapter methods are awaited, so async and sync implementations use the same call site.
- Key creation, token pre-generation for verify, and server setup happen in setup hooks outside the timed region.
- `sign` and `verify` return plain strings in the canonical serialization. Any parsing required by the library is part of the measured work and is disclosed.
- Key normalization uses raw hex or PASERK where the implementation supports it, and documented conversion functions otherwise. The fixture manifest records which conversions occur and whether they happen inside or outside the timed region.
- `paseto-wasm` uses both `/v3` and `/v4` entry points. The V3 adapter exposes a `stateful` tier (`V3Signer`/`V3Verifier`) and a `stateless` tier (`sign_v3_public`/`verify_v3_public`). The report shows both. The V4 adapter exposes only the shipped API.
- `paseto-kit` uses top-level v4 and the `v3` namespace. `panva/paseto` uses `PublicProtocol` with v4 and v3 factories.
- An adapter that cannot perform an operation returns a capability gap; the runner records it and does not fabricate a time.

**Alternatives considered:** one bespoke script per implementation (rejected: duplicated warmup and fixture logic invites unfair differences); a lowest-common-denominator API (rejected: hides the stateful/stateless distinction the suite is meant to measure).

### 4. Canonical fixtures and a hash manifest

`bench/fixtures/` contains:

- `keys.json`: fixed v3 and v4 public keypairs in raw hex, plus PASERK/PEM forms where useful for key-bridging checks.
- `payloads.json`: deterministic message bodies for the payload sweep. Sizes are `0`, `64 B`, `256 B`, `1 KiB`, `4 KiB`, `16 KiB`, `32 KiB`, and `44 KiB`.
- `claims.json`: a fixed claim set ordered `exp, iat, nbf, aud, sub, iss, jti`, then any extra claims alphabetically. Dates use RFC 3339 UTC strings.
- `footer.txt`: a fixed footer byte sequence used for every participant. `implicit` is `null` for headline v3/v4 public operations; implicit-assertion behavior is covered by the gate, not by headline timing.
- `manifest.json`: SHA-256 for each fixture file and the canonical expected message bytes for each payload size.

The 44 KiB cap is deliberate: base64 expansion plus the PASETO header stays below the 64 KiB token limit. A 64 KiB request is a functional-limit test, not a timing point. The gate verifies that every headline payload produces a token under the limit for every participant.

**Alternatives considered:** generate fixtures at runtime (rejected: drift and irreproducibility); use implementation-specific claim objects (rejected: different serialization changes the measured work); include 64 KiB in the sweep (rejected: only `paseto-wasm` rejects it, so the row would be an incomparable failure).

### 5. Measurement tiers, with the shipped library as headline

Four tiers are recorded, but only T2 is a headline comparison.

- **T0 primitive:** Node `crypto` Ed25519/P-384 operations and `@noble` primitives, to attribute cost to the cryptographic primitive rather than the library. Not a library comparison.
- **T1 framing:** the participant's message/footer/claim serialization and token framing without the signature, or the closest available decomposition. Used only to explain T2.
- **T2 library as shipped (headline):** the public API call in the participant's normal style, including key parsing and serialization that the API performs per call. This is the only tier that feeds headline rankings.
- **T3 application:** JSON parse/serialize, HTTP request handling, and the same call wrapped in the server harness. Reported separately for application guidance.

`paseto-wasm` stateful and stateless V3 rows are both T2. Neither is presented as “the” V3 result; the report shows both and explains what differs.

**Alternatives considered:** headline on T0 (rejected: does not answer “which library is faster”); headline on T1 (rejected: not the shipped API); a single composite score (rejected: hides operation-specific and version-specific behavior).

### 6. Orchestrator/worker process model with randomized interleaved blocks

- `bench/src/cli.mjs` validates config, resolves provenance, captures environment metadata, runs the gate, then schedules blocks.
- A block is the tuple `environment × run replica × version × operation × tier × payload size × participant × repetition`.
- For each block, the orchestrator spawns a fresh `node bench/src/worker.mjs` with a JSON spec on stdin. The worker loads exactly one adapter, performs warmup and sampling, and writes one JSONL record. The orchestrator appends it to `results.jsonl` only after the child exits successfully.
- Within a repetition, participant order is shuffled with a seeded PRNG. Interleaving participants across the same block reduces drift bias. The seed and complete schedule are written to the run metadata.
- Cold-start blocks use a fresh process per repetition and time import plus the first operation. Warm-start blocks initialize the adapter, run warmup, then time steady-state calls.
- Warmup continues until the relative change in batch medians across successive windows falls below a configured threshold, or a cap is reached. If the plateau is not reached, the block is marked `unstable` and excluded from equivalence claims.
- Sampling uses `process.hrtime.bigint()` and adaptive batch sizes targeting approximately 50 ms per batch. Batch boundaries are outside the timed region; per-call samples are retained where practical, otherwise batch means are retained with the batch size recorded.
- Workers run with `--expose-gc` for memory blocks. Headline timing blocks use no special JIT flags, and all Node flags are recorded.

The worker writes to a temporary file and the orchestrator renames/appends atomically, so an interrupted run leaves valid JSONL records.

**Alternatives considered:** in-process interleaving (rejected: JIT, GC, and allocator state leak between participants); fixed call counts (rejected: fast and slow implementations get different statistical power); round-robin without process isolation (rejected: cross-contamination).

### 7. Statistics: hierarchical bootstrap, A/A noise floor, TOST, Holm

- The primary unit is the block. Runs (replicas) are a random effect; blocks and samples are nested within runs.
- Confidence intervals come from a hierarchical bootstrap that resamples runs, then blocks within runs, then samples within blocks (10,000 resamples, percentile 95% CI). When only one replica exists, the method falls back to resampling blocks and records the reduced design.
- Ratios are computed within the same block and run before aggregation, so clock-speed drift does not become a between-participant difference.
- A/A checks relabel one participant as two and estimate the null distribution. The minimum detectable effect is derived from that distribution at 80% power. Differences smaller than the MDE are labeled statistically tied.
- Equivalence testing uses TOST with pre-registered margins: 5% for microbenchmarks and 10% for server measurements. A pair is “tied” when the confidence interval lies within the margin and the observed difference is below the MDE.
- Multiplicity is controlled with Holm correction within each pre-registered family (version × operation × metric). Raw and adjusted p-values are both stored.
- Reported diagnostics include coefficient of variation, first-block versus last-block drift, CPU steal time from `/proc/stat` where available, and the number of unstable blocks.
- The pre-registered primary metrics are T2 sign throughput, T2 verify throughput, p50 latency, p99 latency, peak RSS, and server requests per second. Secondary metrics are explicitly labeled.

**Alternatives considered:** t-tests on pooled samples (rejected: pseudoreplication); normal-approximation CIs (rejected: skewed latency distributions); “fastest” by point estimate (rejected: noise can reverse small differences); no equivalence margin (rejected: ties would be reported as wins).

### 8. Memory, concurrency, event-loop lag, and server measurements

- **Memory:** baseline after adapter initialization, peak from `process.resourceUsage().maxRSS`, retained RSS after forced GC and a settle period, and the adapter's WASM linear-memory size when available. These are reported separately for cold and warm processes and for sign/verify.
- **Concurrency:** in-process async concurrency at levels 1, 4, 16, and 64 using a bounded promise pool for async participants. Synchronous participants are labeled “sequential only” at concurrency > 1; the suite does not fake parallel calls or claim a concurrency benefit. Event-loop lag is measured with `perf_hooks.monitorEventLoopDelay` and reported alongside latency.
- **HTTP server:** each adapter gets an identical minimal HTTP server in its own child process, with `POST /sign` and `POST /verify` routes, the same JSON body shape, and the same response shape. A pinned load generator runs in a separate process. Server CPU affinity is set with `taskset` on Linux when available and recorded; otherwise the run is labeled unpinned. Server results are T3 and never merged with T2 microbenchmarks.
- **Cold start:** separate from server start; it measures process startup, module load, adapter initialization, and the first operation.

**Alternatives considered:** `worker_threads` for concurrency (rejected: WASM instances and keys are not uniformly shareable, and it changes the semantics); using the same process for load generator and server (rejected: contention contaminates both); claiming concurrency for sync libraries (rejected: false equivalence).

### 9. Profiling is diagnostic, not headline

- Run sign and verify workloads under `node --cpu-prof` for each adapter and store the `.cpuprofile` files under `bench/profiles/`.
- Parse profiles into top self-time entries and a flamegraph-compatible summary. WASM frames may appear as `wasm-function[...]`; when symbol names are unavailable, report the raw frame ID and mark the profile as partially symbolized.
- If `perf` is available, capture a supplementary native profile and record its version. If it is unavailable, record that and continue; `perf` is not a hard dependency.
- Profiles are never used to rank participants. They explain observed differences and are linked from the report.

**Alternatives considered:** require `perf` (rejected: unavailable in WSL2 here); use `0x` or a native profiler (rejected: extra toolchain and native dependencies); profile only `paseto-wasm` (rejected: asymmetric evidence).

### 10. Provenance and environment capture are mandatory

- `provenance.mjs` resolves each headline package with `npm view <name>@<version> dist.integrity dist.tarball`, downloads or packs it, installs it into a fresh temporary project, and verifies the installed version and entry points.
- Every shipped `.wasm` and declared `.d.ts` gets a SHA-256. The run metadata records the package version, integrity, tarball URL, file list, and hashes.
- Any participant resolving to a `file:`, `link:`, workspace, or git dependency fails provenance validation before timing.
- `environment.mjs` captures CPU model, physical/logical core count, memory, kernel, OS image, virtualization/WSL detection, cgroup CPU and memory limits, Node version and flags, pnpm/npm versions, Rust toolchain, `wasm-pack`, `wasm-bindgen`, `RUSTFLAGS`, and the benchmark repository commit.
- Environment IDs are explicit: `e1-wsl-i5-1235u`, `e2-gha-ubuntu2404-x64`, `e3-gha-ubuntu2404-arm64`, `e4-gha-macos14-arm64`. A run adds a replica ID and UTC date. Results carry both.

**Alternatives considered:** trust `node_modules` versions (rejected: workspace links and stale installs are invisible); record only the OS name (rejected: CPU and cgroup limits dominate); use `npm ls` (rejected: does not prove registry provenance).

### 11. CI produces per-environment artifacts; analysis never pools them

- Add `.github/workflows/bench.yml` with `workflow_dispatch` and a nightly schedule.
- Matrix: `ubuntu-24.04` x64, `ubuntu-24.04-arm`, `macos-14` arm64. Each job installs pinned dependencies, runs provenance and the gate, runs the scheduled measurement set, and uploads `results.jsonl`, `results.json`, `results.csv`, profiles, environment metadata, and logs as a per-environment artifact.
- Three replicas across different days are separate workflow runs. The replica ID and date are part of the results, and the analysis treats replica as a random effect.
- The E1 WSL host is documented as a local runbook, not a GitHub-hosted job. It uses the same CLI and environment ID so its outputs have the same schema.
- A report job downloads all artifacts, groups by environment, and renders one report section per environment. An index page may link sections, but no table or chart combines environments, and no cross-environment ranking is generated.
- Pull requests run a reduced smoke set (gate plus one short block) to keep cost bounded; the full matrix runs nightly or on dispatch.

**Alternatives considered:** pool all runners into one dataset (rejected: violates environment scoping and produces meaningless variance); use self-hosted runners for all environments (rejected: unavailable); run only one environment (rejected: the proposal explicitly scopes four).

### 12. Results schema and report generation

A versioned schema (`schemaVersion: 1`) is shared by all outputs. Every JSONL record includes:

```text
schemaVersion, runId, replicaId, environmentId, dateUtc, blockId,
participant, packageVersion, integrity, protocol, operation, tier,
payloadBytes, keyTier, concurrency, warmup, unstable, nodeFlags,
sampleCount, batchSize, unit, samples|batchMeans,
statistics { median, mean, p50, p90, p95, p99, max, cv },
memory { baselineRss, peakRss, retainedRss, wasmBytes },
seed, scheduleIndex
```

- `results.jsonl` is append-only, one record per completed block.
- `results.json` is a normalized, sorted document derived from JSONL and includes run metadata, provenance, environment, gate results, and analysis.
- `results.csv` is a flat export with one row per block and stable column names.
- Markdown tables are generated from `results.json`. Each table states units, sample count, and CI.
- Charts are SVG rendered from a Vega-Lite specification with the `vega` SVG renderer, so there is no native canvas dependency. Absolute-duration axes start at zero; ratio charts are centered at 1.0 and use an explicit scale. Captions include n, CI, and environment.
- The report includes an A/A noise-floor section, MDE, unstable-block count, capability matrix, gate report, negative results, and threats to validity.

**Alternatives considered:** Chart.js (rejected: native canvas dependency); Python/matplotlib (rejected: second toolchain); commit only Markdown tables (rejected: no auditable raw data); truncate axes to exaggerate differences (rejected: violates neutrality).

### 13. Experimental builds stay local and labeled

`memory64*` and `v3-fiat` builds are produced by existing local scripts. They may be benchmarked for build-configuration comparison and profiling, but every record carries `experimental: true`, `source: local-build`, and the build flags, and they are excluded from headline tables and rankings. They are not added to the npm tarball.

**Alternatives considered:** publish them as entry points (rejected: expands the release surface and the `memory64` toolchain is nightly-only); exclude them entirely (rejected: they answer a legitimate build-configuration question and are already supported locally).

### 14. Failure handling and exit codes

- Provenance failure: exit 3, no timing.
- Gate failure: exit 2, no timing conclusions, gate report preserved.
- Unstable or interrupted block: recorded with a status, excluded from equivalence claims; the run is marked incomplete.
- Missing optional instrumentation (`perf`, `taskset`): recorded as unavailable, never silently substituted.
- A participant that cannot perform a claimed operation: recorded as a capability gap, not as a zero or a timeout.

## Risks / Trade-offs

- **Release blockers ship a broken package** → Treat the release as a gated milestone: build before test, preserve declared `.d.ts` files, smoke-test the packed tarball in a clean project, verify all five entry points, and only then tag/publish. Publish from the tag, not from a dirty working tree.
- **The benchmark accidentally measures local HEAD** → Provenance validation rejects workspace, link, file, and git resolutions. Headline runs install from the registry into a fresh temporary project.
- **WSL2 noise and thermal throttling obscure small differences** → Randomized interleaved blocks, fresh processes, A/A noise floor, MDE, three replicas across days, and explicit steal-time reporting. Differences below the MDE are reported as ties.
- **GitHub-hosted runners are shared and noisy** → Per-environment reports, replica random effect, A/A, and no cross-environment pooling. Fine-grained claims are avoided on shared runners.
- **`panva/paseto` is archived and async** → It is labeled as an archived reference, measured as shipped, and its async/WebCrypto overhead is disclosed next to the rows. No maintenance recommendation is implied.
- **Different per-call work (key parsing, public-key derivation, serialization)** → T2 measures the shipped API, while T1 and the capability matrix explain the difference. V3 stateful and stateless rows are both shown. The report does not present one as the whole story.
- **V3 ECDSA is randomized** → V3 uses cross-verification and round-trip checks, not byte equality. V4 uses byte equality.
- **The 64 KiB token limit makes large payloads incomparable** → The sweep caps at 44 KiB and the limit is reported as a functional limitation, not a performance result.
- **JIT warmup and GC distort timing** → Plateau detection, separate cold/warm processes, `--expose-gc` for memory blocks, retained-memory measurement, and unstable-block exclusion.
- **Profiles may not symbolize WASM frames** → Raw `.cpuprofile` files are retained, partially symbolized output is labeled, and profiling never feeds rankings.
- **CI cost and duration** → Reduced PR smoke set, full matrix nightly, per-environment artifacts, and resumable block scheduling.
- **A published version cannot be changed after 72 hours** → Rollback uses `npm deprecate` plus a patch release (`2.1.1`), not unpublish. The benchmark stays pinned to the published `2.1.0` and records its integrity.
- **V5/V6 are draft and not comparable across libraries** → They are release smoke tests and capability checks only. Headline timing remains v3/v4 public.

## Migration Plan

1. **Prepare the release branch.** Preserve the existing uncommitted benchmark/example work separately. Create release commits that contain only version bumps, build-graph changes, `prepublishOnly` ordering, `.d.ts` preservation, documentation, and the V5/V6 build entries.
2. **Build and verify locally.** Run the full build graph, then `pnpm test:wasm:node` against the freshly built `pkg/`. Fix the V6 import path or build output so the test suite passes. Pack the tarball and run the entry-point smoke test from a clean temporary project.
3. **Publish and record provenance.** Tag `v2.1.0`, publish, then resolve the registry artifact and record integrity, tarball URL, file list, and wasm/type hashes in the release notes and benchmark metadata.
4. **Scaffold the benchmark.** Add `bench/`, pinned dependencies, the adapter contract, canonical fixtures and manifest, provenance, and environment capture.
5. **Implement the gate.** Cross-verification matrix, V4 byte equality, V3 cross-verify, tamper suite, key bridging, capability matrix, and the 64 KiB boundary check. Wire it to abort timing.
6. **Implement measurement and analysis.** Cold/warm, payload sweep, throughput/latency, memory, concurrency, event-loop lag, HTTP server, profiles, bootstrap/TOST/A-A/MDE/Holm, and the output writers.
7. **Add CI and run replicas.** Add the environment matrix, artifact upload, and per-environment report job. Run three replicas across days for each environment, including the documented WSL runbook.
8. **Publish the report.** Commit the generated results, profiles, report, and reproduction instructions. Include negative results and threats to validity.

**Rollback:** If `2.1.0` is defective, deprecate it with a clear message and publish `2.1.1` from a corrected tag. Do not unpublish after the registry window. Benchmark results pinned to `2.1.0` remain valid for that exact artifact and are not silently replaced; a new run against `2.1.1` is labeled separately.

## Open Questions

- Whether to include the optional V4-only `paseto-ts@2.0.7` appendix. It does not change the headline set or the approach; it can be decided when the appendix is scheduled.
- Which GitHub-hosted runner images/sizes are available for ARM64 and macOS at run time. The environment IDs and schema are fixed; the actual image labels are recorded per run.
