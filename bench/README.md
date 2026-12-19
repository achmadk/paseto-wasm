# PASETO benchmark suite

A correctness-gated benchmark of the published PASETO v3/v4 implementations:

- `paseto-wasm@2.1.0`
- `paseto-kit@0.2.1`
- `panva/paseto@4.0.1` (archived reference; no maintenance recommendation is implied)

The suite measures published registry artifacts, stores every raw sample, and reports results per environment. It never pools environments, protocol versions, or measurement tiers into one score.

> **Release prerequisite:** a headline run requires `paseto-wasm@2.1.0` to resolve from the npm registry and expose `.`, `./v3`, `./v4`, `./v5`, and `./v6`. Until that release exists, use the explicit `--local` mode below. Local results are labeled `source: local-build`, `experimental: true` when requested, and are excluded from headline tables and rankings.

## Install

```sh
pnpm install --frozen-lockfile
```

`bench/` is a private workspace package. Its dependencies (statistics, process orchestration, HTTP load generation, and charting) are not part of the published package, and packing `paseto-wasm` must not include `bench/` or `openspec/`.

Prerequisites for a published run: Node >= 24 (the project currently develops on Node 26), pnpm 12, and network access to the npm registry. A local run additionally needs the Rust toolchain and `wasm-pack` used by the root build.

## Quick start

### Published (headline) run

```sh
# Correctness gate only; exits 2 on failure and writes no timings.
pnpm run verify -- \
  --environment-id e2-gha-ubuntu2404-x64 \
  --replica-id r1 \
  --output-dir bench/results/e2-gha-ubuntu2404-x64/r1

# One warm latency block set.
pnpm run bench -- \
  --environment-id e2-gha-ubuntu2404-x64 \
  --replica-id r1 \
  --protocol v4 \
  --operation sign \
  --payload-sizes 0,64 \
  --repetitions 1 \
  --output-dir bench/results/e2-gha-ubuntu2404-x64/r1

# Re-analyze every run directory below bench/results.
pnpm run report -- --output-dir bench/results
```

A full nightly run uses `--protocol both --operation all --payload-sizes 0,64,256,1024,4096,16384,32768,45056 --repetitions 3 --measure all`.

### Local (non-headline) run

```sh
pnpm run build:wasm
pnpm run verify -- --local --protocol v4 --operation sign --output-dir bench/results/local-verify
pnpm run bench -- --local --protocol v4 --operation sign --payload-sizes 0,64 --repetitions 1 --output-dir bench/results/local-smoke
pnpm run profile -- --local --protocol v4 --operation sign --output-dir bench/results/local-smoke
pnpm run report -- --output-dir bench/results/local-smoke
```

`--local` swaps only `paseto-wasm` to the repository `pkg/` tree. The other participants still load from the benchmark package's pinned installs. A local run is always labeled non-headline; `--experimental` additionally labels build configurations such as `memory64` or `v3-fiat`.

### Targeted scripts

The root scripts are thin wrappers over the same CLI:

```sh
pnpm run bench:v3
pnpm run bench:v4
pnpm run bench:cold
pnpm run bench:warm
pnpm run bench:concurrent
pnpm run bench:server
```

Pass `-- --help` to any of them to print the shared usage. Script defaults can be overridden with the normal CLI flags.

## CLI

```
node bench/src/cli.mjs bench [options]    run measurements
node bench/src/cli.mjs verify [options]   run the correctness gate only
node bench/src/cli.mjs profile [options]  capture CPU profiles
node bench/src/cli.mjs report [options]   analyze results and render the report
```

| Option | Meaning |
| --- | --- |
| `--environment-id <id>` | Explicit environment ID (`local-dev`, `e1-wsl-i5-1235u`, `e2-gha-ubuntu2404-x64`, `e3-gha-ubuntu2404-arm64`, `e4-gha-macos14-arm64`). |
| `--replica-id <id>` | Replica identifier. Three replicas on different days is the target. |
| `--seed <integer>` | Deterministic schedule seed (default `20261025`). |
| `--protocol <v3\|v4\|both>` | Protocol selection. The default is `both`. |
| `--operation <sign\|verify\|keygen\|all>` | Operation selection. `keygen` is a setup microbenchmark and never a server route. |
| `--tier <T0\|T1\|T2\|T3\|stateful\|stateless\|all>` | Measurement/API tier filter. |
| `--payload-sizes <ids>` | Comma-separated fixture payload IDs (default: all canonical sizes). |
| `--repetitions <n>` | Independent block repetitions (default `1`; use at least `2` for an A/A noise floor). |
| `--output-dir <dir>` | Result directory (default `bench/results`). |
| `--mode <cold\|warm\|both>` | Cold starts in fresh processes or warm measurements in initialized processes. |
| `--measure <latency\|throughput\|memory\|concurrency\|server\|all>` | Measurement family. |
| `--participants <ids>` | Comma-separated participant IDs (default: the headline set). |
| `--local` | Explicitly allow the repository `pkg/` build; never a headline run. |
| `--experimental` | Mark a local build configuration as experimental. |
| `--config <file>` | JSON file with defaults; explicit CLI flags win. |
| `--dry-run` | Resolve provenance and print the schedule without measuring. |

Configuration is validated before provenance or measurement. Invalid input exits non-zero and names the field, for example `Config error (environmentId): ...` or `Config error (payloadSizes): unknown payload size id ...`.

## Provenance and release gate

For a published run, `bench/src/provenance.mjs`:

1. resolves exact versions with `npm view`, including `dist.integrity` and `dist.tarball`;
2. installs each participant into a fresh temporary project;
3. rejects `file:`, `link:`, `workspace:`, and git resolutions in the installed lockfile/provenance;
4. hashes every shipped `.wasm` and `.d.ts`, sorted bytewise by path.

`bench/src/release-gate.mjs` additionally requires `paseto-wasm@2.1.0` to resolve from the registry, install cleanly, and contain `.`, `./v3`, `./v4`, `./v5`, and `./v6` with their import, require, and type files. Missing release artifacts exit with code 3 and a message that publishing is a prerequisite. The recorded integrity, tarball, entry points, and hashes are written to `provenance.json` before measurement.

A local run records `integrity: local-build`, `tarball: null`, and `source: local-build`; it is never mixed into headline claims.

## Fixtures

`bench/fixtures/` contains fixed keys, claims, footer, payloads, and a manifest of SHA-256 hashes. Claim keys are canonicalized in the order `exp, iat, nbf, aud, sub, iss, jti`, then extras alphabetically; dates are RFC 3339. Payload IDs are `0, 64, 256, 1024, 4096, 16384, 32768, 45056` bytes (0, 64 B, 256 B, 1 KiB, 4 KiB, 16 KiB, 32 KiB, 44 KiB).

The 44 KiB maximum keeps every generated token below the 64 KiB `paseto-wasm` limit; the gate separately records the 64 KiB token and 1024-byte footer boundaries. A fixture edit is detected before measurement and reported with the changed file and expected/actual hash. `bench/scripts/refresh-manifest.mjs` regenerates the manifest intentionally.

## Environment capture

`environment.json` records CPU model, physical/logical/available cores, memory, kernel, OS image, virtualization/WSL detection, cgroup CPU and memory limits, Node version and flags, pnpm/npm versions, Rust/cargo/wasm-pack/wasm-bindgen versions, `RUSTFLAGS`, cargo target, CPU steal ticks, and repository commit plus dirty state.

Environment IDs are part of the result. A run adds a replica ID and UTC date. Environment metadata is captured before the gate and cannot be inferred or silently reused across machines.

## Correctness gate

`pnpm run verify` (and every `bench`/`profile` run) executes the gate before any timing record is written. The gate covers:

- **Capability matrix:** versions, operations, key tiers, serialization, sync/async, claim-validation support, and gaps.
- **Cross-verification:** every participant verifies every other participant's token for v3 and v4, recording producer, verifier, protocol, result, and failure reason.
- **v4 byte equality:** all v4 implementations must produce identical token bytes. v3 byte equality is explicitly skipped because ECDSA signing is randomized; v3 compatibility is proved by the full cross-verification matrix instead.
- **Tampering:** payload, footer, signature, wrong key, expired token, and malformed token cases must all be rejected by every participant that claims the operation.
- **Boundaries:** the 44 KiB payload passes for every headline participant; the 64 KiB token limit and 1024-byte footer are checked; oversized points are recorded as functional limitations and never enter headline timing.
- **Abort semantics:** any failure exits `2`, writes `gate-report.json` and `gate-report.md` for inspection, and leaves no timing records. An interrupted gate still preserves its partial report.

The gate report is linked from every environment section of `report.md`. Run `pnpm run verify -- --output-dir <dir>` to reproduce it without measuring.

## Measurement tiers and methods

- **T0 — primitive:** hash/signature/WASM primitive microbenchmarks. Diagnostic only, not scheduled as library blocks.
- **T1 — framing:** token serialization/parsing microbenchmarks. Diagnostic only, not scheduled as library blocks.
- **T2 — library microbenchmark:** the headline implementation comparison (sign, verify, keygen, payload sweep, memory, in-process concurrency).
- **T3 — HTTP application tier:** each adapter behind an identical minimal HTTP server, exercised by a separate load-generator process. T3 results are reported separately and never merged with T2.

**Warm runs** use a freshly spawned worker per block. The worker loads the adapter, imports keys, and warms up until four consecutive 10-call windows are within 10% of each other and the recent band spans less than 10%; if that plateau is not reached within 20 windows or 2 seconds, the block is marked unstable.

**Cold runs** use a fresh process per record and capture process spawn, module load, adapter init, first operation, and total cold-start time. Cold and warm records are distinct.

**Latency/throughput sampling:** `process.hrtime.bigint()` per call, an adaptive batch sized to roughly 50 ms (capped at 65,536 calls), and 8 batches per block. Statistics include median, mean, p50, p90, p95, p99, max, and coefficient of variation. Throughput additionally stores per-batch rates; latency stores per-batch means.

**Memory:** optional `--expose-gc` runs capture baseline, peak, and retained RSS plus WASM linear memory where the adapter exposes it. Without `--expose-gc`, retained values are still recorded but are not GC-normalized.

**Concurrency:** levels `1, 4, 16, 64` run in-process with a bounded pool. Async adapters are labeled `parallel`; synchronous adapters are labeled `sequential-only`. Event-loop lag is captured with `monitorEventLoopDelay` p50/p99/max.

**Server:** `bench/src/server/adapter-server.mjs` exposes identical `GET /health`, `POST /sign`, and `POST /verify` JSON routes per adapter. A separate `bench/src/server/load.mjs` process drives autocannon; on Linux with at least two CPUs, server and load generator are pinned to separate CPUs with `taskset`. The record carries requests/second, p50/p99 latency, errors, pinning state, and `T3`. Server results are not combined with T2 microbenchmarks.

**Profiles:** `pnpm run profile` runs the gate, then captures `node --cpu-prof` sign/verify profiles for each headline adapter and supported tier. Raw `.cpuprofile` files and top self-time summaries are stored under `profiles/`. WASM frames that cannot be symbolized are retained as raw frame IDs and the summary is labeled partially symbolized. Profiles are diagnostic only and never used in rankings.

## Statistics

The result schema is versioned (`schemaVersion: 1`) and shared by JSONL, JSON, and CSV. Analysis applies:

- **Hierarchical bootstrap** over runs → blocks → samples, 10,000 resamples, percentile 95% CI. With one replica it falls back to resampling blocks and records the reduced design.
- **A/A noise floor** by relabeling alternating blocks from the same participant/family as pseudo-groups. MDE at 80% power is `(z0.975 + z0.8) × sd(log ratio)` (`2.802 × sd`), reported in relative and absolute units. At least two blocks per participant family are required; otherwise samples is `0`.
- **TOST equivalence** with 5% microbenchmark and 10% server margins, plus Holm correction within each pre-registered family. Raw p-values, adjusted p-values, and the equivalence decision are all stored.
- **Tie rule:** a comparison is `statistically tied` when it is within the equivalence margin or below the environment MDE; the reason is stored and printed. Differences above both thresholds are reported as different.
- **Diagnostics:** coefficient of variation, first-versus-last block drift, CPU steal ticks, and unstable-block counts, per family.

Metric families are separated by environment, protocol, operation, tier, key tier, measurement, concurrency, payload size, and mode. No analysis step pools across environments.

## Outputs

A run directory contains:

| File | Contents |
| --- | --- |
| `results.jsonl` | Append-only raw records; one JSON object per measured block. |
| `results.json` | Normalized, stably sorted export plus run metadata, environments, provenance, gate summary, and analysis. |
| `results.csv` | Flat export with the same schema version and block IDs. |
| `analysis.json` | Tables, comparisons, A/A noise floor, diagnostics, experimental summary, and environment list. |
| `report.md` | Final environment-scoped report. |
| `schedule.json` | Resolved config, seeded schedule, and block groups. |
| `environment.json` | Captured machine/toolchain metadata. |
| `provenance.json` | Resolved versions, integrity, tarball, entry points, and hashes. |
| `run-metadata.json` | Started/completed timestamps, counts, failures, gate summary, and completeness. |
| `gate-report.json`, `gate-report.md` | Machine- and human-readable gate results. |
| `run.log` | Timestamped run log. |
| `charts/*.svg` | Vega-Lite-rendered SVG charts (no native canvas dependency). |
| `profiles/` | Optional raw `.cpuprofile` files and summaries. |

Result records carry `schemaVersion`, `runId`, `environmentId`, `replicaId`, `dateUtc`, `blockId`, `participant`, `packageName`, `packageVersion`, `integrity`, `protocol`, `operation`, `tier`, `keyTier`, `concurrency`, `concurrencyMode`, `payloadBytes`, `payloadLabel`, `mode`, `measure`, `warmup`, `unstable`, `nodeFlags`, `sampleCount`, `batchSize`, `unit`, `samples`, `batchMeans`, `statistics`, `memory`, `eventLoopLag`, `coldStart`, `server`, `seed`, `scheduleIndex`, `status`, `experimental`, `source`, and `notes`.

### Finding the raw record behind a table or chart

Every table and chart is derived from records with the same `environmentId`, `protocol`, `operation`, `tier`, `keyTier`, `measure`, `concurrency`, `payloadBytes`, and `mode`. The table heading and chart caption state those dimensions. Filter `results.jsonl` on the same values and the participant; `blockId` identifies the exact scheduled block. `schedule.json` maps block IDs back to the seeded schedule, and `analysis.json` stores the table keys used in chart filenames.

### Chart conventions

- Absolute-duration charts use a zero-based y-axis and label the unit (`us/op` or `ms`). Values are medians with CI tooltips.
- Ratio charts are centered at `1.0` (equal performance); the y-axis is explicitly non-zero and symmetric around 1.0.
- Captions state protocol, operation, measure, concurrency, tier, payload, unit, and that n is in the corresponding table.
- Charts never combine environments or protocol versions.

## Report structure

`report.md` starts with scope and neutrality, then one section per environment containing:

- environment metadata and replica;
- correctness gate and capability matrix;
- A/A noise floor and MDE;
- per-family result tables with units, sample counts, and 95% CIs;
- charts for that environment;
- pairwise equivalence, diagnostics, and negative results;
- profile links (or an explicit statement that none were captured).

It ends with experimental-build labels, threats to validity, and reproduction commands. Raw data links are `results.jsonl`, `results.json`, `results.csv`, and `analysis.json`; gate reports are linked per environment. A multi-environment report renders each environment separately with no pooled table, chart, or ranking.

## CI matrix and artifacts

`.github/workflows/bench.yml` provides:

- `workflow_dispatch` and a nightly schedule;
- environment matrix `ubuntu-24.04` x64 (`e2-gha-ubuntu2404-x64`), `ubuntu-24.04-arm` arm64 (`e3-gha-ubuntu2404-arm64`), and `macos-14` arm64 (`e4-gha-macos14-arm64`);
- a full measurement job per environment, including environment metadata, profiles, and logs;
- a report job that downloads every artifact, groups runs by environment, and renders one report with no pooled metric;
- a reduced pull-request smoke job that runs the gate and one short v4 sign block, with a 20-minute budget.

Artifacts are uploaded per environment/replica as `bench-<environment-id>-<replica-id>` from `bench/results/ci/<environment-id>/<replica-id>/`. The report job downloads them under `bench/results/ci/artifacts/` and runs `pnpm run report -- --output-dir bench/results/ci/artifacts`.

Replica rules: three replicas on different days per available environment. Each replica has a distinct replica ID and UTC date. Replicas are a random effect in the bootstrap; they are not pooled as independent samples. The E1 WSL2 host is a local runbook, not a GitHub-hosted job. See [`runbooks/wsl2-e1.md`](runbooks/wsl2-e1.md).

The full-nightly jobs require the published `2.1.0` artifact. The PR smoke job uses the same published gate and will remain red until the release gate is satisfied.

## Reproduction

```sh
pnpm install --frozen-lockfile
pnpm run verify -- --environment-id <id> --replica-id <replica> --output-dir bench/results/<id>/<replica>
pnpm run bench -- --environment-id <id> --replica-id <replica> --protocol both --operation all --payload-sizes 0,64,256,1024,4096,16384,32768,45056 --repetitions 3 --measure all --output-dir bench/results/<id>/<replica>
pnpm run profile -- --environment-id <id> --replica-id <replica> --output-dir bench/results/<id>/<replica>
pnpm run report -- --output-dir bench/results
```

`pnpm run report` is deterministic for committed records: bootstrap, A/A, TOST, Holm, and tie labels use the recorded seed. Charts and report timestamps change; tables and statistics do not.

## Adapters

See [`adapters/README.md`](adapters/README.md) for the contract, a template, key normalization, setup hooks, capability gaps, tier rules, and the conformance test.

## More detail

- Change contract: [`../openspec/changes/add-paseto-benchmark-suite/specs/paseto-benchmark/spec.md`](../openspec/changes/add-paseto-benchmark-suite/specs/paseto-benchmark/spec.md)
- Design and alternatives: [`../openspec/changes/add-paseto-benchmark-suite/design.md`](../openspec/changes/add-paseto-benchmark-suite/design.md)
- Task checklist: [`../openspec/changes/add-paseto-benchmark-suite/tasks.md`](../openspec/changes/add-paseto-benchmark-suite/tasks.md)
