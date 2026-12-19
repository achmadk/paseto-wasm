# Spec Delta

## Purpose

Define a reproducible, correctness-gated benchmark suite that compares published PASETO v3 and v4 public implementations with environment-scoped statistical claims, machine-readable results, and a neutral report.

## ADDED Requirements

### Requirement: Published artifact provenance

The benchmark SHALL measure only published package artifacts resolved from the registry, never a local working-tree build, for every headline participant. The suite SHALL record each package name, exact version, registry integrity hash, resolved tarball, and per-entry-point WebAssembly hash in the run metadata.

#### Scenario: Headline run resolves published artifacts

- **WHEN** a headline benchmark run starts
- **THEN** each participant is loaded from its pinned published version and the run metadata records version, integrity, tarball URL, and wasm hashes before any measurement begins

#### Scenario: Local build is requested

- **WHEN** a participant resolves to a local path, git checkout, or workspace link
- **THEN** the run fails provenance validation and produces no timing results

### Requirement: paseto-wasm 2.1.0 release gate

The suite SHALL treat `paseto-wasm@2.1.0` as a prerequisite artifact. A headline run SHALL NOT start until that version is published and its `/v3`, `/v4`, `/v5`, and `/v6` entry points install and load from the registry.

#### Scenario: Release artifact is missing

- **WHEN** `paseto-wasm@2.1.0` cannot be resolved from the registry
- **THEN** the suite exits before benchmarking and reports the missing release as the blocking condition

#### Scenario: Release artifact passes installation check

- **WHEN** `paseto-wasm@2.1.0` installs in a clean temporary project
- **THEN** the suite records the installed entry points and proceeds to correctness gating

### Requirement: Headline comparison set

The headline comparison SHALL contain `panva/paseto@4.0.1` as the archived reference, `paseto-kit@0.2.1`, and `paseto-wasm@2.1.0`. Implementations that do not support both v3 and v4 public operations SHALL be excluded from the headline and MAY appear only in a separately labeled appendix.

#### Scenario: Headline table is generated

- **WHEN** the report is produced
- **THEN** every headline table identifies the three headline participants with their exact versions and labels panva as an archived reference

#### Scenario: V4-only implementation is proposed

- **WHEN** an implementation supports only one protocol version
- **THEN** it is excluded from the headline set and may appear only in an appendix that does not affect headline rankings

### Requirement: Independent operation coverage

The suite SHALL measure v4 public sign, v4 public verify, v3 public sign, v3 public verify, and key generation as separate result groups. Results SHALL NOT combine operations, protocol versions, or API tiers into a single score.

#### Scenario: Report groups results

- **WHEN** results are aggregated
- **THEN** each protocol version and operation has its own group and no cross-group aggregate is presented as a headline metric

#### Scenario: Key generation is reported

- **WHEN** the suite measures key generation
- **THEN** key generation is reported separately for v3 and v4 and is not folded into sign or verify timings

### Requirement: Equivalent work normalization

Each measured group SHALL use the same logical input, footer bytes, and claim set for every participant. The suite SHALL record the API tier measured and SHALL report stateful and stateless key handling as separate rows when an implementation offers both.

#### Scenario: Fixtures are shared

- **WHEN** two implementations are compared in the same group
- **THEN** they receive byte-identical message content, footer, and implicit assertion inputs for that group

#### Scenario: Stateful and stateless V3 signing

- **WHEN** an implementation exposes both a cached-key and a per-call key path
- **THEN** the report shows both tiers as distinct rows and does not present the faster tier as the only result

#### Scenario: Non-equivalent work is disclosed

- **WHEN** participants differ in key parsing, public-key derivation, or serialization work performed per call
- **THEN** the report documents that difference next to the affected rows

### Requirement: Canonical fixtures

The suite SHALL provide checked-in canonical fixtures containing fixed v3 and v4 keypairs, deterministic payloads, a fixed footer, and a fixed claim set. Claim ordering, date formatting, and footer bytes SHALL be identical across implementations.

#### Scenario: Fixture reuse

- **WHEN** a benchmark run starts
- **THEN** it loads fixtures from the repository and records their content hashes

#### Scenario: Fixture drift

- **WHEN** a fixture hash differs from the recorded hash
- **THEN** the run fails before measurement and reports the changed fixture

### Requirement: Correctness gate before timing

The suite SHALL complete a correctness and compatibility gate before collecting timing data. A gate failure SHALL abort the run with a non-zero exit code and SHALL NOT publish partial timing results.

#### Scenario: Gate passes

- **WHEN** all correctness checks pass
- **THEN** the suite records a gate-passed marker and starts measurement

#### Scenario: Gate fails

- **WHEN** any correctness check fails
- **THEN** the suite stops, records the failing check, exits non-zero, and emits no timing conclusions

### Requirement: Cross-implementation compatibility checks

The correctness gate SHALL verify each implementation can verify tokens produced by the others for v3 and v4, SHALL compare v4 token bytes across implementations where deterministic output is expected, and SHALL report any token that cannot be verified.

#### Scenario: V4 token byte equality

- **WHEN** implementations sign the same canonical v4 fixture with the same key
- **THEN** the gate compares the resulting token bytes and reports any difference

#### Scenario: V3 cross-verification

- **WHEN** an implementation produces a v3 token from the canonical fixture
- **THEN** every other headline implementation verifies it successfully

#### Scenario: Cross-verification fails

- **WHEN** a token fails verification in another implementation
- **THEN** the gate records both producer and verifier and aborts timing

### Requirement: Negative-path and capability checks

The correctness gate SHALL exercise tampered payloads, tampered footers, wrong keys, expired tokens, and invalid tokens. It SHALL also record a capability matrix describing which operations, versions, and API tiers each participant supports.

#### Scenario: Tampered token is rejected

- **WHEN** a payload, footer, or signature byte is modified
- **THEN** every participant that claims to verify that token type rejects it

#### Scenario: Capability matrix is published

- **WHEN** the report is generated
- **THEN** it includes a capability matrix covering versions, operations, key handling tiers, and serialization formats for each participant

### Requirement: Measurement coverage

The suite SHALL measure cold start, warm start, throughput, latency percentiles, memory, concurrency behavior, event-loop lag, and HTTP server request handling. It SHALL also capture performance profiles for sign and verify paths in each implementation.

#### Scenario: Cold and warm start

- **WHEN** start-up measurements run
- **THEN** cold start uses a fresh process per repetition and warm start reuses an initialized process, and both are reported separately

#### Scenario: Latency percentiles

- **WHEN** throughput and latency are reported
- **THEN** the report includes at least p50, p90, p95, p99, maximum, and throughput with confidence intervals

#### Scenario: Memory is reported

- **WHEN** memory measurements run
- **THEN** the report distinguishes baseline, peak, and post-run retained memory for each participant

#### Scenario: Server and concurrency evidence

- **WHEN** concurrency and server measurements run
- **THEN** results are grouped by concurrency level and reported separately from single-process microbenchmarks

### Requirement: Payload sweep limits

The suite SHALL sweep payload sizes and SHALL keep each generated token below the `paseto-wasm` 64 KiB token limit for headline comparisons. Sizes at or above that limit SHALL be reported as a functional limitation, not as a performance result.

#### Scenario: Payload sweep stays comparable

- **WHEN** the payload sweep runs
- **THEN** every headline participant receives a token below 64 KiB and the report states the largest comparable size

#### Scenario: Oversized payload

- **WHEN** a requested payload produces a token at or above 64 KiB for `paseto-wasm`
- **THEN** the suite records the limit and excludes that point from headline timing comparisons

### Requirement: Process isolation and randomization

Each measurement block SHALL run in an isolated process. The suite SHALL randomize participant order within interleaved blocks and SHALL use warmups with plateau detection before collecting samples.

#### Scenario: Isolated processes

- **WHEN** a measurement block executes
- **THEN** it runs in a fresh process that does not share heap or module state with another participant's block

#### Scenario: Order is randomized

- **WHEN** blocks are scheduled
- **THEN** participant order is randomized per block and the seed is recorded

#### Scenario: Warmup plateau is not reached

- **WHEN** warmup samples do not stabilize within the configured budget
- **THEN** the block is marked unstable and excluded from equivalence claims

### Requirement: Statistical reporting

The suite SHALL report confidence intervals, coefficient of variation, run-to-run drift, and an A/A noise floor per environment. It SHALL compute a minimum detectable effect and SHALL label differences within the noise floor as statistically tied.

#### Scenario: Confidence intervals

- **WHEN** a headline metric is reported
- **THEN** it includes an interval derived from hierarchical resampling over runs, blocks, and samples

#### Scenario: Difference within noise

- **WHEN** an observed difference is smaller than the environment's minimum detectable effect or the equivalence margin
- **THEN** the report labels the participants as statistically tied for that metric

#### Scenario: Multiple comparisons

- **WHEN** many participant pairs are tested
- **THEN** p-values are adjusted with Holm correction and both raw and adjusted values are available in the machine-readable output

### Requirement: Environment scoping

Each environment SHALL produce its own report and results. The suite SHALL NOT pool measurements across machines, CPU models, operating systems, or virtualized and native hosts.

#### Scenario: Multi-environment run

- **WHEN** results exist for more than one environment
- **THEN** the report presents separate per-environment sections and makes no combined cross-environment ranking

#### Scenario: Environment metadata

- **WHEN** a run starts
- **THEN** it records CPU model, core count, memory, kernel, OS image, virtualization, Node version, package manager, Rust toolchain, wasm toolchain, and relevant build flags

#### Scenario: Environment replicas

- **WHEN** an environment is measured across replicas
- **THEN** replicas are recorded as separate runs with dates and treated as a random effect in the analysis

### Requirement: Machine-readable results

The suite SHALL emit append-only JSON Lines records, a normalized JSON document, and a CSV export. Each record SHALL identify environment, run, block, participant, version, operation, API tier, payload size, sample count, and statistic.

#### Scenario: Results are written

- **WHEN** a measurement run completes
- **THEN** `results.jsonl`, `results.json`, and `results.csv` are written with a shared schema version

#### Scenario: Interrupted run

- **WHEN** a run is interrupted
- **THEN** completed blocks remain in `results.jsonl` and are marked as belonging to an incomplete run

### Requirement: Human-readable report

The suite SHALL generate Markdown tables and charts from the machine-readable results. Charts SHALL use non-truncated axes and SHALL state units, sample counts, and uncertainty.

#### Scenario: Report generation

- **WHEN** analysis completes
- **THEN** the report includes per-environment tables, charts, confidence intervals, and the capability matrix

#### Scenario: Chart axis integrity

- **WHEN** a chart is rendered
- **THEN** its value axis is not truncated and the chart caption states the unit and sample count

### Requirement: Neutrality and negative results

The suite SHALL apply the same fixture, warmup, statistics, and reporting rules to every participant. It SHALL report results unfavorable to `paseto-wasm` and SHALL include a threats-to-validity section describing remaining bias.

#### Scenario: Unfavorable result

- **WHEN** `paseto-wasm` is slower or less memory-efficient than a comparison participant
- **THEN** the report states that result with the same prominence as a favorable one

#### Scenario: Tuning applied only to one participant

- **WHEN** a participant receives configuration or build tuning not applied to the others
- **THEN** the report labels the comparison as non-equivalent and excludes it from headline rankings

#### Scenario: Threats to validity

- **WHEN** the report is published
- **THEN** it lists known limitations including environment scope, archived baseline status, API differences, and the 64 KiB token limit

### Requirement: Reproduction commands

The suite SHALL expose documented commands for correctness verification, v3 and v4 benchmarks, cold and warm runs, concurrency, server load, profiling, analysis, and report generation. A clean checkout SHALL be able to reproduce a run from those commands and pinned dependencies.

#### Scenario: Clean reproduction

- **WHEN** a user runs the documented install and verify commands in a clean checkout
- **THEN** correctness gating completes and the benchmark commands become available

#### Scenario: Pinned toolchain

- **WHEN** a run starts
- **THEN** dependency and toolchain versions are read from committed lockfiles and recorded in the run metadata

### Requirement: Experimental build configurations

The suite SHALL report `memory64` and `v3-fiat` builds only as locally built experimental configurations. These configurations SHALL be labeled as unpublished and SHALL NOT appear in headline comparisons.

#### Scenario: Experimental comparison

- **WHEN** a `memory64` or `v3-fiat` build is benchmarked
- **THEN** the result is labeled experimental and local-build and is excluded from headline rankings
