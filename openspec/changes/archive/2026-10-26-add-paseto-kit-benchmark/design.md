# Design

## Context

See `proposal.md` — Why. The change spans two independent benchmark surfaces with different runners and different existing comparison models:

- `benchmark.mjs` (mitata, Node) already mixes sync and async implementations: `panva/paseto` is async/WebCrypto, `paseto-wasm` is sync/WASM. It has v3/v4 public and key-generation groups, plus persistent-signer and fiat-backend variants for v3.
- `examples/benchmark` (tinybench, browser worker) currently assumes exactly two participants and renders one wasm-vs-ts speedup badge.
- `paseto-kit` exposes a synchronous, pure-JS API: v4 at the top level and v3 under the `v3` namespace. Keys are typed objects, not raw hex or PASERK strings.

The browser example also does not declare `paseto-ts`; it resolves through the root `node_modules`. That is pre-existing behavior and is not part of this change.

## Goals / Non-Goals

**Goals:**

- Add a maintained pure-JS baseline to both benchmark surfaces without disturbing existing rows or measurements.
- Keep the comparison fair: same payload, same footer, keys and tokens created outside the measured loop.
- Make the browser presentation honest for three participants while keeping `paseto-wasm` as the reference.

**Non-Goals:**

- Local encrypt/decrypt benchmarks, v5/v6 comparisons, or cross-surface (Node vs browser) comparisons.
- Changing benchmark settings (`iterations`, `time`, warmup) or the existing v3 persistent/fiat variants.
- Fixing the example's undeclared `paseto-ts`, moving existing benchmark tools to `devDependencies`, or refreshing `package-lock.json`.
- Changing any WASM export, protocol behavior, or published package contents.

## Decisions

### 1. Use the native v4 API and the `v3` namespace directly

| Operation | `paseto-kit` call |
|---|---|
| v4 key generation | `generateKeyPair()` |
| v4 sign | `sign(secretKey, payload, { footer })` |
| v4 verify | `verify(publicKey, token)` |
| v3 key generation | `v3.generateKeyPair()` |
| v3 sign | `v3.sign(secretKey, payload, { footer })` |
| v3 verify | `v3.verify(publicKey, token)` |

The API is synchronous, so calls are not wrapped in `async`. Verify calls omit `validate`, matching the existing plain cryptographic verification; the benchmark payload has no time-based claims. Signing uses the existing footer bytes (`test`), and verify does not pass a footer because it is already authenticated inside the token.

Keys and verify tokens are created once at module setup, matching the existing panva and wasm pattern. This keeps key parsing, public-key derivation, and token creation out of the measured loop.

**Alternative considered:** importing `generateV3KeyPair` and aliasing it. Rejected because the `v3` namespace mirrors the library's documented API and keeps v3-specific calls visually grouped.

### 2. Add `paseto-kit` rows between panva and wasm

Rows are ordered as archived baseline → maintained JS baseline → wasm subject, so the existing comparison remains readable:

```
V4 sign/verify:   panva/paseto | paseto-kit V4 (noble) | paseto-wasm
V3 sign/verify:   panva/paseto | paseto-kit V3 (noble) | paseto-wasm stateless
                                                       | paseto-wasm persistent
                                                       | paseto-wasm fiat
Key generation:   panva V4 | paseto-kit V4 | paseto-wasm V4
                  panva V3 | paseto-kit V3 | paseto-wasm V3
```

Labels say `noble` so readers know the new baseline is pure JS rather than a native/WebCrypto path. The existing `panva/paseto` label is left unchanged to preserve comparability with prior runs.

**Alternative considered:** replacing panva rather than adding to it. Rejected because it removes the historical baseline and makes old and new results harder to relate.

### 3. Declare `paseto-kit` in both packages as a dev dependency

`paseto-kit@^0.2.1` goes into the root `devDependencies` and `examples/benchmark`'s `devDependencies`. The root copy serves `benchmark.mjs`; the example copy avoids relying on pnpm workspace hoisting. The benchmark tools already in root `dependencies` are not moved in this change.

The version range is `^0.2.1`, with `pnpm-lock.yaml` pinning the exact resolved version. `package-lock.json` is left untouched because it is already stale (`paseto ^3.1.4` while `package.json` declares `^4.0.1`) and is not the authoritative lockfile for this pnpm workspace.

**Alternative considered:** following the existing pattern and putting it in `dependencies`. Rejected because the dependency is benchmark-only, pre-1.0, and unaudited; there is no reason to make consumers install it. Correcting the other benchmark dependencies is deferred.

### 4. Map browser results by name, not array index

The worker currently reads `v4SignTasks[0]` and `[1]`, which silently breaks if task order changes. The change adds a small helper that converts a tinybench task result into the existing `BenchmarkResult` shape and looks tasks up by name. Names remain stable and already contain `V4 Sign` / `V4 Verify`, which the group filter uses.

Benchmark settings stay at 100 warmup iterations, 100 benchmark iterations, and 5000 ms. Adding a third task per group increases total runtime by roughly 50%; that is acceptable for a manual demo and avoids invalidating comparisons with earlier runs.

### 5. Browser ranking is pairwise against `paseto-wasm`

`paseto-wasm` is rendered first as the reference. Each other card gets its own badge relative to wasm:

```
WASM faster:   ratio = wasm.opsPerSec / other.opsPerSec
               "WASM {ratio}x faster than {label}"
Other faster:  ratio = other.opsPerSec / wasm.opsPerSec
               "{label} {ratio}x faster than WASM"
Tie:           "tied with WASM"
```

The overall fastest card keeps the existing green `.winner` highlight; the group-level `.comparison` footer and its single badge are removed. Pairwise badges render only when both the wasm item and the competitor item exist, so a missing result degrades gracefully.

The result tag union gains `'kit'`, `.tag.kit` gets a distinct color, and the page subtitle lists all three implementations. `paseto-wasm` is identified by position and badge wording rather than an extra "baseline" pill, keeping the card markup close to today's.

**Alternatives considered:** a single fastest-vs-runner-up badge (loses per-library context and changes the page's wasm-centric framing) and no badge at all (loses the headline comparison). Pairwise matches the page's purpose.

## Risks / Trade-offs

- [Risk] `paseto-kit` is 0.x and performance may shift between minor releases → Mitigation: `pnpm-lock.yaml` pins the resolved version; the range stays within `0.2.x`.
- [Risk] The package is pre-1.0 and not independently audited → Mitigation: benchmark-only dev dependency; never imported by `src/`, `pkg/`, or published entry points.
- [Risk] Sync pure-JS vs async WebCrypto vs WASM is not a like-for-like runtime comparison → Mitigation: labels identify the implementation; the benchmark already mixed sync and async before this change; results are not compared across surfaces.
- [Risk] Browser bundle fails on `@noble/*` or WebCrypto assumptions → Mitigation: the example build and a manual browser run are part of verification; the library documents browser/edge support.
- [Risk] Three-way UI logic regresses the two-way case or crashes when a result is missing → Mitigation: name-based lookup and conditional pairwise rendering; manual check with all three results.
- [Risk] Benchmark noise makes small differences look meaningful → Mitigation: keep existing iterations/warmup and report the existing margin; do not add assertions on timing.

## Migration Plan

Additive and benchmark-only:

1. Add the dependency to both packages and update `pnpm-lock.yaml`.
2. Extend the Node benchmark and the browser worker.
3. Update the browser result model and presentation.
4. Run the Node benchmark to completion and build the example.
5. Roll back by reverting the benchmark files and removing the dependency; no runtime or published artifact changes are involved.
