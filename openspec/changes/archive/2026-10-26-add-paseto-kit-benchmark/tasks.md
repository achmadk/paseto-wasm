# Tasks

## 1. Dependency setup

- [x] 1.1 Add `paseto-kit@^0.2.1` to root `devDependencies` and `examples/benchmark` `devDependencies`, run `pnpm install`, and verify `pnpm-lock.yaml` lists `paseto-kit` under both the `.` and `examples/benchmark` importers while `package-lock.json` is unchanged.
- [x] 1.2 Verify the package resolves from both contexts with `node --input-type=module -e "import('paseto-kit').then(m => console.log(m.VERSION))"` in the repo root and in `examples/benchmark`.

## 2. Node benchmark (`benchmark.mjs`)

- [x] 2.1 Import `paseto-kit`, create v4 keys and a v4 verify token once outside the benchmark loops, add `paseto-kit V4 (noble)` rows to the V4 public sign and verify groups, and verify `node benchmark.mjs` runs to completion with the new rows present.
- [x] 2.2 Create v3 keys and a v3 verify token once outside the loops using the `v3` namespace, add `paseto-kit V3 (noble)` rows to the V3 public sign and verify groups, and verify `node benchmark.mjs` shows the new rows alongside the existing stateless, persistent, and fiat wasm rows.
- [x] 2.3 Add `paseto-kit` V4 and V3 rows to the key-generation group, verify `node benchmark.mjs` shows them, and confirm the existing panva and wasm rows and labels are unchanged.

## 3. Browser worker (`examples/benchmark/src/workers/benchmark.worker.ts`)

- [x] 3.1 Import `paseto-kit`, generate v4 keys and a verify token once in the worker, and add `paseto-kit V4 Sign` and `paseto-kit V4 Verify` tasks to the existing `Bench` instances; verify `pnpm --filter benchmark build` passes.
- [x] 3.2 Replace the index-based result reads (`[0]`, `[1]`) with a name-based lookup helper that emits the existing result shape plus `tag: 'kit'`; verify the build passes and all three sign/verify results are emitted.

## 4. Browser presentation

- [x] 4.1 Update `BenchmarkResult` to allow the `kit` tag, render `paseto-wasm` first as the reference, and replace the single group-level speedup badge with per-competitor pairwise badges against wasm (including the tie case); verify `pnpm --filter benchmark build` passes.
- [x] 4.2 Add `.tag.kit` styling and update the page subtitle to list all three implementations; verify the build passes and the rendered page shows three cards with distinct tags.
- [x] 4.3 Render pairwise badges only when both the wasm and competitor results exist, and keep the overall fastest card highlighted; verify a missing-result path does not throw and the fastest card is correct in a manual browser run.

## 5. Integration verification

- [x] 5.1 Run `node benchmark.mjs` to completion and confirm every affected group contains the `paseto-kit` row with no runtime errors.
- [x] 5.2 Run `pnpm --filter benchmark build` and a manual browser smoke test (`pnpm --filter benchmark dev`, click Run Benchmark) confirming three cards per group, wasm first, pairwise badges, and no console errors; if no browser is available, record the limitation and rely on the build.
- [x] 5.3 Confirm the diff is limited to the planned benchmark and package files, with `src/`, `pkg/`, `Cargo.toml`, and `package-lock.json` untouched.

## Workflow follow-up

- Archive the change after the project's review requirements are satisfied.
- Verify the archived change and update any benchmark notes if the recorded results are kept outside the repo.
