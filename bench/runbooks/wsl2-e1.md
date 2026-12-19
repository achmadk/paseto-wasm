# E1 WSL2 runbook (`e1-wsl-i5-1235u`)

E1 is the local WSL2 environment. It is not a GitHub-hosted job. It uses the same CLI, result schema, gate, and report rules as the CI environments; only the environment ID and replica IDs differ.

Target host: Intel i5-1235U class machine, WSL2 Linux guest, Node 26, pnpm 12. The exact machine is captured in `environment.json` for every run.

## 1. Preflight

Run inside the WSL2 Linux shell, not PowerShell:

```sh
uname -a
nproc
free -h
node --version
pnpm --version
rustc --version
wasm-pack --version
cat /proc/stat | head -1
```

Confirm:

- the repository is on the Linux filesystem (for example `~/PROJECTS/...`, not `/mnt/c/...`) to avoid cross-filesystem I/O noise;
- no other heavy workload is running;
- the machine is on AC power and thermal throttling is not active;
- `node --version` is >= 24 (the project develops on Node 26);
- `nproc` reports the logical CPUs captured by the environment document.

## 2. Install and build

```sh
cd ~/PROJECTS/OPEN_SOURCES/paseto-wasm
pnpm install --frozen-lockfile
pnpm run build:wasm
pnpm run test:wasm:node
```

The build is required for a local smoke run. Official E1 headline runs install the published `paseto-wasm@2.1.0` artifact instead and do not use `pkg/`.

## 3. Local smoke (no published artifact required)

```sh
pnpm run verify -- \
  --local \
  --environment-id e1-wsl-i5-1235u \
  --replica-id smoke-$(date -u +%Y%m%d) \
  --output-dir bench/results/e1-wsl-i5-1235u/smoke

pnpm run bench -- \
  --local \
  --environment-id e1-wsl-i5-1235u \
  --replica-id smoke-$(date -u +%Y%m%d) \
  --protocol v3 \
  --operation sign \
  --payload-sizes 0,64 \
  --repetitions 1 \
  --output-dir bench/results/e1-wsl-i5-1235u/smoke

pnpm run report -- --output-dir bench/results/e1-wsl-i5-1235u/smoke
```

The output is labeled `source: local-build` and is not a headline result. Use it to confirm the host, gate, scheduler, and report before an official night.

## 4. Official E1 replica

Pick a replica ID that records the UTC date and sequence, for example `e1-20261208-a`. Run one replica per day, three days total.

```sh
export E1_REPLICA="e1-$(date -u +%Y%m%d)-a"
export E1_DIR="bench/results/e1-wsl-i5-1235u/$E1_REPLICA"

pnpm run verify -- \
  --environment-id e1-wsl-i5-1235u \
  --replica-id "$E1_REPLICA" \
  --output-dir "$E1_DIR"

pnpm run bench -- \
  --environment-id e1-wsl-i5-1235u \
  --replica-id "$E1_REPLICA" \
  --protocol both \
  --operation all \
  --payload-sizes 0,64,256,1024,4096,16384,32768,45056 \
  --repetitions 3 \
  --measure all \
  --output-dir "$E1_DIR"

pnpm run profile -- \
  --environment-id e1-wsl-i5-1235u \
  --replica-id "$E1_REPLICA" \
  --output-dir "$E1_DIR"
```

A headline run requires `paseto-wasm@2.1.0` to resolve from the registry. Do not add `--local` to an official replica.

## 5. Verify the recording

```sh
node -e "
const fs = require('node:fs');
const env = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
console.log({
  environmentId: env.environmentId,
  replicaId: env.replicaId,
  cpu: env.cpuModel,
  virtualization: env.virtualization,
  cpuStealTicks: env.cpuStealTicks,
  cores: env.cores,
  node: env.node.version,
  flags: env.node.flags,
  commit: env.repository.commit,
  dirty: env.repository.dirty,
});
" "$E1_DIR/environment.json"
```

Confirm:

- `environmentId` is exactly `e1-wsl-i5-1235u`;
- `replicaId` is distinct for every day;
- `virtualization` identifies the WSL2 guest (or records the detected value rather than guessing);
- `cpuStealTicks` is present (0 is valid on an idle host);
- `repository.dirty` is `false` for a headline run;
- `node.flags` contains the flags actually used (for example `--expose-gc` if memory runs used it).

Check completeness and the gate:

```sh
node -e "
const fs = require('node:fs');
const meta = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const gate = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
console.log(meta.complete, meta.completed, meta.scheduled, meta.failed);
console.log(gate.passed, gate.summary);
" "$E1_DIR/run-metadata.json" "$E1_DIR/gate-report.json"

wc -l "$E1_DIR/results.jsonl"
```

A complete replica has `complete: true`, `failed: 0`, a passing gate, and `results.jsonl` rows matching `run-metadata.json`.

## 6. Publish the replica

Keep the raw directory together:

```sh
tar -czf "e1-wsl-i5-1235u-${E1_REPLICA}.tar.gz" -C "$(dirname "$E1_DIR")" "$(basename "$E1_DIR")"
```

The archive contains `results.jsonl`, `results.json`, `results.csv`, `analysis.json`, `report.md`, `schedule.json`, `environment.json`, `provenance.json`, `run-metadata.json`, `gate-report.json`, `gate-report.md`, `run.log`, `charts/`, and `profiles/` when profiles were captured.

## 7. Final report

After three replicas exist:

```sh
pnpm run report -- --output-dir bench/results
```

The report renders one `## Environment: \`e1-wsl-i5-1235u\`` section covering the replicas. It never pools E1 with E2/E3/E4 and never ranks across environments. Each section includes the gate, capability matrix, A/A noise floor, MDE, tables, charts, comparisons, diagnostics, negative results, and profile links.

## Troubleshooting

- `paseto-wasm@2.1.0 is not available from the registry` — the release gate is doing its job. Use `--local` only for a non-headline smoke, or wait for the publish.
- Gate exit code `2` — open `gate-report.md`; no timing records are written. Fix the environment or artifact before rerunning.
- High A/A noise or an unstable block — close other workloads, rerun the replica; do not hand-edit results.
- `taskset` unavailable — server runs are recorded as unpinned; this is labeled in `notes` and the server record, not hidden.
- Cross-filesystem paths — move the checkout to the Linux filesystem and rerun; do not mix `/mnt/c` and `~` results in one replica.
