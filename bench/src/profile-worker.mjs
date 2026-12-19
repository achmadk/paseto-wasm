#!/usr/bin/env node
// Profiling workload. Run under `node --cpu-prof`; performs warmup and then
// repeated sign or verify calls for a bounded duration. Profiles are diagnostic
// and never feed rankings.
import { performance } from 'node:perf_hooks'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createAdapter } from '../adapters/index.mjs'
import { createLocalLoader, createPackageLoader } from './loader.mjs'
import { validateFixtures, DEFAULT_FIXTURE_ROOT } from './fixtures.mjs'
import { prepareOperation } from './measure/operations.mjs'

const BENCH_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function loaderFor(spec) {
  if (spec.loader?.kind === 'local') return createLocalLoader(spec.repoRoot ?? BENCH_ROOT)
  return createPackageLoader(spec.loader?.installRoot ?? spec.repoRoot ?? BENCH_ROOT)
}

async function main() {
  const spec = JSON.parse(process.env.PASETO_BENCH_PROFILE_SPEC ?? '{}')
  const fixtures = validateFixtures(spec.fixtureRoot ?? DEFAULT_FIXTURE_ROOT)
  const adapter = await createAdapter(spec.participant, {
    load: loaderFor(spec),
    localBuild: spec.loader?.kind === 'local',
  })
  const operation = await prepareOperation(spec, adapter, fixtures)

  for (let index = 0; index < 20; index += 1) await operation.run()
  const durationMs = spec.durationMs ?? 1500
  const started = performance.now()
  let calls = 0
  while (performance.now() - started < durationMs) {
    await operation.run()
    calls += 1
  }
  process.stdout.write(`${JSON.stringify({ calls, durationMs: performance.now() - started })}\n`)
}

main().catch((error) => {
  console.error(error?.stack || String(error))
  process.exitCode = 1
})
