#!/usr/bin/env node
// Isolated measurement worker. Exactly one adapter is loaded per process. The
// record is written to a temporary file and renamed, so a killed worker leaves
// no partial record.
import { readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { performance } from 'node:perf_hooks'
import { createAdapter } from '../adapters/index.mjs'
import { createLocalLoader, createPackageLoader } from './loader.mjs'
import { validateFixtures, DEFAULT_FIXTURE_ROOT } from './fixtures.mjs'
import { prepareOperation } from './measure/operations.mjs'
import {
  measureCold,
  measureConcurrency,
  measureLatency,
  measureMemory,
  measureThroughput,
  runWarmup,
} from './measure/timing.mjs'

const BENCH_ROOT = resolve(import.meta.dirname, '..')
const REPO_ROOT = resolve(BENCH_ROOT, '..')

function readSpec() {
  const input = readFileSync(0, 'utf8').trim()
  if (!input) throw new Error('worker received no spec on stdin')
  return JSON.parse(input)
}

function loaderFor(spec) {
  if (spec.loader?.kind === 'local') return createLocalLoader(REPO_ROOT)
  if (spec.loader?.kind === 'published') return createPackageLoader(spec.loader.installRoot)
  return createPackageLoader(BENCH_ROOT)
}

async function loadAdapter(spec) {
  if (spec.adapterModule) {
    const module = await import(pathToFileURL(spec.adapterModule).href)
    return module.createAdapter(spec.adapterOptions ?? {})
  }
  const load = loaderFor(spec)
  return createAdapter(spec.participant, { load, localBuild: spec.loader?.kind === 'local' })
}

function baseRecord(spec, adapter, extra) {
  return {
    schemaVersion: 1,
    runId: spec.runId,
    environmentId: spec.environmentId,
    replicaId: spec.replicaId,
    dateUtc: new Date().toISOString().slice(0, 10),
    blockId: spec.blockId,
    participant: adapter.id,
    packageName: adapter.packageName,
    packageVersion: adapter.packageVersion,
    integrity: spec.integrity ?? null,
    protocol: spec.protocol,
    operation: spec.operation,
    tier: spec.tier,
    keyTier: spec.keyTier,
    concurrency: spec.concurrency ?? 1,
    concurrencyMode: 'parallel',
    payloadBytes: spec.payloadBytes ?? null,
    payloadLabel: spec.payloadLabel ?? null,
    mode: spec.mode,
    measure: spec.measure,
    warmup: { reachedPlateau: true, windows: [], unstable: false },
    unstable: false,
    nodeFlags: [...process.execArgv],
    sampleCount: 0,
    batchSize: 1,
    unit: 'us/op',
    statistics: { median: 0, mean: 0, p50: 0, p90: 0, p95: 0, p99: 0, max: 0, cv: 0 },
    memory: null,
    eventLoopLag: null,
    coldStart: null,
    server: null,
    seed: spec.seed,
    scheduleIndex: spec.scheduleIndex,
    status: 'complete',
    experimental: Boolean(spec.experimental),
    source: spec.loader?.kind === 'local' ? 'local-build' : 'registry',
    notes: [],
    ...extra,
  }
}

function attachMemory(record, adapter) {
  if (record.memory) {
    record.memory.wasmBytes = typeof adapter.wasmMemoryBytes === 'function'
      ? adapter.wasmMemoryBytes()
      : null
  }
  return record
}

async function main() {
  const spec = readSpec()
  const fixtures = validateFixtures(spec.fixtureRoot ?? DEFAULT_FIXTURE_ROOT)
  const payload = spec.payloadId === null || spec.payloadId === undefined
    ? null
    : fixtures.payloads.sizes.find((entry) => entry.id === String(spec.payloadId))
  const payloadBytes = payload ? Buffer.byteLength(fixtures.messages.get(payload.id), 'utf8') : null

  const loadStart = performance.now()
  const adapter = await loadAdapter(spec)
  const moduleLoadMs = performance.now() - loadStart

  const prepareStart = performance.now()
  const operation = await prepareOperation(spec, adapter, fixtures)
  const adapterInitMs = performance.now() - prepareStart

  if (spec.mode === 'cold') {
    const cold = await measureCold(operation.run)
    const totalMs = moduleLoadMs + adapterInitMs + cold.coldOperationMs
    const record = baseRecord(spec, adapter, {
      payloadBytes,
      samples: cold.samples,
      batchSize: 1,
      sampleCount: cold.samples.length,
      statistics: cold.statistics,
      unit: cold.unit,
      coldStart: {
        processSpawnMs: spec.processSpawnMs ?? null,
        moduleLoadMs,
        adapterInitMs,
        firstOperationMs: cold.firstOperationMs,
        totalMs,
      },
    })
    return record
  }

  const warmup = await runWarmup(operation.run)
  const unstable = warmup.unstable
  let measured
  if (spec.measure === 'memory') {
    measured = await measureMemory(operation.run)
    measured.memory.wasmBytes = typeof adapter.wasmMemoryBytes === 'function' ? adapter.wasmMemoryBytes() : null
  } else if (spec.measure === 'concurrency') {
    measured = await measureConcurrency(operation.run, {
      level: spec.concurrency ?? 1,
      sync: adapter.capabilities().sync,
    })
  } else if (spec.measure === 'throughput') {
    measured = await measureThroughput(operation.run)
  } else {
    measured = await measureLatency(operation.run)
  }

  const record = baseRecord(spec, adapter, {
    payloadBytes,
    batchSize: measured.batchSize,
    unit: measured.unit,
    samples: measured.samples,
    batchMeans: measured.batchMeans,
    sampleCount: measured.samples.length,
    statistics: measured.statistics,
    memory: measured.memory ?? null,
    eventLoopLag: measured.eventLoopLag ?? null,
    concurrencyMode: measured.concurrencyMode ?? 'parallel',
    warmup,
    unstable,
    status: unstable ? 'unstable' : 'complete',
  })
  if (measured.concurrencyMode === 'sequential-only') {
    record.notes.push('synchronous adapter; concurrency levels are sequential-only and do not claim parallelism')
    record.concurrencyMode = 'sequential-only'
  }
  return attachMemory(record, adapter)
}

main()
  .then((record) => {
    const target = process.env.PASETO_BENCH_RECORD
    if (!target) {
      process.stdout.write(`${JSON.stringify(record)}\n`)
      return
    }
    const temporary = `${target}.tmp-${process.pid}`
    writeFileSync(temporary, `${JSON.stringify(record)}\n`)
    renameSync(temporary, target)
  })
  .catch((error) => {
    console.error(error?.stack || String(error))
    process.exitCode = 1
  })
