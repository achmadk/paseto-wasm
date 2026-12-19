import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { runSchedule } from '../src/runner/orchestrator.mjs'

const BENCH_ROOT = resolve(import.meta.dirname, '..')
const ADAPTER_MODULE = join(BENCH_ROOT, 'test', 'fake-runner-adapter.mjs')
const WORKER_PATH = join(BENCH_ROOT, 'src', 'worker.mjs')

function entry(overrides = {}) {
  const index = overrides.scheduleIndex ?? 0
  const participant = overrides.participant ?? 'alpha'
  return {
    blockGroupId: 'group',
    blockId: `group:${participant}:${index}`,
    scheduleIndex: index,
    participant,
    protocol: 'v4',
    operation: 'sign',
    measure: 'latency',
    mode: 'warm',
    payloadId: '0',
    keyTier: 'default',
    concurrency: 1,
    repetition: 0,
    seed: 1,
    tier: 'T2',
    adapterModule: ADAPTER_MODULE,
    adapterOptions: { id: participant },
    ...overrides,
  }
}

async function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-runner-'))
  try {
    return await fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

async function run(entries, dir, options = {}) {
  return runSchedule({
    schedule: entries,
    outputDir: dir,
    runId: 'run-test',
    environmentId: 'test-env',
    replicaId: 'r1',
    workerPath: WORKER_PATH,
    timeoutMs: options.timeoutMs ?? 120_000,
  })
}

test('a two-participant smoke run writes exactly two isolated records', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({ participant: 'alpha', scheduleIndex: 0 }),
      entry({ participant: 'beta', scheduleIndex: 1 }),
    ], dir)
    assert.equal(result.records.length, 2)
    assert.equal(result.failures.length, 0)
    const lines = readFileSync(join(dir, 'results.jsonl'), 'utf8').trim().split('\n')
    assert.equal(lines.length, 2)
    assert.deepEqual(new Set(result.records.map((record) => record.participant)), new Set(['alpha', 'beta']))
    assert.ok(result.records.every((record) => record.source === 'local-build'))
  })
})

test('a killed worker leaves no partial record and is reported as a failure', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({ adapterOptions: { id: 'alpha', hang: true } }),
    ], dir, { timeoutMs: 500 })
    assert.equal(result.records.length, 0)
    assert.equal(result.failures.length, 1)
    assert.match(result.failures[0].error, /timed out/)
    assert.equal(existsSync(join(dir, 'results.jsonl')), false)
  })
})

test('a rising synthetic adapter is marked unstable', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({ adapterOptions: { id: 'alpha', delayUs: 500, rising: true } }),
    ], dir)
    assert.equal(result.records.length, 1)
    assert.equal(result.records[0].unstable, true)
    assert.equal(result.records[0].status, 'unstable')
    assert.equal(result.records[0].warmup.reachedPlateau, false)
  })
})

test('cold and warm runs produce distinct records with cold-start phases', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({ mode: 'cold', scheduleIndex: 0, adapterOptions: { id: 'alpha', delayUs: 20 } }),
      entry({ mode: 'warm', scheduleIndex: 1, adapterOptions: { id: 'alpha', delayUs: 20 } }),
    ], dir)
    assert.equal(result.records.length, 2)
    const cold = result.records.find((record) => record.mode === 'cold')
    const warm = result.records.find((record) => record.mode === 'warm')
    assert.ok(cold.coldStart)
    assert.ok(cold.coldStart.processSpawnMs >= 0)
    assert.ok(cold.coldStart.moduleLoadMs >= 0)
    assert.ok(cold.coldStart.firstOperationMs > 0)
    assert.equal(warm.coldStart, null)
    assert.notDeepEqual(cold.blockId, warm.blockId)
  })
})

test('memory measurement reports baseline, peak, and retained RSS and reaches GC-visible allocation', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({ measure: 'memory', operation: 'sign', adapterOptions: { id: 'alpha', delayUs: 20, allocate: true } }),
    ], dir)
    assert.equal(result.records.length, 1)
    const record = result.records[0]
    assert.ok(record.memory)
    assert.ok(record.memory.baselineRss > 0)
    assert.ok(record.memory.peakRss >= record.memory.baselineRss)
    assert.ok(record.memory.retainedRss > record.memory.baselineRss)
  })
})

test('async and synchronous adapters get correct concurrency semantics', async () => {
  await withDir(async (dir) => {
    const result = await run([
      entry({
        measure: 'concurrency',
        concurrency: 4,
        scheduleIndex: 0,
        participant: 'async',
        adapterOptions: { id: 'async', delayUs: 20 },
      }),
      entry({
        measure: 'concurrency',
        concurrency: 4,
        scheduleIndex: 1,
        participant: 'sync',
        adapterOptions: { id: 'sync', delayUs: 20, sync: true },
      }),
    ], dir)
    assert.equal(result.records.length, 2)
    const asyncRecord = result.records.find((record) => record.participant === 'async')
    const syncRecord = result.records.find((record) => record.participant === 'sync')
    assert.equal(asyncRecord.concurrencyMode, 'parallel')
    assert.equal(syncRecord.concurrencyMode, 'sequential-only')
    assert.ok(asyncRecord.eventLoopLag)
    assert.ok(syncRecord.eventLoopLag)
    assert.equal(syncRecord.notes.some((note) => note.includes('sequential-only')), true)
  })
})
