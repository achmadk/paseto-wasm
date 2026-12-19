// Orchestrator: one isolated worker process per scheduled block. A record is
// appended to results.jsonl only after the worker exits successfully and its
// record validates against the shared schema.
import { spawn } from 'node:child_process'
import { mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { appendJsonLine, writeJsonAtomic } from '../util/fs.mjs'
import { validateResultRecord } from '../schema.mjs'

export class WorkerError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'WorkerError'
    this.details = details
  }
}

function runWorker({ workerPath, spec, env, nodeFlags, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...nodeFlags, workerPath], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...env },
    })
    let stderr = ''
    let stdout = ''
    const timer = timeoutMs
      ? setTimeout(() => {
          child.kill('SIGKILL')
          reject(new WorkerError(`worker timed out after ${timeoutMs}ms`, { spec }))
        }, timeoutMs)
      : null
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', (error) => {
      if (timer) clearTimeout(timer)
      reject(new WorkerError(`worker failed to start: ${error.message}`, { spec }))
    })
    child.on('exit', (code, signal) => {
      if (timer) clearTimeout(timer)
      if (code !== 0) {
        reject(new WorkerError(`worker exited with ${signal ?? code}: ${stderr.trim() || stdout.trim()}`, { spec }))
        return
      }
      resolve({ stdout, stderr })
    })
    child.stdin.end(JSON.stringify(spec))
  })
}

function safeName(blockId) {
  return blockId.replaceAll(/[^a-zA-Z0-9._-]/g, '_')
}

export async function runSchedule({
  schedule,
  outputDir,
  runId,
  environmentId,
  replicaId,
  fixtureRoot,
  workerPath,
  loaders = {},
  recordPathFor = (entry) => null,
  nodeFlagsFor = () => [],
  timeoutMs = 300_000,
  onRecord = () => {},
  log = () => {},
}) {
  const workDir = join(outputDir, '.work')
  mkdirSync(workDir, { recursive: true })
  const records = []
  const failures = []
  const resultsPath = join(outputDir, 'results.jsonl')

  for (const entry of schedule) {
    const recordFile = recordPathFor(entry) ?? join(workDir, `${String(entry.scheduleIndex).padStart(5, '0')}-${safeName(entry.blockId)}.json`)
    const loader = entry.loader ?? loaders[entry.participant] ?? { kind: 'local' }
    const spec = {
      ...entry,
      runId,
      environmentId,
      replicaId,
      fixtureRoot,
      loader,
      adapterModule: entry.adapterModule,
      adapterOptions: entry.adapterOptions,
      integrity: entry.integrity ?? null,
      experimental: Boolean(entry.experimental),
    }
    const spawnStart = Date.now()
    try {
      await runWorker({
        workerPath,
        spec,
        env: {
          PASETO_BENCH_RECORD: recordFile,
        },
        nodeFlags: nodeFlagsFor(entry),
        timeoutMs,
      })
      const record = validateResultRecord(JSON.parse(readFileSync(recordFile, 'utf8')))
      if (entry.mode === 'cold' && record.coldStart) {
        record.coldStart.processSpawnMs = Date.now() - spawnStart
      }
      appendJsonLine(resultsPath, record)
      records.push(record)
      onRecord(record)
      log(`recorded ${record.blockId} (${record.sampleCount} samples)`)
    } catch (error) {
      failures.push({ blockId: entry.blockId, error: error.message })
      log(`failed ${entry.blockId}: ${error.message}`)
    } finally {
      rmSync(recordFile, { force: true })
      rmSync(`${recordFile}.tmp-${process.pid}`, { force: true })
    }
  }

  const metadata = {
    schemaVersion: 1,
    runId,
    environmentId,
    replicaId,
    complete: failures.length === 0,
    scheduled: schedule.length,
    completed: records.length,
    failures,
    completedAt: new Date().toISOString(),
  }
  writeJsonAtomic(join(outputDir, 'run-metadata.json'), metadata)
  return { records, failures, metadata, resultsPath }
}
