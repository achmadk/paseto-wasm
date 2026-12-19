// T3 HTTP server measurements. Each participant gets an isolated adapter server
// and a separate load-generator process. Server results never merge with T2
// microbenchmarks.
import { spawn } from 'node:child_process'
import { cpus } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { execa } from 'execa'
import { adapterDefinition } from '../../adapters/index.mjs'
import { validateFixtures } from '../fixtures.mjs'
import { appendJsonLine } from '../util/fs.mjs'
import { validateResultRecord } from '../schema.mjs'

const SERVER_DIR = dirname(fileURLToPath(import.meta.url))
const SERVER_PATH = join(SERVER_DIR, 'adapter-server.mjs')
const LOAD_PATH = join(SERVER_DIR, 'load.mjs')
const REPO_ROOT = resolve(SERVER_DIR, '..', '..', '..')

function safeName(value) {
  return value.replaceAll(/[^a-zA-Z0-9._-]/g, '_')
}

async function tasksetAvailable() {
  if (process.platform !== 'linux') return false
  try {
    const result = await execa('taskset', ['--version'], { reject: false, timeout: 5000 })
    return result.exitCode === 0
  } catch {
    return false
  }
}

function waitForReady(child, timeoutMs = 20_000) {
  return new Promise((resolveReady, reject) => {
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`adapter server did not become ready: ${stderr.trim() || stdout.trim()}`))
    }, timeoutMs)
    child.stdout.on('data', (chunk) => {
      stdout += chunk
      for (const line of stdout.split('\n')) {
        if (!line.trim()) continue
        try {
          const parsed = JSON.parse(line)
          if (parsed.ready) {
            clearTimeout(timer)
            resolveReady(parsed)
            return
          }
        } catch {
          // Wait for the framed ready line.
        }
      }
    })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('exit', (code) => {
      clearTimeout(timer)
      reject(new Error(`adapter server exited with ${code}: ${stderr.trim()}`))
    })
  })
}

function runLoad({ url, entry, duration, connections, pinnedCpu }) {
  return new Promise((resolveLoad, reject) => {
    const spec = {
      url,
      operation: entry.operation,
      protocol: entry.protocol,
      payloadId: entry.payloadId,
      tier: entry.keyTier,
      duration,
      connections,
    }
    const command = pinnedCpu === null ? process.execPath : 'taskset'
    const args = pinnedCpu === null
      ? [LOAD_PATH]
      : ['-c', String(pinnedCpu), process.execPath, LOAD_PATH]
    const child = spawn(command, args, {
      env: { ...process.env, PASETO_BENCH_LOAD_SPEC: JSON.stringify(spec) },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', reject)
    child.on('exit', (code) => {
      if (code !== 0) {
        reject(new Error(`load generator exited with ${code}: ${stderr.trim() || stdout.trim()}`))
        return
      }
      try {
        resolveLoad(JSON.parse(stdout.trim().split('\n').at(-1)))
      } catch (error) {
        reject(new Error(`could not parse load generator output: ${error.message}: ${stdout.trim()}`))
      }
    })
  })
}

function serverRecord({ entry, loadResult, fixtures, pinned, source, experimental }) {
  const payload = fixtures.payloads.sizes.find((candidate) => candidate.id === String(entry.payloadId))
  const message = fixtures.messages.get(String(entry.payloadId))
  const definition = adapterDefinition(entry.participant)
  return {
    schemaVersion: 1,
    runId: entry.runId,
    environmentId: entry.environmentId,
    replicaId: entry.replicaId,
    dateUtc: new Date().toISOString().slice(0, 10),
    blockId: entry.blockId,
    participant: entry.participant,
    packageName: definition.packageName,
    packageVersion: definition.version,
    integrity: entry.integrity ?? null,
    protocol: entry.protocol,
    operation: entry.operation,
    tier: 'T3',
    keyTier: entry.keyTier,
    concurrency: entry.concurrency ?? 1,
    concurrencyMode: 'parallel',
    payloadBytes: message ? Buffer.byteLength(message, 'utf8') : null,
    payloadLabel: payload?.label ?? null,
    mode: 'warm',
    measure: 'server',
    warmup: { reachedPlateau: true, windows: [], unstable: false },
    unstable: false,
    nodeFlags: [...process.execArgv],
    sampleCount: loadResult.totalRequests,
    batchSize: loadResult.connections,
    unit: 'ms',
    statistics: {
      median: loadResult.latencyP50Ms,
      mean: loadResult.latencyMeanMs,
      p50: loadResult.latencyP50Ms,
      p90: loadResult.latencyP90Ms,
      p95: loadResult.latencyP95Ms,
      p99: loadResult.latencyP99Ms,
      max: loadResult.latencyMaxMs,
      cv: loadResult.latencyMeanMs > 0
        ? Math.max(0, (loadResult.latencyP95Ms - loadResult.latencyP50Ms) / loadResult.latencyMeanMs / 2)
        : 0,
    },
    memory: null,
    eventLoopLag: null,
    coldStart: null,
    server: {
      requestsPerSecond: loadResult.requestsPerSecond,
      latencyP50Ms: loadResult.latencyP50Ms,
      latencyP99Ms: loadResult.latencyP99Ms,
      errors: loadResult.errors,
      pinned,
      loadGenerator: 'autocannon@9.0.0',
    },
    seed: entry.seed,
    scheduleIndex: entry.scheduleIndex,
    status: 'complete',
    experimental,
    source,
    notes: [
      pinned
        ? 'server and load generator pinned to separate CPUs with taskset'
        : 'unpinned; taskset unavailable or fewer than two CPUs',
      'T3 application tier; not merged with T2 microbenchmarks',
    ],
  }
}

export async function runServerSchedule({
  schedule,
  outputDir,
  resultsPath = join(outputDir, 'results.jsonl'),
  fixtureRoot,
  loaders = {},
  runId,
  environmentId,
  replicaId,
  duration = 2,
  connections = 10,
  experimental = false,
  timeoutMs = 120_000,
  log = () => {},
}) {
  const fixtures = validateFixtures(fixtureRoot)
  const canPin = await tasksetAvailable()
  const logicalCpus = cpus().length
  const pinning = canPin && logicalCpus >= 2
  const records = []
  const failures = []

  for (const entry of schedule) {
    const spec = {
      ...entry,
      runId,
      environmentId,
      replicaId,
      fixtureRoot,
      loader: entry.loader ?? loaders[entry.participant] ?? { kind: 'local' },
      repoRoot: REPO_ROOT,
    }
    const command = pinning ? 'taskset' : process.execPath
    const args = pinning
      ? ['-c', '0', process.execPath, SERVER_PATH]
      : [SERVER_PATH]
    const server = spawn(command, args, {
      env: { ...process.env, PASETO_BENCH_SERVER_SPEC: JSON.stringify(spec) },
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    try {
      const ready = await waitForReady(server, timeoutMs)
      const loadResult = await runLoad({
        url: `http://127.0.0.1:${ready.port}`,
        entry,
        duration,
        connections,
        pinnedCpu: pinning ? 1 : null,
      })
      const record = validateResultRecord(serverRecord({
        entry: { ...spec, runId, environmentId, replicaId },
        loadResult,
        fixtures,
        pinned: pinning,
        source: spec.loader.kind === 'local' ? 'local-build' : 'registry',
        experimental: Boolean(experimental || entry.experimental),
      }))
      appendJsonLine(resultsPath, record)
      records.push(record)
      log(`server ${record.blockId}: ${record.server.requestsPerSecond.toFixed(1)} req/s p99 ${record.server.latencyP99Ms.toFixed(2)} ms`)
    } catch (error) {
      failures.push({ blockId: entry.blockId, error: error.message })
      log(`server failed ${entry.blockId}: ${error.message}`)
    } finally {
      server.kill('SIGTERM')
      await new Promise((resolveExit) => {
        server.once('exit', resolveExit)
        setTimeout(() => {
          server.kill('SIGKILL')
          resolveExit()
        }, 2000)
      })
    }
  }

  return { records, failures }
}
