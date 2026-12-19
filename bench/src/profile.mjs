// CPU profile capture and summary. Profiles are stored raw and summarized by
// self samples; WASM frames that cannot be symbolized are reported as raw IDs.
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defaultTier } from '../adapters/contract.mjs'
import { validateFixtures } from './fixtures.mjs'
import { writeJsonAtomic } from './util/fs.mjs'

const BENCH_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REPO_ROOT = resolve(BENCH_ROOT, '..')
const WORKER = join(BENCH_ROOT, 'src', 'profile-worker.mjs')

function runProfileWorker({ spec, profileDir, name, timeoutMs = 120_000 }) {
  return new Promise((resolveRun, reject) => {
    const child = spawn(
      process.execPath,
      ['--cpu-prof', '--cpu-prof-dir', profileDir, '--cpu-prof-name', name, WORKER],
      {
        env: { ...process.env, PASETO_BENCH_PROFILE_SPEC: JSON.stringify(spec) },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`profile worker timed out after ${timeoutMs}ms`))
    }, timeoutMs)
    child.on('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('exit', (code) => {
      clearTimeout(timer)
      if (code === 0) resolveRun({ stdout, stderr })
      else reject(new Error(`profile worker exited with ${code}: ${stderr.trim() || stdout.trim()}`))
    })
  })
}

function frameLabel(callFrame) {
  const name = callFrame.functionName || '(anonymous)'
  if (!callFrame.url) return name
  const file = callFrame.url.split('/').at(-1) ?? callFrame.url
  return `${name} (${file}:${callFrame.lineNumber + 1})`
}

export function summarizeCpuProfile(profile) {
  const nodes = new Map((profile.nodes ?? []).map((node) => [node.id, node]))
  let counts
  if (Array.isArray(profile.samples) && profile.samples.length > 0) {
    counts = new Map()
    for (const id of profile.samples) counts.set(id, (counts.get(id) ?? 0) + 1)
  } else {
    counts = new Map((profile.nodes ?? []).map((node) => [node.id, node.hitCount ?? 0]))
  }
  const total = [...counts.values()].reduce((sum, value) => sum + value, 0) || 1
  const frames = [...counts.entries()]
    .map(([id, count]) => {
      const callFrame = nodes.get(id)?.callFrame ?? {}
      const wasm = /wasm-function/i.test(callFrame.functionName ?? '') || /\.wasm(?:$|[?#])/i.test(callFrame.url ?? '')
      return {
        frame: frameLabel(callFrame),
        selfSamples: count,
        selfTimeMs: (Number(profile.endTime - profile.startTime) * count) / total / 1000,
        selfPercent: (count / total) * 100,
        wasm,
      }
    })
    .sort((left, right) => right.selfSamples - left.selfSamples)
  const wasmFrames = frames.filter((entry) => entry.wasm).length
  return {
    totalSamples: total,
    durationMs: Number(profile.endTime - profile.startTime) / 1000,
    frames: frames.slice(0, 20),
    wasmFrames,
    symbolization: wasmFrames > 0
      ? 'partially symbolized; WASM frames are retained as raw frame IDs'
      : 'symbolized; V8 frames only',
  }
}

export async function runProfiles({
  adapters,
  loaders = {},
  outputDir,
  environmentId,
  replicaId,
  durationMs = 1500,
  operations = ['sign', 'verify'],
  protocols = null,
  log = () => {},
}) {
  const profileRoot = join(outputDir, 'profiles')
  mkdirSync(profileRoot, { recursive: true })
  const fixtures = validateFixtures()
  const summaries = []
  const descriptors = []

  for (const adapter of adapters) {
    const capabilities = adapter.capabilities()
    const versions = protocols ?? capabilities.versions
    for (const protocol of versions) {
      if (!capabilities.versions.includes(protocol)) continue
      for (const operation of operations) {
        if (operation !== 'keygen' && !capabilities.operations.includes(operation)) continue
        const tier = operation === 'keygen' ? 'default' : defaultTier(adapter, protocol)
        const name = `${adapter.id}-${protocol}-${operation}-${tier}.cpuprofile`
        const profileDir = join(profileRoot, adapter.id)
        mkdirSync(profileDir, { recursive: true })
        const target = join(profileDir, name)
        if (existsSync(target)) rmSync(target)
        const spec = {
          participant: adapter.id,
          protocol,
          operation,
          keyTier: tier,
          payloadId: '0',
          fixtureRoot: undefined,
          loader: loaders[adapter.id] ?? { kind: 'local' },
          repoRoot: REPO_ROOT,
          durationMs,
        }
        log(`profiling ${adapter.id} ${protocol} ${operation} (${tier})`)
        try {
          await runProfileWorker({ spec, profileDir, name })
          const profile = JSON.parse(readFileSync(target, 'utf8'))
          const summary = summarizeCpuProfile(profile)
          const summaryPath = join(profileDir, `${protocol}-${operation}-${tier}.summary.json`)
          writeJsonAtomic(summaryPath, {
            participant: adapter.id,
            protocol,
            operation,
            tier,
            environmentId,
            replicaId,
            profile: name,
            ...summary,
          })
          summaries.push({
            participant: adapter.id,
            protocol,
            operation,
            tier,
            environmentId,
            path: `profiles/${adapter.id}/${name}`,
            summaryPath: `profiles/${adapter.id}/${protocol}-${operation}-${tier}.summary.json`,
            symbolization: summary.symbolization,
            topFrame: summary.frames[0]?.frame ?? null,
          })
          descriptors.push({
            participant: adapter.id,
            operation: `${protocol} ${operation}`,
            environmentId,
            path: `profiles/${adapter.id}/${name}`,
            symbolization: summary.symbolization,
          })
        } catch (error) {
          log(`profile failed ${adapter.id} ${protocol} ${operation}: ${error.message}`)
        }
      }
    }
  }

  writeJsonAtomic(join(profileRoot, 'profile-summary.json'), {
    schemaVersion: 1,
    environmentId,
    replicaId,
    capturedAt: new Date().toISOString(),
    note: 'Profiles are diagnostic only and never used in rankings.',
    profiles: summaries,
  })
  return descriptors
}

export function listProfiles(outputDir) {
  const root = join(outputDir, 'profiles')
  if (!existsSync(root)) return []
  const summaries = []
  for (const participant of readdirSync(root, { withFileTypes: true })) {
    if (!participant.isDirectory()) continue
    for (const file of readdirSync(join(root, participant.name))) {
      if (!file.endsWith('.summary.json')) continue
      const summary = JSON.parse(readFileSync(join(root, participant.name, file), 'utf8'))
      summaries.push({
        participant: summary.participant,
        operation: `${summary.protocol} ${summary.operation}`,
        environmentId: summary.environmentId,
        path: `profiles/${participant.name}/${summary.profile}`,
        symbolization: summary.symbolization,
      })
    }
  }
  return summaries
}
