// `report` command: load one or more run directories, analyze them, and render
// per-environment reports, tables, and charts. Environments are never pooled.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { generateOutputs } from './output/index.mjs'
import { loadResults } from './output/writers.mjs'
import { listProfiles } from './profile.mjs'
import { writeJsonAtomic } from './util/fs.mjs'

const SKIP_DIRECTORIES = new Set(['node_modules', '.git', '.work', 'charts', 'profiles'])

function findRunDirectories(root, depth = 0) {
  const directories = []
  if (existsSync(join(root, 'results.jsonl'))) directories.push(root)
  if (depth >= 3) return directories
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('.') || SKIP_DIRECTORIES.has(entry.name)) continue
    directories.push(...findRunDirectories(join(root, entry.name), depth + 1))
  }
  return directories
}

function readIfExists(path) {
  if (!existsSync(path) || !statSync(path).isFile()) return null
  return JSON.parse(readFileSync(path, 'utf8'))
}

function unknownEnvironment(environmentId, replicaId) {
  return {
    schemaVersion: 1,
    environmentId,
    replicaId,
    capturedAt: 'unknown',
    hostname: 'unknown',
    platform: 'unknown',
    arch: 'unknown',
    kernel: 'unknown',
    osImage: 'unknown',
    cpuModel: 'unknown',
    cores: { logical: 1, physical: 1, available: 1 },
    memoryBytes: 1,
    virtualization: 'unknown',
    cgroup: { cpuMax: 'unknown', memoryMax: 'unknown' },
    node: { version: 'unknown', execPath: 'unknown', flags: [] },
    packageManagers: { pnpm: 'unknown', npm: 'unknown' },
    toolchain: {
      rustc: 'unknown',
      cargo: 'unknown',
      wasmPack: 'unknown',
      wasmBindgen: 'unknown',
      rustflags: 'unknown',
      cargoTarget: 'unknown',
    },
    cpuStealTicks: 0,
    repository: { commit: 'unknown', dirty: false },
  }
}

export async function runReport(config) {
  const root = resolve(config.outputDir)
  const runDirectories = findRunDirectories(root)
  if (runDirectories.length === 0) {
    console.error(`No results.jsonl found under ${root}. Run \`pnpm run bench\` first or pass --output-dir.`)
    return 1
  }

  const records = []
  const seen = new Set()
  const environments = []
  const gateReports = []
  const provenance = []
  const profiles = []
  let complete = true

  for (const directory of runDirectories) {
    ensureEnvironmentFile(directory)
    for (const record of loadResults(directory)) {
      const key = `${record.runId}|${record.blockId}`
      if (seen.has(key)) continue
      seen.add(key)
      records.push(record)
    }
    const environment = readIfExists(join(directory, 'environment.json'))
    if (environment && !environments.some((entry) =>
      entry.environmentId === environment.environmentId && entry.replicaId === environment.replicaId)) {
      environments.push(environment)
    }
    const gate = readIfExists(join(directory, 'gate-report.json'))
    if (gate) gateReports.push(gate)
    const provenanceDocument = readIfExists(join(directory, 'provenance.json'))
    if (provenanceDocument?.participants) provenance.push(...provenanceDocument.participants)
    profiles.push(...listProfiles(directory))
    const metadata = readIfExists(join(directory, 'run-metadata.json'))
    if (metadata && metadata.complete === false) complete = false
  }

  if (environments.length === 0) {
    environments.push(unknownEnvironment(records[0].environmentId, records[0].replicaId))
  }

  const outputs = await generateOutputs({
    outputDir: root,
    records,
    environments,
    provenance,
    gateReports,
    profiles,
    complete,
  })
  console.log(`Analyzed ${records.length} records from ${runDirectories.length} run directories`)
  console.log(`Wrote ${root}/report.md (${outputs.charts.length} charts), results.json, results.csv, and analysis.json`)
  if (runDirectories.length > 1) console.log('Each environment is reported separately; no cross-environment ranking was produced.')
  return 0
}

function ensureEnvironmentFile(directory) {
  if (existsSync(join(directory, 'environment.json'))) return
  const first = loadResults(directory)[0]
  if (!first) return
  // The report must remain traceable even when a raw results directory was
  // copied without its environment metadata.
  writeJsonAtomic(
    join(directory, 'environment.json'),
    unknownEnvironment(first.environmentId, first.replicaId),
  )
}
