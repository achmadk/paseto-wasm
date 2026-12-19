// `bench` command: provenance -> environment -> correctness gate -> seeded
// schedule -> isolated measurement workers -> normalized outputs and report.
import { appendFileSync, mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { buildSchedule, scheduleSummary } from './runner/scheduler.mjs'
import { runSchedule } from './runner/orchestrator.mjs'
import { runServerSchedule } from './server/runner.mjs'
import { captureEnvironment } from './environment.mjs'
import { validateFixtures } from './fixtures.mjs'
import { runGate } from './gate/index.mjs'
import { generateOutputs } from './output/index.mjs'
import { resolveParticipants } from './participants.mjs'
import { writeJsonAtomic } from './util/fs.mjs'

export function newRunId(environmentId, replicaId, date = new Date()) {
  const stamp = date.toISOString().replaceAll('-', '').replaceAll(':', '').replace(/\..+$/, '')
  return `${environmentId}-${replicaId}-${stamp}`
}

function makeLogger(outputDir) {
  mkdirSync(outputDir, { recursive: true })
  const path = join(outputDir, 'run.log')
  return {
    path,
    log(message) {
      const line = `[${new Date().toISOString()}] ${message}\n`
      process.stdout.write(line)
      appendFileSync(path, line)
    },
  }
}

function annotateSchedule(schedule, { loaders, provenance, experimental }) {
  return schedule.map((entry) => {
    const record = provenance.find((candidate) => candidate.participant === entry.participant)
    return {
      ...entry,
      loader: loaders[entry.participant],
      integrity: record?.integrity ?? null,
      experimental: Boolean(experimental),
    }
  })
}

export async function runBenchCommand(config, { dryRun = false } = {}) {
  const startedAt = performance.now()
  const outputDir = resolve(config.outputDir)
  const logger = makeLogger(outputDir)
  const log = (message) => logger.log(message)
  log(`Run configuration: ${JSON.stringify(config)}`)

  const fixtures = validateFixtures()
  const resolved = await resolveParticipants(config, { log })
  const runId = newRunId(config.environmentId, config.replicaId)
  const environment = await captureEnvironment({
    environmentId: config.environmentId,
    replicaId: config.replicaId,
  })
  writeJsonAtomic(join(outputDir, 'environment.json'), environment)
  writeJsonAtomic(join(outputDir, 'provenance.json'), {
    runId,
    localBuild: config.localBuild,
    participants: resolved.provenance,
    release: resolved.release
      ? {
          version: resolved.release.version,
          integrity: resolved.release.integrity,
          tarball: resolved.release.tarball,
          entryPoints: resolved.release.entryPoints,
        }
      : null,
  })
  log(`Captured environment ${config.environmentId}/${config.replicaId} (${environment.cpuModel})`)

  if (dryRun) {
    const { schedule, metadata } = buildSchedule(config, fixtures, resolved.adapters)
    const annotated = annotateSchedule(schedule, {
      loaders: resolved.loaders,
      provenance: resolved.provenance,
      experimental: config.localBuild && config.experimental,
    })
    console.log(scheduleSummary(annotated))
    console.log(`\n${annotated.length} blocks; seed ${metadata.seed}; no measurements taken (--dry-run).`)
    return 0
  }

  const gateReport = await runGate({
    adapters: resolved.adapters,
    fixtures,
    environment,
    provenance: resolved.provenance,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    outputDir,
  })
  log(`Correctness gate passed: ${gateReport.summary.passed}/${gateReport.summary.total} checks`)

  const { schedule, metadata } = buildSchedule(config, fixtures, resolved.adapters)
  const annotated = annotateSchedule(schedule, {
    loaders: resolved.loaders,
    provenance: resolved.provenance,
    experimental: config.localBuild && config.experimental,
  })
  writeJsonAtomic(join(outputDir, 'schedule.json'), {
    runId,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    config,
    schedule: annotated,
    blockGroups: metadata.blockGroups,
  })

  const microSchedule = annotated.filter((entry) => entry.measure !== 'server')
  const serverSchedule = annotated.filter((entry) => entry.measure === 'server')
  log(`Scheduled ${annotated.length} blocks (${microSchedule.length} micro, ${serverSchedule.length} server)`)

  const micro = await runSchedule({
    schedule: microSchedule,
    outputDir,
    runId,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    loaders: resolved.loaders,
    workerPath: join(import.meta.dirname, 'worker.mjs'),
    log,
  })

  const server = await runServerSchedule({
    schedule: serverSchedule,
    outputDir,
    runId,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    loaders: resolved.loaders,
    experimental: config.localBuild && config.experimental,
    log,
  })

  const failures = [...micro.failures, ...server.failures]
  const records = [...micro.records, ...server.records]
  const complete = failures.length === 0
  writeJsonAtomic(join(outputDir, 'run-metadata.json'), {
    schemaVersion: 1,
    runId,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    complete,
    scheduled: annotated.length,
    completed: records.length,
    failed: failures.length,
    failures,
    startedAt: new Date(Date.now() - (performance.now() - startedAt)).toISOString(),
    completedAt: new Date().toISOString(),
    gate: { passed: gateReport.passed, summary: gateReport.summary },
  })

  if (records.length === 0) {
    log('No measurement records were produced.')
    return complete ? 0 : 1
  }

  const outputs = await generateOutputs({
    outputDir,
    records,
    environments: [environment],
    provenance: resolved.provenance,
    gateReports: [gateReport],
    complete,
    runMetadata: {
      runId,
      environmentId: config.environmentId,
      replicaId: config.replicaId,
      startedAt: new Date(Date.now() - (performance.now() - startedAt)).toISOString(),
      completedAt: new Date().toISOString(),
      complete,
    },
  })
  log(`Wrote ${records.length} records, ${outputs.charts.length} charts, and report.md in ${outputDir}`)
  log(`Elapsed ${((performance.now() - startedAt) / 1000).toFixed(1)} s`)
  return complete ? 0 : 1
}
