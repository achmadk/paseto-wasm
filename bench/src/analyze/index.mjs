// Analysis orchestration. Tables are grouped by environment, protocol,
// operation, tier, key tier, metric, and payload; no group ever mixes
// environments or protocol versions.
import { median } from 'simple-statistics'
import { bootstrapFromRecords, bootstrapCI } from './bootstrap.mjs'
import { aaByEnvironment } from './aa.mjs'
import { pairwiseEquivalence } from './tost.mjs'
import { blockDiagnostics, unstableSummary } from './diagnostics.mjs'
import { tieLabel } from './ties.mjs'
import { summarize } from './statistics.mjs'

export const ANALYSIS_SCHEMA_VERSION = 1

function groupKey(record) {
  return [
    record.environmentId,
    record.protocol,
    record.operation,
    record.tier,
    record.keyTier,
    record.measure,
    record.concurrency ?? 1,
    record.payloadBytes ?? 'none',
    record.mode,
  ].join('|')
}

function aggregateParticipant(records, { seed }) {
  const samples = records.flatMap((record) => record.samples?.length ? record.samples : [record.statistics.median])
  const statistics = summarize(samples)
  const runs = new Map()
  for (const record of records) {
    if (!runs.has(record.runId)) runs.set(record.runId, [])
    runs.get(record.runId).push(record.samples?.length ? record.samples : [record.statistics.median])
  }
  const bootstrap = bootstrapCI([...runs.values()], { seed })
  return {
    participant: records[0].participant,
    packageVersion: records[0].packageVersion,
    blocks: records.length,
    sampleCount: records.reduce((sum, record) => sum + record.sampleCount, 0),
    unit: records[0].unit,
    statistics,
    medianOfBlockMedians: median(records.map((record) => record.statistics.median)),
    bootstrap,
    unstableBlocks: records.filter((record) => record.unstable).length,
  }
}

export function analyzeResults({ records, environments = [], gateReport = null, seed = 20261025, resamples = 10_000 } = {}) {
  const headline = records.filter((record) => !record.experimental)
  const experimental = records.filter((record) => record.experimental)
  const groups = new Map()
  for (const record of headline) {
    const key = groupKey(record)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(record)
  }

  const tables = []
  for (const [key, entries] of groups) {
    const participants = [...new Set(entries.map((record) => record.participant))]
    tables.push({
      key,
      environmentId: entries[0].environmentId,
      protocol: entries[0].protocol,
      operation: entries[0].operation,
      tier: entries[0].tier,
      keyTier: entries[0].keyTier,
      measure: entries[0].measure,
      concurrency: entries[0].concurrency ?? 1,
      mode: entries[0].mode,
      payloadBytes: entries[0].payloadBytes,
      payloadLabel: entries[0].payloadLabel,
      unit: entries[0].unit,
      participants: participants.map((participant) =>
        aggregateParticipant(entries.filter((record) => record.participant === participant), { seed }),
      ),
    })
  }
  tables.sort((left, right) => left.key.localeCompare(right.key))

  const aa = aaByEnvironment(headline, { seed })
  const equivalence = pairwiseEquivalence(headline)
  const tied = equivalence.map((entry) => {
    const segments = entry.family.split(':')
    const environmentId = segments[0]
    const environmentMde = aa[environmentId]?.mdeRelative ?? 0
    const label = tieLabel({
      relativeDiff: entry.relativeDiff,
      mdeRelative: environmentMde,
      equivalence: entry.equivalenceAfterHolm,
      margin: entry.margin,
    })
    const payloadBytes = segments[7] === undefined || segments[7] === 'none' ? null : Number(segments[7])
    const experiment = tables.find((table) =>
      table.environmentId === environmentId
      && table.protocol === segments[1]
      && table.operation === segments[2]
      && table.tier === segments[3]
      && table.keyTier === segments[4]
      && table.measure === segments[5]
      && table.concurrency === Number(segments[6] ?? 1)
      && table.payloadBytes === payloadBytes
      && table.mode === (segments[8] ?? 'warm'))
    const baselineUnit = experiment?.unit ?? 'us/op'
    const baselineSlower = baselineUnit === 'ops/s' ? entry.relativeDiff < 0 : entry.relativeDiff > 0
    return {
      ...entry,
      environmentId,
      tie: label.label,
      tieReason: label.reason,
      baselineSlower,
    }
  })

  const families = new Map()
  for (const entry of tied) {
    if (!families.has(entry.family)) families.set(entry.family, [])
    families.get(entry.family).push(entry)
  }

  return {
    schemaVersion: ANALYSIS_SCHEMA_VERSION,
    seed,
    resamples,
    environments: environments.map((environment) => ({
      environmentId: environment.environmentId,
      replicaId: environment.replicaId,
      cpuModel: environment.cpuModel,
      cores: environment.cores,
      memoryBytes: environment.memoryBytes,
      node: environment.node,
      kernel: environment.kernel,
      osImage: environment.osImage,
      virtualization: environment.virtualization,
    })),
    tables,
    comparisons: tied,
    families: [...families.values()],
    aaNoiseFloor: aa,
    diagnostics: blockDiagnostics(headline, { environment: environments[0] ?? null }),
    unstable: unstableSummary(headline),
    experimental: {
      label: 'local experimental builds; excluded from headline comparisons',
      records: experimental.length,
      groups: [...new Set(experimental.map((record) => record.participant))],
    },
    negativeResults: tied.filter((entry) => entry.baselineSlower),
    gate: gateReport
      ? {
          passed: gateReport.passed,
          summary: gateReport.summary,
          reportPath: 'gate-report.md',
          capabilityMatrix: gateReport.capabilityMatrix,
        }
      : null,
  }
}
