// A/A noise floor and minimum detectable effect at 80% power.
//
// A/A relabels alternating blocks from the same participant as two pseudo
// groups. The spread of those null ratios estimates the environment's noise
// floor; MDE = (z_{0.975} + z_{0.8}) * sd(log ratio) = 2.802 * sd.
import { mean, standardDeviation } from 'simple-statistics'
import { mulberry32 } from './random.mjs'

export const AA_EFFECT_Z = 1.959963984540054 + 0.8416212335729143

function familyKey(record) {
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
  ].join(':')
}

function metricValue(record) {
  return record.statistics.median
}

export function aaNoiseFloor(records, { seed = 20261025 } = {}) {
  const random = mulberry32(seed)
  const groups = new Map()
  for (const record of records) {
    const key = familyKey(record)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(record)
  }

  const ratios = []
  const metrics = []
  for (const [family, entries] of groups) {
    const byParticipant = new Map()
    for (const record of entries) {
      if (!byParticipant.has(record.participant)) byParticipant.set(record.participant, [])
      byParticipant.get(record.participant).push(record)
    }
    for (const participantRecords of byParticipant.values()) {
      const ordered = [...participantRecords].sort((left, right) => left.scheduleIndex - right.scheduleIndex)
      if (ordered.length < 2) continue
      const left = []
      const right = []
      ordered.forEach((record, index) => (index % 2 === 0 ? left : right).push(metricValue(record)))
      const leftMean = mean(left)
      const rightMean = mean(right)
      if (leftMean <= 0 || rightMean <= 0) continue
      const logRatio = Math.log(leftMean / rightMean)
      ratios.push(logRatio)
      metrics.push({ family, logRatio, leftMean, rightMean })
    }
  }

  // Shuffle is seeded even though the split is deterministic; keeping the
  // random source explicit makes a future randomized split reproducible.
  if (ratios.length > 1) {
    for (let index = ratios.length - 1; index > 0; index -= 1) {
      const swap = Math.floor(random() * (index + 1))
      ;[ratios[index], ratios[swap]] = [ratios[swap], ratios[index]]
    }
  }

  const meanLog = ratios.length === 0 ? 0 : mean(ratios)
  const sdLog = ratios.length > 1 ? standardDeviation(ratios) : 0
  const mdeLog = AA_EFFECT_Z * sdLog
  const metricMean = metrics.length === 0 ? 0 : mean(metrics.flatMap((entry) => [entry.leftMean, entry.rightMean]))
  return {
    samples: ratios.length,
    meanLogRatio: meanLog,
    sdLogRatio: sdLog,
    mdeLog,
    mdeRelative: Math.expm1(mdeLog),
    mdeAbsolute: metricMean * Math.expm1(mdeLog),
    metricMean,
    unit: 'us/op',
    effectZ: AA_EFFECT_Z,
    power: 0.8,
    families: [...new Set(metrics.map((entry) => entry.family))],
  }
}

export function aaByEnvironment(records, options = {}) {
  const environments = new Map()
  for (const record of records) {
    if (!environments.has(record.environmentId)) environments.set(record.environmentId, [])
    environments.get(record.environmentId).push(record)
  }
  return Object.fromEntries(
    [...environments].map(([environmentId, entries]) => [environmentId, aaNoiseFloor(entries, options)]),
  )
}
