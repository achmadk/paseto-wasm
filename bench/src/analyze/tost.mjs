// TOST equivalence tests and Holm correction within pre-registered families.
import { mean, standardDeviation } from 'simple-statistics'

export const MICRO_MARGIN = 0.05
export const SERVER_MARGIN = 0.10
export const DEFAULT_ALPHA = 0.05

function normalCdf(value) {
  // Abramowitz and Stegun 7.1.26 error-function approximation.
  const sign = value < 0 ? -1 : 1
  const x = Math.abs(value) / Math.SQRT2
  const t = 1 / (1 + 0.3275911 * x)
  const erf = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x)
  return 0.5 * (1 + sign * erf)
}

export function marginFor(record) {
  return record.tier === 'T3' || record.measure === 'server' ? SERVER_MARGIN : MICRO_MARGIN
}

export function familyOf(record) {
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

// `valuesA` is the baseline, `valuesB` the comparison participant. The
// relative difference is (comparison - baseline) / baseline, so a positive
// value means the comparison participant used more time per operation.
export function tost(valuesA, valuesB, margin, { alpha = DEFAULT_ALPHA } = {}) {
  if (valuesA.length === 0 || valuesB.length === 0) {
    return { rawP: 1, equivalence: false, diff: 0, margin, alpha, se: 0, ciLow: 0, ciHigh: 0 }
  }
  const meanA = mean(valuesA)
  const meanB = mean(valuesB)
  const diff = meanB - meanA
  const varianceA = valuesA.length > 1 ? standardDeviation(valuesA) ** 2 : 0
  const varianceB = valuesB.length > 1 ? standardDeviation(valuesB) ** 2 : 0
  const se = Math.sqrt(varianceA / valuesA.length + varianceB / valuesB.length)
  const scale = Math.max(Math.abs(meanA), 1e-12)
  const relativeDiff = diff / scale
  const relativeSe = se / scale
  const low = -margin
  const high = margin

  if (relativeSe === 0) {
    const equivalence = relativeDiff > low && relativeDiff < high
    return {
      rawP: equivalence ? 0 : 1,
      equivalence,
      diff,
      relativeDiff,
      margin,
      alpha,
      se,
      relativeSe,
      ciLow: relativeDiff,
      ciHigh: relativeDiff,
    }
  }

  const pLower = 1 - normalCdf((relativeDiff - low) / relativeSe)
  const pUpper = 1 - normalCdf((high - relativeDiff) / relativeSe)
  const rawP = Math.max(pLower, pUpper)
  return {
    rawP,
    equivalence: rawP < alpha,
    diff,
    relativeDiff,
    margin,
    alpha,
    se,
    relativeSe,
    ciLow: relativeDiff - 1.959963984540054 * relativeSe,
    ciHigh: relativeDiff + 1.959963984540054 * relativeSe,
  }
}

export function holmAdjust(entries, { alpha = DEFAULT_ALPHA } = {}) {
  const sorted = [...entries].sort((left, right) => left.rawP - right.rawP)
  let previous = 0
  const adjusted = sorted.map((entry, index) => {
    const value = Math.min(1, Math.max(previous, entry.rawP * (sorted.length - index)))
    previous = value
    return { ...entry, adjustedP: value, equivalenceAfterHolm: value < alpha }
  })
  const byId = new Map(adjusted.map((entry) => [entry.id, entry]))
  return entries.map((entry) => byId.get(entry.id))
}

export function pairwiseEquivalence(records, { baseline = 'paseto-wasm', alpha = DEFAULT_ALPHA } = {}) {
  const families = new Map()
  for (const record of records) {
    const key = familyOf(record)
    if (!families.has(key)) families.set(key, [])
    families.get(key).push(record)
  }

  const results = []
  for (const [family, entries] of families) {
    const baselineRecords = entries.filter((record) => record.participant === baseline)
    if (baselineRecords.length === 0) continue
    const participants = [...new Set(entries.map((record) => record.participant))].filter((participant) => participant !== baseline)
    for (const participant of participants) {
      const otherRecords = entries.filter((record) => record.participant === participant)
      if (otherRecords.length === 0) continue
      const margin = marginFor(baselineRecords[0])
      const result = tost(
        baselineRecords.map((record) => record.statistics.median),
        otherRecords.map((record) => record.statistics.median),
        margin,
        { alpha },
      )
      results.push({
        id: `${family}:${baseline}:${participant}`,
        family,
        baseline,
        participant,
        margin,
        ...result,
      })
    }
  }

  const byFamily = new Map()
  for (const result of results) {
    if (!byFamily.has(result.family)) byFamily.set(result.family, [])
    byFamily.get(result.family).push(result)
  }
  const adjusted = []
  for (const familyResults of byFamily.values()) adjusted.push(...holmAdjust(familyResults, { alpha }))
  return adjusted.sort((left, right) => left.id.localeCompare(right.id))
}
