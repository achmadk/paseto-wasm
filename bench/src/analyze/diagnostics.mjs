// Diagnostic metrics: coefficient of variation, first-versus-last block
// drift, unstable-block counts, and CPU steal time from the environment.
import { mean } from 'simple-statistics'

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

export function blockDiagnostics(records, { environment = null } = {}) {
  const groups = new Map()
  for (const record of records) {
    const key = familyKey(record)
    if (!groups.has(key)) groups.set(key, [])
    groups.get(key).push(record)
  }

  const diagnostics = []
  for (const [family, entries] of groups) {
    const ordered = [...entries].sort((left, right) => left.scheduleIndex - right.scheduleIndex)
    const first = ordered[0]?.statistics.median ?? 0
    const last = ordered[ordered.length - 1]?.statistics.median ?? 0
    diagnostics.push({
      family,
      environmentId: ordered[0]?.environmentId ?? 'unknown',
      unit: ordered[0]?.unit ?? 'us/op',
      cv: mean(ordered.map((record) => record.statistics.cv)),
      firstBlock: first,
      lastBlock: last,
      drift: first === 0 ? 0 : (last - first) / first,
      unstableBlocks: ordered.filter((record) => record.unstable).length,
      totalBlocks: ordered.length,
      cpuStealTicks: environment?.cpuStealTicks ?? null,
      cpuStealUnit: 'ticks from /proc/stat cpu line',
    })
  }
  return diagnostics.sort((left, right) => left.family.localeCompare(right.family))
}

export function unstableSummary(records) {
  return {
    unstableBlocks: records.filter((record) => record.unstable).length,
    totalBlocks: records.length,
  }
}
