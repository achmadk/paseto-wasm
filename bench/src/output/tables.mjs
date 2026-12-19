// Markdown tables derived from the analyzed records. Every table is scoped to
// one environment, protocol, operation, tier, metric, payload size, and mode.
import { escapeMarkdownCell, formatNumber } from './format.mjs'

const PARTICIPANT_LABELS = {
  panva: 'panva/paseto (archived reference)',
  'paseto-kit': 'paseto-kit',
  'paseto-wasm': 'paseto-wasm',
}

export function participantLabel(participant) {
  return PARTICIPANT_LABELS[participant] ?? participant
}

function payloadLabel(table) {
  return table.payloadLabel ?? (table.payloadBytes === null ? 'key generation' : `${table.payloadBytes} B`)
}

export function tableCaption(table) {
  return `${table.environmentId} — ${table.protocol} ${table.operation}, tier ${table.tier}, key tier ${table.keyTier}, ${table.measure}, concurrency ${table.concurrency ?? 1}, payload ${payloadLabel(table)}, ${table.mode}; unit ${table.unit}; n is the measured sample count per participant.`
}

export function renderTable(table) {
  const lines = []
  lines.push(`#### ${table.protocol} ${table.operation} — ${table.measure} at concurrency ${table.concurrency ?? 1} — ${payloadLabel(table)} (${table.mode})`)
  lines.push('')
  lines.push(`_${tableCaption(table)}_`)
  lines.push('')
  lines.push('| Participant | Version | Blocks | Samples | Median | Mean | p50 | p90 | p95 | p99 | Max | CV | 95% CI | Unstable |')
  lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |')
  for (const entry of [...table.participants].sort((left, right) => left.participant.localeCompare(right.participant))) {
    const stats = entry.statistics
    const ci = entry.bootstrap
      ? `${formatNumber(ciLow(entry))}–${formatNumber(ciHigh(entry))} (${ciDesign(entry)})`
      : 'n/a'
    lines.push(
      `| ${participantLabel(entry.participant)} | ${entry.packageVersion} | ${entry.blocks} | ${entry.sampleCount} | ${formatNumber(stats.median)} | ${formatNumber(stats.mean)} | ${formatNumber(stats.p50)} | ${formatNumber(stats.p90)} | ${formatNumber(stats.p95)} | ${formatNumber(stats.p99)} | ${formatNumber(stats.max)} | ${formatNumber(stats.cv)} | ${ci} | ${entry.unstableBlocks} |`,
    )
  }
  lines.push('')
  return lines.join('\n')
}

function ciLow(entry) {
  return entry.bootstrap.ciLow
}

function ciHigh(entry) {
  return entry.bootstrap.ciHigh
}

function ciDesign(entry) {
  return entry.bootstrap.design === 'single-replica-fallback' ? 'single-replica fallback' : 'hierarchical'
}

export function renderAllTables(analysis) {
  const lines = []
  lines.push('## Result tables')
  lines.push('')
  lines.push('Tables are grouped by environment, protocol, operation, tier, metric, and payload. No table combines environments or protocol versions.')
  lines.push('')
  for (const table of analysis.tables) {
    lines.push(renderTable(table))
  }
  return lines.join('\n')
}

export function renderComparisons(analysis) {
  const lines = []
  lines.push('### Pairwise equivalence')
  lines.push('')
  lines.push('TOST equivalence with 5% microbenchmark and 10% server margins; Holm correction is applied within each pre-registered family. A difference is reported as statistically tied only when it is within the equivalence margin or below the environment MDE.')
  lines.push('')
  lines.push('| Family | Comparison | Relative difference | Raw p | Holm p | Equivalence | Label | Reason |')
  lines.push('| --- | --- | ---: | ---: | ---: | --- | --- | --- |')
  for (const entry of analysis.comparisons) {
    lines.push(
      `| ${escapeMarkdownCell(entry.family)} | ${escapeMarkdownCell(entry.participant)} vs ${escapeMarkdownCell(entry.baseline)} | ${formatNumber(entry.relativeDiff * 100)}% | ${formatNumber(entry.rawP)} | ${formatNumber(entry.adjustedP)} | ${entry.equivalenceAfterHolm ? 'yes' : 'no'} | ${entry.tie} | ${escapeMarkdownCell(entry.tieReason)} |`,
    )
  }
  if (analysis.comparisons.length === 0) lines.push('| — | — | — | — | — | — | — | no pairwise comparisons were computable |')
  lines.push('')
  return lines.join('\n')
}

export function renderDiagnostics(analysis) {
  const lines = []
  lines.push('### Diagnostics')
  lines.push('')
  lines.push(`- Unstable blocks: ${analysis.unstable.unstableBlocks} of ${analysis.unstable.totalBlocks}`)
  lines.push('')
  lines.push('| Family | Unit | Mean CV | First block | Last block | Drift | Unstable blocks | CPU steal (ticks) |')
  lines.push('| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |')
  for (const entry of analysis.diagnostics) {
    lines.push(
      `| ${escapeMarkdownCell(entry.family)} | ${entry.unit} | ${formatNumber(entry.cv)} | ${formatNumber(entry.firstBlock)} | ${formatNumber(entry.lastBlock)} | ${formatNumber(entry.drift * 100)}% | ${entry.unstableBlocks}/${entry.totalBlocks} | ${entry.cpuStealTicks ?? 'n/a'} |`,
    )
  }
  lines.push('')
  return lines.join('\n')
}
