// Final report renderer. The report is environment-scoped: each environment
// gets its own section and there is never a pooled table, chart, or ranking.
import { formatBytes, formatNumber, escapeMarkdownCell } from './format.mjs'
import { renderAllTables, renderComparisons, renderDiagnostics, participantLabel } from './tables.mjs'

// Analysis is computed across every record in a report directory tree. Each
// environment section must render only its own slice so a multi-environment
// report never contains a pooled table, chart, comparison, or diagnostic.
function scopeAnalysis(analysis, environmentId) {
  const tables = analysis.tables.filter((table) => table.environmentId === environmentId)
  const comparisons = analysis.comparisons.filter((entry) => entry.environmentId === environmentId)
  const diagnostics = analysis.diagnostics.filter((entry) => entry.environmentId === environmentId)
  return {
    ...analysis,
    tables,
    comparisons,
    diagnostics,
    unstable: {
      unstableBlocks: diagnostics.reduce((sum, entry) => sum + entry.unstableBlocks, 0),
      totalBlocks: diagnostics.reduce((sum, entry) => sum + entry.totalBlocks, 0),
    },
  }
}

function environmentSection(environment, analysis, gateReport, charts, profiles) {
  const lines = []
  const environmentId = environment?.environmentId ?? analysis.environments[0]?.environmentId ?? 'unknown'
  const scoped = scopeAnalysis(analysis, environmentId)
  lines.push(`## Environment: \`${environmentId}\``)
  lines.push('')
  if (environment) {
    lines.push('| Property | Value |')
    lines.push('| --- | --- |')
    lines.push(`| Replica | ${escapeMarkdownCell(environment.replicaId)} |`)
    lines.push(`| Captured | ${escapeMarkdownCell(environment.capturedAt)} |`)
    lines.push(`| Host | ${escapeMarkdownCell(environment.hostname)} (${escapeMarkdownCell(environment.platform)} ${escapeMarkdownCell(environment.arch)}) |`)
    lines.push(`| OS image | ${escapeMarkdownCell(environment.osImage)} |`)
    lines.push(`| Kernel | ${escapeMarkdownCell(environment.kernel)} |`)
    lines.push(`| CPU | ${escapeMarkdownCell(environment.cpuModel)} |`)
    lines.push(`| Cores | ${environment.cores.logical} logical / ${environment.cores.physical} physical / ${environment.cores.available} available |`)
    lines.push(`| Memory | ${formatBytes(environment.memoryBytes)} |`)
    lines.push(`| Virtualization | ${escapeMarkdownCell(environment.virtualization)} |`)
    lines.push(`| cgroup CPU max | ${escapeMarkdownCell(environment.cgroup.cpuMax)} |`)
    lines.push(`| cgroup memory max | ${escapeMarkdownCell(environment.cgroup.memoryMax)} |`)
    lines.push(`| Node | ${escapeMarkdownCell(environment.node.version)} |`)
    lines.push(`| pnpm / npm | ${escapeMarkdownCell(environment.packageManagers.pnpm)} / ${escapeMarkdownCell(environment.packageManagers.npm)} |`)
    lines.push(`| Rust / cargo / wasm-pack | ${escapeMarkdownCell(environment.toolchain.rustc)} / ${escapeMarkdownCell(environment.toolchain.cargo)} / ${escapeMarkdownCell(environment.toolchain.wasmPack)} |`)
    lines.push(`| Repository commit | ${escapeMarkdownCell(environment.repository.commit)}${environment.repository.dirty ? ' (dirty)' : ''} |`)
    lines.push(`| CPU steal ticks | ${environment.cpuStealTicks} |`)
    lines.push('')
  }

  lines.push('### Correctness gate')
  lines.push('')
  if (gateReport) {
    lines.push(`- Result: **${gateReport.passed ? 'PASS' : 'FAIL'}**`)
    lines.push(`- Checks: ${gateReport.summary.passed} passed, ${gateReport.summary.failed} failed, ${gateReport.summary.skipped} skipped`)
    lines.push('- Machine-readable gate report: [gate-report.json](gate-report.json)')
    lines.push('- Human-readable gate report: [gate-report.md](gate-report.md)')
  } else {
    lines.push('- No gate report was found for this environment.')
  }
  lines.push('')

  const capabilityRows = gateReport?.capabilityMatrix ?? []
  if (capabilityRows.length) {
    lines.push('### Capability matrix')
    lines.push('')
    lines.push('| Participant | Package | Version | Protocols | Operations | Key tiers | Sync | Serialization | Gaps |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const row of capabilityRows) {
      const tiers = Object.entries(row.keyTiers).map(([version, values]) => `${version}: ${values.join('/')}`).join('; ')
      lines.push(
        `| ${participantLabel(row.participant)} | ${escapeMarkdownCell(row.packageName)} | ${escapeMarkdownCell(row.packageVersion)} | ${row.versions.join(', ')} | ${row.operations.join(', ')} | ${escapeMarkdownCell(tiers)} | ${row.sync} | ${row.serialization.join(', ')} | ${row.gaps.length ? row.gaps.join(', ') : 'none'} |`,
      )
    }
    lines.push('')
  }

  const noise = analysis.aaNoiseFloor?.[environmentId]
  lines.push('### Noise floor and minimum detectable effect')
  lines.push('')
  if (noise && noise.samples > 0) {
    lines.push(`- A/A comparisons: ${noise.samples}`)
    lines.push(`- A/A mean log ratio: ${formatNumber(noise.meanLogRatio)} (expected near zero)`)
    lines.push(`- A/A MDE at 80% power: ${formatNumber(noise.mdeRelative * 100)}% relative (${formatNumber(noise.mdeAbsolute)} ${noise.unit})`)
    lines.push(`- Effect size constant: ${formatNumber(noise.effectZ)} (z₀.₉₇₅ + z₀.₈)`)
  } else {
    lines.push('- A/A noise floor unavailable: at least two blocks per participant family are required. This run did not provide enough repetitions for an MDE.')
  }
  lines.push('')

  lines.push(renderAllTables(scoped))
  lines.push('')

  lines.push('### Charts')
  lines.push('')
  const environmentCharts = charts.filter((chart) => chart.environmentId === environmentId)
  for (const chart of environmentCharts) {
    lines.push(`![${escapeMarkdownCell(chart.caption)}](${chart.path})`)
    lines.push('')
    lines.push(`_${escapeMarkdownCell(chart.caption)}_`)
    lines.push('')
  }
  if (environmentCharts.length === 0) lines.push('No charts were generated for this environment.')
  lines.push('')

  lines.push(renderComparisons(scoped))
  lines.push('')
  lines.push(renderDiagnostics(scoped))
  lines.push('')

  lines.push('### Negative results')
  lines.push('')
  const negative = scoped.comparisons.filter((entry) => entry.baselineSlower)
  if (negative.length === 0) {
    lines.push('No comparison in this environment found `paseto-wasm` slower or less memory-efficient.')
  } else {
    for (const entry of negative) {
      lines.push(
        `- ${escapeMarkdownCell(entry.family)}: ${participantLabel(entry.participant)} is faster than paseto-wasm by ${formatNumber(Math.abs(entry.relativeDiff) * 100)}%; ${entry.tie === 'statistically tied' ? `labeled statistically tied (${entry.tieReason})` : 'outside the noise floor'}.`,
      )
    }
  }
  lines.push('')

  lines.push('### Profiles')
  lines.push('')
  const environmentProfiles = profiles.filter((profile) => profile.environmentId === environmentId)
  if (environmentProfiles.length) {
    for (const profile of environmentProfiles) {
      lines.push(`- ${profile.participant} ${profile.operation}: [${profile.path}](${profile.path}) — ${profile.symbolization}`)
    }
  } else {
    lines.push('No CPU profiles were captured for this environment. Run `pnpm run profile` to generate them.')
  }
  lines.push('')

  return lines.join('\n')
}

export function renderFinalReport({ analysis, gateReports = [], charts = [], profiles = [], environments = [], generatedAt = new Date().toISOString() }) {
  const lines = []
  lines.push('# PASETO v3/v4 public benchmark report')
  lines.push('')
  lines.push(`Generated: ${generatedAt}`)
  lines.push('')
  lines.push('## Scope and neutrality')
  lines.push('')
  lines.push('- All headline participants are published registry artifacts pinned to exact versions. Provenance and shipped wasm/type hashes are recorded before measurement.')
  lines.push('- Results are environment-scoped. There is no pooled cross-environment table, chart, or ranking anywhere in this report.')
  lines.push('- The headline participant set is `panva/paseto@4.0.1` (archived reference), `paseto-kit@0.2.1`, and `paseto-wasm@2.1.0`. `panva/paseto` is labeled as an archived reference and no maintenance recommendation is implied.')
  lines.push('- Operations, protocol versions, and API tiers are reported separately. No composite score is produced.')
  lines.push('- Every table and chart is traceable to an append-only record in [results.jsonl](results.jsonl); the normalized export is [results.json](results.json), the flat export is [results.csv](results.csv), and the analysis document is [analysis.json](analysis.json).')
  lines.push('')

  const environmentIds = [...new Set(environments.map((environment) => environment.environmentId))]
  for (const environmentId of environmentIds) {
    const environment = environments.find((entry) => entry.environmentId === environmentId)
    lines.push(environmentSection(environment, analysis, gateReports.find((entry) => entry.environmentId === environmentId), charts, profiles))
  }
  if (environmentIds.length === 0) {
    lines.push('## Environment: `unknown`')
    lines.push('')
    lines.push('No captured environment metadata was found.')
    lines.push('')
  }

  lines.push('## Experimental builds')
  lines.push('')
  if (analysis.experimental.records > 0) {
    lines.push(`${analysis.experimental.records} records are labeled \`experimental: true\` and \`source: local-build\` (${analysis.experimental.groups.join(', ')}). They are excluded from headline tables, charts, equivalence claims, and rankings.`)
  } else {
    lines.push('No experimental local build records were included in this report. `memory64` and `v3-fiat` builds are benchmarked only when explicitly requested and are always labeled local-build and excluded from headline comparisons.')
  }
  lines.push('')

  lines.push('## Threats to validity')
  lines.push('')
  lines.push('- Environment scope: these results describe only the recorded machine images and toolchains. They are not pooled with any other environment.')
  lines.push('- Archived baseline: `panva/paseto@4.0.1` is archived and async/WebCrypto-backed; its overhead is part of its shipped API and is disclosed rather than tuned away.')
  lines.push('- API differences: `panva/paseto` is async, `paseto-kit` is synchronous pure JS, and `paseto-wasm` is synchronous WebAssembly. Key parsing, public-key derivation, and serialization per call differ and are measured as shipped.')
  lines.push('- V3 stateful versus stateless: both `paseto-wasm` tiers are T2 rows. The stateful tier caches key parsing; the stateless tier re-parses per call. Neither is presented as the only V3 result.')
  lines.push('- Token limit: the sweep caps at 44 KiB so every headline token stays below the 64 KiB `paseto-wasm` limit. Sizes at or above the limit are functional limitations, not performance results.')
  lines.push('- Profiles and local experimental builds are diagnostic only and never feed rankings.')
  lines.push('- Shared CI runners are noisy; the A/A noise floor and MDE qualify small differences, and differences below them are labeled statistically tied.')
  lines.push('')

  lines.push('## Reproduction')
  lines.push('')
  lines.push('```sh')
  lines.push('pnpm install --frozen-lockfile')
  lines.push('pnpm run verify -- --local            # local development gate; headline runs use published artifacts')
  lines.push('pnpm run bench -- --local --dry-run   # inspect the resolved schedule without measuring')
  lines.push('pnpm run bench -- --local --output-dir bench/results/local-dev')
  lines.push('pnpm run report -- --output-dir bench/results/local-dev')
  lines.push('```')
  lines.push('')
  return lines.join('\n')
}
