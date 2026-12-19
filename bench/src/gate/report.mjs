// Gate report renderers. JSON is the machine-readable source of truth;
// Markdown mirrors it for reviewers.
function statusCell(status) {
  if (status === 'pass') return 'pass'
  if (status === 'capability-gap') return 'gap'
  if (status === 'skip') return 'skip'
  return '**fail**'
}

function escapeCell(value) {
  return String(value ?? '').replaceAll('|', '\\|').replaceAll('\n', ' ')
}

export function renderGateMarkdown(report) {
  const lines = []
  lines.push('# Correctness Gate Report')
  lines.push('')
  lines.push(`- Environment: \`${report.environmentId}\``)
  lines.push(`- Replica: \`${report.replicaId}\``)
  lines.push(`- Started: ${report.startedAt}`)
  lines.push(`- Completed: ${report.completedAt}`)
  lines.push(`- Result: **${report.passed ? 'PASS' : 'FAIL'}**`)
  lines.push(`- Checks: ${report.summary.passed} passed, ${report.summary.failed} failed, ${report.summary.skipped} skipped`)
  lines.push('')

  if (report.environment) {
    lines.push('## Environment')
    lines.push('')
    lines.push('```json')
    lines.push(JSON.stringify(report.environment, null, 2))
    lines.push('```')
    lines.push('')
  }

  if (report.provenance?.length) {
    lines.push('## Provenance')
    lines.push('')
    lines.push('| Participant | Package | Version | Integrity | Tarball |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const entry of report.provenance) {
      lines.push(
        `| ${escapeCell(entry.participant)} | ${escapeCell(entry.packageName)} | ${escapeCell(entry.version)} | ${escapeCell(entry.integrity)} | ${escapeCell(entry.tarball)} |`,
      )
    }
    lines.push('')
  }

  lines.push('## Capability Matrix')
  lines.push('')
  lines.push('| Participant | Package | Version | Protocols | Operations | Key tiers | Sync | Claim validation |')
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |')
  for (const row of report.capabilityMatrix) {
    const tiers = Object.entries(row.keyTiers).map(([version, values]) => `${version}: ${values.join('/')}`).join('; ')
    lines.push(
      `| ${escapeCell(row.participant)} | ${escapeCell(row.packageName)} | ${escapeCell(row.packageVersion)} | ${row.versions.join(', ')} | ${row.operations.join(', ')} | ${escapeCell(tiers)} | ${row.sync} | ${row.claimValidation} |`,
    )
  }
  lines.push('')

  lines.push('## Checks')
  lines.push('')
  lines.push('| Check | Status | Detail |')
  lines.push('| --- | --- | --- |')
  for (const check of report.checks) {
    const detail = check.error ?? (typeof check.detail === 'object' ? JSON.stringify(check.detail) : check.detail ?? '')
    lines.push(`| ${escapeCell(check.name)} | ${statusCell(check.status)} | ${escapeCell(detail)} |`)
  }
  lines.push('')

  lines.push('## Cross-Verification')
  lines.push('')
  lines.push('| Protocol | Producer | Producer tier | Verifier | Result | Failure |')
  lines.push('| --- | --- | --- | --- | --- | --- |')
  for (const row of report.crossVerification) {
    lines.push(
      `| ${row.protocol} | ${escapeCell(row.producer)} | ${escapeCell(row.producerTier)} | ${escapeCell(row.verifier)} | ${statusCell(row.result)} | ${escapeCell(row.failureReason)} |`,
    )
  }
  lines.push('')

  lines.push('## Token Byte Equality')
  lines.push('')
  for (const row of report.byteEquality) {
    if (row.skipped) {
      lines.push(`- ${row.protocol}: skipped — ${row.reason}`)
    } else {
      lines.push(`- ${row.protocol}: ${row.equal ? 'byte-identical' : '**different bytes**'} (${JSON.stringify(row.tokens)})`)
    }
  }
  lines.push('')

  lines.push('## Tamper Cases')
  lines.push('')
  lines.push('| Protocol | Case | Verifier | Result | Failure |')
  lines.push('| --- | --- | --- | --- | --- |')
  for (const row of report.tamper) {
    lines.push(
      `| ${row.protocol} | ${escapeCell(row.case)} | ${escapeCell(row.verifier ?? '')} | ${statusCell(row.result)} | ${escapeCell(row.failureReason)} |`,
    )
  }
  lines.push('')

  lines.push('## Boundaries')
  lines.push('')
  if (report.boundaries.large) {
    lines.push(`- 64 KiB token limit: ${report.boundaries.large.dataBytes} B payload (${report.boundaries.large.messageBytes} B message)`)
  } else {
    lines.push('- 64 KiB token boundary checks did not run.')
  }
  for (const row of report.boundaries.results) {
    lines.push(`  - ${row.protocol} ${row.participant}: ${row.tokenBytes} B token — ${row.underLimit ? 'under limit' : '**over limit**'}`)
  }
  lines.push('- Oversized payload:')
  for (const row of report.boundaries.oversized) {
    lines.push(
      `  - ${row.participant}: ${row.accepted ? `accepted (${row.tokenBytes} B token)` : `rejected (${row.limitation})`}`,
    )
  }
  lines.push(`- ${report.boundaries.footerBoundary.length} oversized-footer checks recorded.`)
  lines.push('')
  return lines.join('\n')
}
