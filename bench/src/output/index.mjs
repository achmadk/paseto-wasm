// Output pipeline: raw records -> normalized outputs -> analysis -> charts and
// report. Every artifact is written atomically and shares one schema version.
import { join } from 'node:path'
import { analyzeResults } from '../analyze/index.mjs'
import { writeJsonAtomic, writeTextAtomic } from '../util/fs.mjs'
import { renderCharts } from './charts.mjs'
import { renderFinalReport } from './report.mjs'
import { assertOutputsConsistent, writeNormalizedResults } from './writers.mjs'

export async function generateOutputs({
  outputDir,
  records,
  environments = [],
  provenance = [],
  gateReports = [],
  profiles = [],
  complete = true,
  runMetadata = null,
  warn = console.warn,
}) {
  const analysis = analyzeResults({
    records,
    environments,
    gateReport: gateReports[0] ?? null,
  })
  writeJsonAtomic(join(outputDir, 'analysis.json'), analysis)

  const document = writeNormalizedResults(outputDir, records, {
    run: runMetadata,
    environments,
    provenance,
    gate: gateReports[0] ?? null,
    complete,
    analysis,
  })

  const charts = await renderCharts(analysis, outputDir)
  const report = renderFinalReport({ analysis, gateReports, charts, profiles, environments })
  writeTextAtomic(join(outputDir, 'report.md'), report)

  const consistency = assertOutputsConsistent(outputDir)
  if (!consistency.sameRowCount || !consistency.sameBlockIds) {
    warn(
      `Output consistency check failed: jsonl=${consistency.jsonlRows}, json=${consistency.jsonRows}, csv=${consistency.csvRows}, sameBlockIds=${consistency.sameBlockIds}`,
    )
  }

  return { analysis, document, charts, report, consistency }
}
