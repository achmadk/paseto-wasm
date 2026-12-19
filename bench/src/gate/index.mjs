// Correctness gate orchestrator. Runs before any timing record is written and
// aborts with exit code 2 on failure.
import { join } from 'node:path'
import { capabilityMatrix } from '../../adapters/contract.mjs'
import { writeJsonAtomic, writeTextAtomic } from '../util/fs.mjs'
import {
  runBoundaryChecks,
  runByteEquality,
  runCrossVerification,
  runRoundTripChecks,
} from './checks.mjs'
import { renderGateMarkdown } from './report.mjs'
import { runTamperSuite } from './tamper.mjs'

export class GateFailure extends Error {
  constructor(report) {
    super(`Correctness gate failed: ${report.summary.failed} check(s) failed`)
    this.name = 'GateFailure'
    this.exitCode = 2
    this.report = report
  }
}

export async function runGate({
  adapters,
  fixtures,
  environment = null,
  provenance = [],
  environmentId = environment?.environmentId ?? 'unknown',
  replicaId = 'r1',
  outputDir,
  now = () => new Date(),
}) {
  const startedAt = now().toISOString()
  const checks = []
  const check = async (name, fn, meta = {}) => {
    const record = { name, status: 'pass', ...meta }
    try {
      record.detail = await fn()
      delete record.onResult
      checks.push(record)
      meta.onResult?.(record)
      return record
    } catch (error) {
      record.status = 'fail'
      record.error = error.message
      delete record.onResult
      checks.push(record)
      meta.onResult?.(record)
      return record
    }
  }

  let crossVerification = []
  let byteEquality = []
  let tamper = []
  let boundaries = { large: null, results: [], oversized: [], footerBoundary: [] }
  // A setup failure inside a phase must still produce a gate report and exit
  // code 2. Individual checks record their own failures; this catch keeps an
  // unexpected adapter throw from escaping as an unclassified error.
  const phases = [
    ['roundtrip', () => runRoundTripChecks({ adapters, fixtures, check })],
    ['cross-verification', async () => { crossVerification = await runCrossVerification({ adapters, fixtures, check }) }],
    ['byte-equality', async () => { byteEquality = await runByteEquality({ adapters, fixtures, check }) }],
    ['tamper', async () => { tamper = await runTamperSuite({ adapters, fixtures, check }) }],
    ['boundaries', async () => { boundaries = await runBoundaryChecks({ adapters, fixtures, check }) }],
  ]
  for (const [phase, run] of phases) {
    try {
      await run()
    } catch (error) {
      checks.push({
        name: `gate-phase:${phase}`,
        status: 'fail',
        error: error.message,
      })
      break
    }
  }

  const failed = checks.filter((entry) => entry.status === 'fail').length
  const passed = checks.filter((entry) => entry.status === 'pass').length
  const skipped = checks.filter((entry) => entry.status !== 'pass' && entry.status !== 'fail').length
  const report = {
    schemaVersion: 1,
    environmentId,
    replicaId,
    startedAt,
    completedAt: now().toISOString(),
    passed: failed === 0,
    summary: { total: checks.length, passed, failed, skipped },
    environment,
    provenance,
    capabilityMatrix: capabilityMatrix(adapters),
    checks,
    crossVerification,
    byteEquality,
    tamper,
    boundaries,
  }

  if (outputDir) {
    writeJsonAtomic(join(outputDir, 'gate-report.json'), report)
    writeTextAtomic(join(outputDir, 'gate-report.md'), renderGateMarkdown(report))
  }

  if (!report.passed) throw new GateFailure(report)
  return report
}
