// `verify` command: resolve participants, capture the environment, run the
// correctness gate, and write the gate report without collecting timings.
import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { captureEnvironment } from './environment.mjs'
import { validateFixtures } from './fixtures.mjs'
import { GateFailure, runGate } from './gate/index.mjs'
import { resolveParticipants } from './participants.mjs'
import { writeJsonAtomic } from './util/fs.mjs'

export async function runVerifyCommand(config) {
  const outputDir = resolve(config.outputDir)
  mkdirSync(outputDir, { recursive: true })
  const log = (message) => console.log(message)
  log(`Verifying participants: ${config.participants.join(', ')}${config.localBuild ? ' (local build)' : ''}`)

  const resolved = await resolveParticipants(config, { log })
  const environment = await captureEnvironment({
    environmentId: config.environmentId,
    replicaId: config.replicaId,
  })
  writeJsonAtomic(join(outputDir, 'environment.json'), environment)
  writeJsonAtomic(join(outputDir, 'provenance.json'), {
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

  try {
    const report = await runGate({
      adapters: resolved.adapters,
      fixtures: validateFixtures(),
      environment,
      provenance: resolved.provenance,
      environmentId: config.environmentId,
      replicaId: config.replicaId,
      outputDir,
    })
    log(`Correctness gate passed: ${report.summary.passed}/${report.summary.total} checks`)
    log(`Gate report: ${join(outputDir, 'gate-report.md')}`)
    return 0
  } catch (error) {
    if (error instanceof GateFailure) {
      console.error(
        `Correctness gate failed: ${error.report.summary.failed} of ${error.report.summary.total} checks failed. ` +
          `No timing records were written. See ${join(outputDir, 'gate-report.md')}`,
      )
      for (const check of error.report.checks.filter((entry) => entry.status === 'fail')) {
        console.error(`  - ${check.name}: ${check.error}`)
      }
      return 2
    }
    throw error
  }
}
