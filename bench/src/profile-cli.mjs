// `profile` command: gate first, then capture sign/verify CPU profiles for each
// headline participant. Profiles are diagnostic and never used in rankings.
import { existsSync, mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { captureEnvironment } from './environment.mjs'
import { validateFixtures } from './fixtures.mjs'
import { GateFailure, runGate } from './gate/index.mjs'
import { generateOutputs } from './output/index.mjs'
import { loadResults } from './output/writers.mjs'
import { resolveParticipants } from './participants.mjs'
import { runProfiles } from './profile.mjs'
import { writeJsonAtomic } from './util/fs.mjs'

export async function runProfileCommand(config) {
  const outputDir = resolve(config.outputDir)
  mkdirSync(outputDir, { recursive: true })
  const log = (message) => console.log(message)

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

  let gateReport
  try {
    gateReport = await runGate({
      adapters: resolved.adapters,
      fixtures: validateFixtures(),
      environment,
      provenance: resolved.provenance,
      environmentId: config.environmentId,
      replicaId: config.replicaId,
      outputDir,
    })
  } catch (error) {
    if (error instanceof GateFailure) {
      console.error(`Correctness gate failed; refusing to profile. See ${join(outputDir, 'gate-report.md')}`)
      return 2
    }
    throw error
  }

  const requestedOperations = config.operation === 'all' ? ['sign', 'verify'] : [config.operation]
  const profiles = await runProfiles({
    adapters: resolved.adapters,
    loaders: resolved.loaders,
    outputDir,
    environmentId: config.environmentId,
    replicaId: config.replicaId,
    protocols: config.protocol === 'both' ? null : [config.protocol],
    operations: requestedOperations.filter((operation) => operation !== 'keygen'),
    log,
  })
  log(`Captured ${profiles.length} profiles under ${join(outputDir, 'profiles')}`)

  const resultsPath = join(outputDir, 'results.jsonl')
  if (existsSync(resultsPath)) {
    const records = loadResults(outputDir)
    if (records.length > 0) {
      await generateOutputs({
        outputDir,
        records,
        environments: [environment],
        provenance: resolved.provenance,
        gateReports: [gateReport],
        profiles,
        complete: true,
      })
      log(`Regenerated ${join(outputDir, 'report.md')} with profile links`)
    }
  }
  return 0
}
