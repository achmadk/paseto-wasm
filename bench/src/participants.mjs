// Participant resolution.
//
// Published runs install every headline participant from the registry into a
// fresh temporary project. Local runs are explicit, use the repository build,
// and are always labeled non-headline.
import { resolve } from 'node:path'
import { createAdapter, adapterDefinition, ADAPTER_DEFINITIONS } from '../adapters/index.mjs'
import { createLocalLoader, createPackageLoader } from './loader.mjs'
import { installPublishedPackage, provenanceSummary } from './provenance.mjs'
import { checkReleaseGate } from './release-gate.mjs'

export const BENCH_ROOT = resolve(import.meta.dirname, '..')

export class ParticipantError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'ParticipantError'
    this.exitCode = 3
    this.details = details
  }
}

function localProvenance(participant, definition) {
  return {
    participant,
    packageName: definition.packageName,
    version: definition.version,
    integrity: 'local-build',
    tarball: null,
    local: true,
    source: 'local-build',
    hashed: [],
  }
}

async function resolvePublished(config, log) {
  const release = await checkReleaseGate()
  log(`Release gate: paseto-wasm@${release.version} installed from ${release.tarball}`)

  const adapters = []
  const provenance = []
  const loaders = {}
  for (const participant of config.participants) {
    const definition = adapterDefinition(participant)
    if (participant === 'paseto-wasm') {
      const load = createPackageLoader(release.installRoot)
      adapters.push(await createAdapter(participant, { load, localBuild: false }))
      provenance.push(release.provenance)
      loaders[participant] = { kind: 'published', installRoot: release.installRoot }
      continue
    }
    const installed = await installPublishedPackage({
      participant,
      name: definition.packageName,
      version: definition.version,
    })
    log(`Installed ${definition.packageName}@${installed.version} (${installed.integrity})`)
    const load = createPackageLoader(installed.installRoot)
    adapters.push(await createAdapter(participant, { load, localBuild: false }))
    provenance.push(provenanceSummary(installed))
    loaders[participant] = { kind: 'published', installRoot: installed.installRoot }
  }
  return { adapters, provenance, loaders, release }
}

async function resolveLocal(config, log) {
  const local = createLocalLoader(resolve(BENCH_ROOT, '..'))
  const packages = createPackageLoader(BENCH_ROOT)
  const adapters = []
  const provenance = []
  const loaders = {}
  for (const participant of config.participants) {
    const definition = adapterDefinition(participant)
    const isWasm = participant === 'paseto-wasm'
    adapters.push(await createAdapter(participant, {
      load: isWasm ? local : packages,
      localBuild: isWasm,
    }))
    provenance.push(localProvenance(participant, definition))
    loaders[participant] = isWasm ? { kind: 'local' } : { kind: 'package', installRoot: BENCH_ROOT }
  }
  log('Local mode: paseto-wasm is the repository pkg/ build; results are non-headline.')
  return { adapters, provenance, loaders, release: null }
}

export async function resolveParticipants(config, { log = console.log } = {}) {
  if (config.localBuild) return resolveLocal(config, log)
  if (!config.participants.length) throw new ParticipantError('No participants selected')
  const missing = config.participants.filter((participant) => !ADAPTER_DEFINITIONS[participant])
  if (missing.length) throw new ParticipantError(`Unknown participants: ${missing.join(', ')}`)
  return resolvePublished(config, log)
}
