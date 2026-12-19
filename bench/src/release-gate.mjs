// paseto-wasm 2.1.0 release gate.
//
// The benchmark headline cannot start until the exact version resolves from
// the registry and every declared entry point installs and is present.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { installPublishedPackage, provenanceSummary, resolveRegistryPackage } from './provenance.mjs'

export const REQUIRED_RELEASE_VERSION = '2.1.0'
export const REQUIRED_ENTRY_POINTS = ['.', './v3', './v4', './v5', './v6']

export class ReleaseGateError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'ReleaseGateError'
    this.exitCode = 3
    this.details = details
  }
}

export function assertReleaseEntryPoints(packageDir) {
  const manifest = JSON.parse(readFileSync(join(packageDir, 'package.json'), 'utf8'))
  const entries = {}
  for (const entry of REQUIRED_ENTRY_POINTS) {
    const config = manifest.exports?.[entry]
    if (!config) {
      throw new ReleaseGateError(`paseto-wasm release is missing export ${entry}`)
    }
    entries[entry] = {}
    for (const field of ['import', 'require', 'types']) {
      const relative = config[field]
      if (!relative || !existsSync(join(packageDir, relative))) {
        throw new ReleaseGateError(`paseto-wasm release entry ${entry} is missing its ${field} file`)
      }
      entries[entry][field] = relative
    }
  }
  return entries
}

export async function checkReleaseGate({
  version = REQUIRED_RELEASE_VERSION,
  resolve = resolveRegistryPackage,
  install = installPublishedPackage,
  root,
} = {}) {
  let resolution
  try {
    resolution = await resolve('paseto-wasm', version)
  } catch (error) {
    throw new ReleaseGateError(
      `paseto-wasm@${version} is not available from the registry; publishing it is a prerequisite for a headline run. ${error.message}`,
      { version, cause: error.message },
    )
  }

  let installed
  try {
    installed = await install({ participant: 'paseto-wasm', name: 'paseto-wasm', version, root })
  } catch (error) {
    throw new ReleaseGateError(`paseto-wasm@${version} could not be installed from the registry: ${error.message}`, {
      version,
      cause: error.message,
    })
  }

  const entryPoints = assertReleaseEntryPoints(installed.installedPath)
  return {
    passed: true,
    version,
    integrity: resolution.integrity,
    tarball: resolution.tarball,
    entryPoints,
    provenance: provenanceSummary(installed),
    installedPath: installed.installedPath,
    installRoot: installed.installRoot,
  }
}
