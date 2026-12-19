// Registry provenance resolution.
//
// A headline participant is only valid if it resolves to an exact published
// version installed from the registry into a fresh project. Local paths,
// workspace links, and git checkouts fail before timing.
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { execa } from 'execa'

export const LOCAL_SPECIFIER_PATTERN = /^(?:file:|link:|workspace:|portal:|git\+|git:|github:|ssh:\/\/|\.{0,2}\/)/i
export const PACKAGE_NAME_PATTERN = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/
export const HASHED_EXTENSIONS = ['.wasm', '.d.ts']

export class ProvenanceError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'ProvenanceError'
    this.exitCode = 3
    this.details = details
  }
}

export function isLocalSpecifier(specifier) {
  return typeof specifier !== 'string' || LOCAL_SPECIFIER_PATTERN.test(specifier.trim())
}

export function assertPublishedSpec(name, version) {
  if (isLocalSpecifier(name) || !PACKAGE_NAME_PATTERN.test(name)) {
    throw new ProvenanceError(`Participant ${name} resolves to a local path or git specifier`)
  }
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new ProvenanceError(`Participant ${name} does not pin an exact registry version: ${version}`)
  }
}

export function parseNpmView(output, expectedName, expectedVersion) {
  let parsed
  try {
    parsed = JSON.parse(output)
  } catch (error) {
    throw new ProvenanceError(`Could not parse npm view output for ${expectedName}@${expectedVersion}: ${error.message}`)
  }
  const record = Array.isArray(parsed) ? parsed[parsed.length - 1] : parsed
  const version = record.version
  const integrity = record['dist.integrity'] ?? record.dist?.integrity
  const tarball = record['dist.tarball'] ?? record.dist?.tarball
  if (version !== expectedVersion) {
    throw new ProvenanceError(
      `Registry resolved ${expectedName}@${version ?? 'unknown'}, expected ${expectedVersion}`,
      { name: expectedName, expectedVersion, actualVersion: version },
    )
  }
  if (!integrity || !tarball) {
    throw new ProvenanceError(`Registry record for ${expectedName}@${expectedVersion} lacks integrity or tarball`)
  }
  if (isLocalSpecifier(tarball)) {
    throw new ProvenanceError(`Registry tarball for ${expectedName}@${expectedVersion} is not an HTTP(S) artifact`)
  }
  return { name: expectedName, version, integrity, tarball }
}

export async function resolveRegistryPackage(name, version, { exec = execa } = {}) {
  assertPublishedSpec(name, version)
  const result = await exec(
    'npm',
    ['view', `${name}@${version}`, 'version', 'dist.integrity', 'dist.tarball', '--json'],
    { reject: true },
  )
  return parseNpmView(result.stdout, name, version)
}

function walkFiles(root, directory = root) {
  const files = []
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const absolute = join(directory, entry.name)
    if (entry.isDirectory()) {
      files.push(...walkFiles(root, absolute))
    } else if (entry.isFile()) {
      files.push(absolute)
    }
  }
  return files
}

export function hashShippedFiles(packageDir) {
  const files = walkFiles(packageDir)
    .map((absolute) => {
      const relative = absolute.slice(packageDir.length + 1)
      const contents = readFileSync(absolute)
      return {
        path: relative,
        bytes: statSync(absolute).size,
        sha256: createHash('sha256').update(contents).digest('hex'),
      }
    })
    .sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
  const hashed = files.filter((file) => HASHED_EXTENSIONS.some((extension) => file.path.endsWith(extension)))
  return { files, hashed }
}

export function assertInstalledProvenance(packageDir, { name, version }) {
  const manifest = JSON.parse(readFileSync(join(packageDir, 'package.json'), 'utf8'))
  if (manifest.name !== name) {
    throw new ProvenanceError(`Installed package name ${manifest.name} does not match ${name}`)
  }
  if (manifest.version !== version) {
    throw new ProvenanceError(`Installed package version ${manifest.version} does not match ${version}`)
  }
  const lockPath = join(packageDir, '..', '..', 'package-lock.json')
  try {
    const lock = JSON.parse(readFileSync(lockPath, 'utf8'))
    for (const [entryPath, entry] of Object.entries(lock.packages ?? {})) {
      if (entryPath.endsWith(`node_modules/${name}`) || entryPath === `node_modules/${name}`) {
        if (isLocalSpecifier(entry.resolved) || isLocalSpecifier(entry.from)) {
          throw new ProvenanceError(`Installed ${name} resolved through a local, link, or git specifier`)
        }
      }
    }
  } catch (error) {
    if (error instanceof ProvenanceError) throw error
    // The lockfile check is supplementary; a missing lockfile does not make a
    // freshly installed registry artifact local.
  }
  return manifest
}

export async function installPublishedPackage({
  participant,
  name,
  version,
  root = mkdtempSync(join(tmpdir(), `paseto-bench-${basename(participant ?? name)}-`)),
  exec = execa,
} = {}) {
  assertPublishedSpec(name, version)
  mkdirSync(root, { recursive: true })
  writeFileSync(
    join(root, 'package.json'),
    `${JSON.stringify({ name: `paseto-bench-install-${basename(name)}`, private: true, version: '1.0.0' }, null, 2)}\n`,
  )
  const resolution = await resolveRegistryPackage(name, version, { exec })
  await exec(
    'npm',
    ['install', '--ignore-scripts', '--no-audit', '--no-fund', `${name}@${version}`],
    { cwd: root, reject: true },
  )
  const packageDir = join(root, 'node_modules', ...name.split('/'))
  const manifest = assertInstalledProvenance(packageDir, { name, version })
  return {
    participant: participant ?? name,
    packageName: name,
    version: manifest.version,
    integrity: resolution.integrity,
    tarball: resolution.tarball,
    installedPath: packageDir,
    installRoot: root,
    files: hashShippedFiles(packageDir),
  }
}

export function provenanceSummary(record) {
  return {
    participant: record.participant,
    packageName: record.packageName,
    version: record.version,
    integrity: record.integrity,
    tarball: record.tarball,
    installedPath: record.installedPath,
    hashed: record.files.hashed,
  }
}
