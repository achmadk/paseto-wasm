// Canonical fixture loading and hash validation.
//
// The fixtures are immutable inputs to the benchmark. A changed byte in any
// fixture must fail before measurement so two runs cannot silently compare
// different work.
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const FIXTURE_SCHEMA_VERSION = 1
export const CORE_CLAIMS = ['exp', 'iat', 'nbf', 'aud', 'sub', 'iss', 'jti']
export const FIXTURE_FILES = ['keys.json', 'claims.json', 'payloads.json', 'footer.txt']
export const FOOTER_LIMIT_BYTES = 1024

export const DEFAULT_FIXTURE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures')

export class FixtureError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'FixtureError'
    this.details = details
  }
}

export function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

function parseJson(buffer, file) {
  try {
    return JSON.parse(buffer.toString('utf8'))
  } catch (error) {
    throw new FixtureError(`Fixture ${file} is not valid JSON: ${error.message}`, { file })
  }
}

export function readFixtureSources(root = DEFAULT_FIXTURE_ROOT) {
  const sources = {}
  for (const file of FIXTURE_FILES) {
    sources[file] = readFileSync(join(root, file))
  }
  return {
    root,
    keys: parseJson(sources['keys.json'], 'keys.json'),
    claims: parseJson(sources['claims.json'], 'claims.json'),
    payloads: parseJson(sources['payloads.json'], 'payloads.json'),
    footer: sources['footer.txt'].toString('utf8'),
    raw: sources,
  }
}

export function canonicalMessage(claims, payload) {
  if (payload === null || typeof payload !== 'object' || typeof payload.data !== 'string') {
    throw new FixtureError('Payload entry must contain a string data field')
  }
  for (const claim of CORE_CLAIMS) {
    if (!(claim in claims)) {
      throw new FixtureError(`Canonical claims are missing required claim ${claim}`)
    }
  }

  const extras = Object.keys(claims)
    .filter((claim) => !CORE_CLAIMS.includes(claim))
    .concat('data')
    .sort()

  const ordered = {}
  for (const claim of CORE_CLAIMS) ordered[claim] = claims[claim]
  for (const claim of extras) ordered[claim] = claim === 'data' ? payload.data : claims[claim]
  return JSON.stringify(ordered)
}

export function buildManifest(root = DEFAULT_FIXTURE_ROOT) {
  const source = readFixtureSources(root)
  validateSources(source)

  const fixtures = {}
  for (const file of FIXTURE_FILES) {
    fixtures[file] = {
      bytes: source.raw[file].length,
      sha256: sha256(source.raw[file]),
    }
  }

  const messages = source.payloads.sizes.map((payload) => {
    const message = canonicalMessage(source.claims, payload)
    return {
      id: payload.id,
      label: payload.label,
      dataBytes: payload.dataBytes,
      messageBytes: Buffer.byteLength(message, 'utf8'),
      sha256: sha256(message),
    }
  })

  return {
    schemaVersion: FIXTURE_SCHEMA_VERSION,
    fixtureSet: 'paseto-benchmark-v1',
    claimOrder: CORE_CLAIMS,
    footerBytes: Buffer.byteLength(source.footer, 'utf8'),
    fixtures,
    messages,
  }
}

export function writeManifest(root = DEFAULT_FIXTURE_ROOT) {
  const manifest = buildManifest(root)
  writeFileSync(join(root, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`)
  return manifest
}

function validateSources(source) {
  if (source.keys.schemaVersion !== FIXTURE_SCHEMA_VERSION) {
    throw new FixtureError('keys.json schemaVersion does not match the fixture schema')
  }
  for (const version of ['v3', 'v4']) {
    const key = source.keys[version]
    if (!key) throw new FixtureError(`keys.json is missing ${version}`)
    for (const field of ['secretHex', 'publicHex', 'secretJwk', 'publicJwk', 'secretPaserk', 'publicPaserk']) {
      if (typeof key[field] !== 'string' && typeof key[field] !== 'object') {
        throw new FixtureError(`keys.json ${version}.${field} is missing`)
      }
      if (typeof key[field] === 'string' && key[field].length === 0) {
        throw new FixtureError(`keys.json ${version}.${field} is empty`)
      }
    }
  }

  if (source.payloads.schemaVersion !== FIXTURE_SCHEMA_VERSION) {
    throw new FixtureError('payloads.json schemaVersion does not match the fixture schema')
  }
  if (!Array.isArray(source.payloads.sizes) || source.payloads.sizes.length === 0) {
    throw new FixtureError('payloads.json must contain a non-empty sizes array')
  }
  const seen = new Set()
  for (const payload of source.payloads.sizes) {
    if (!payload.id || seen.has(payload.id)) {
      throw new FixtureError(`payloads.json has a missing or duplicate id: ${payload.id}`)
    }
    seen.add(payload.id)
    if (!Number.isInteger(payload.dataBytes) || payload.dataBytes < 0) {
      throw new FixtureError(`payloads.json ${payload.id} has an invalid dataBytes value`)
    }
    if (Buffer.byteLength(payload.data, 'utf8') !== payload.dataBytes) {
      throw new FixtureError(`payloads.json ${payload.id} dataBytes does not match the data length`)
    }
  }

  const footerBytes = Buffer.byteLength(source.footer, 'utf8')
  if (footerBytes === 0 || footerBytes > FOOTER_LIMIT_BYTES) {
    throw new FixtureError(`footer.txt must be between 1 and ${FOOTER_LIMIT_BYTES} bytes`)
  }
}

export function validateFixtures(root = DEFAULT_FIXTURE_ROOT) {
  const source = readFixtureSources(root)
  validateSources(source)
  let manifest
  try {
    manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'))
  } catch (error) {
    throw new FixtureError(`Could not read manifest.json: ${error.message}`, { file: 'manifest.json' })
  }

  if (manifest.schemaVersion !== FIXTURE_SCHEMA_VERSION) {
    throw new FixtureError(`manifest.json schemaVersion ${manifest.schemaVersion} is not ${FIXTURE_SCHEMA_VERSION}`)
  }

  for (const file of FIXTURE_FILES) {
    const expected = manifest.fixtures?.[file]?.sha256
    const actual = sha256(source.raw[file])
    if (!expected) {
      throw new FixtureError(`manifest.json has no hash for ${file}`, { file })
    }
    if (expected !== actual) {
      throw new FixtureError(
        `Fixture ${file} changed: expected ${expected}, got ${actual}`,
        { file, expected, actual },
      )
    }
  }

  if (manifest.footerBytes !== Buffer.byteLength(source.footer, 'utf8')) {
    throw new FixtureError('manifest.json footer byte count does not match footer.txt')
  }

  const messages = new Map()
  for (const payload of source.payloads.sizes) {
    const message = canonicalMessage(source.claims, payload)
    const expected = manifest.messages?.find((entry) => entry.id === payload.id)
    if (!expected) {
      throw new FixtureError(`manifest.json has no message hash for payload ${payload.id}`)
    }
    const actualHash = sha256(message)
    const actualBytes = Buffer.byteLength(message, 'utf8')
    if (expected.sha256 !== actualHash || expected.messageBytes !== actualBytes) {
      throw new FixtureError(
        `Canonical message ${payload.id} changed: expected ${expected.messageBytes} bytes/${expected.sha256}, got ${actualBytes} bytes/${actualHash}`,
        { file: `payloads.json#${payload.id}`, expected: expected.sha256, actual: actualHash },
      )
    }
    messages.set(payload.id, message)
  }

  return {
    ...source,
    manifest,
    messages,
  }
}

export function payloadById(fixtures, id) {
  const payload = fixtures.payloads.sizes.find((entry) => entry.id === String(id))
  if (!payload) throw new FixtureError(`Unknown payload size id ${id}`)
  return payload
}
