import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import {
  DEFAULT_FIXTURE_ROOT,
  FIXTURE_FILES,
  FixtureError,
  buildManifest,
  canonicalMessage,
  sha256,
  validateFixtures,
} from '../src/fixtures.mjs'

test('validates the checked-in fixture set and manifest', () => {
  const fixtures = validateFixtures()
  assert.equal(fixtures.manifest.fixtureSet, 'paseto-benchmark-v1')
  assert.deepEqual(
    fixtures.payloads.sizes.map((payload) => payload.label),
    ['0 B', '64 B', '256 B', '1 KiB', '4 KiB', '16 KiB', '32 KiB', '44 KiB'],
  )
  assert.equal(fixtures.footer, 'paseto-wasm-benchmark-footer-v1')
  for (const version of ['v3', 'v4']) {
    for (const field of ['secretHex', 'publicHex', 'secretJwk', 'publicJwk', 'secretPaserk', 'publicPaserk']) {
      assert.ok(fixtures.keys[version][field], `${version}.${field} is present`)
    }
  }
})

test('canonical message order is core claims then extras alphabetically', () => {
  const fixtures = validateFixtures()
  const message = canonicalMessage(fixtures.claims, fixtures.payloads.sizes[0])
  const parsed = JSON.parse(message)
  assert.deepEqual(Object.keys(parsed).slice(0, 7), ['exp', 'iat', 'nbf', 'aud', 'sub', 'iss', 'jti'])
  assert.deepEqual(Object.keys(parsed).slice(7), ['data', 'role', 'scope'])
})

test('a modified fixture fails with the changed file and hashes', () => {
  const root = mkdtempSync(join(tmpdir(), 'paseto-fixtures-'))
  try {
    for (const file of FIXTURE_FILES) {
      copyFileSync(join(DEFAULT_FIXTURE_ROOT, file), join(root, file))
    }
    copyFileSync(join(DEFAULT_FIXTURE_ROOT, 'manifest.json'), join(root, 'manifest.json'))
    const claims = JSON.parse(readFileSync(join(root, 'claims.json'), 'utf8'))
    claims.role = 'changed'
    writeFileSync(join(root, 'claims.json'), `${JSON.stringify(claims, null, 2)}\n`)

    assert.throws(
      () => validateFixtures(root),
      (error) => {
        assert.ok(error instanceof FixtureError)
        assert.equal(error.details.file, 'claims.json')
        assert.match(error.message, /expected [0-9a-f]+, got [0-9a-f]+/)
        return true
      },
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('manifest message hashes match canonical bytes', () => {
  const fixtures = validateFixtures()
  for (const payload of fixtures.payloads.sizes) {
    const message = canonicalMessage(fixtures.claims, payload)
    const manifestMessage = fixtures.manifest.messages.find((entry) => entry.id === payload.id)
    assert.equal(manifestMessage.messageBytes, Buffer.byteLength(message, 'utf8'))
    assert.equal(manifestMessage.sha256, sha256(message))
  }
})

test('buildManifest is deterministic', () => {
  assert.deepEqual(buildManifest(), buildManifest())
})
