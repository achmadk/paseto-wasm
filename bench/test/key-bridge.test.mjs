import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { bridgeFixtureKeys, keyBridgePlan, keyRepresentation } from '../src/key-bridge.mjs'
import { createAllTestAdapters, loadFixtures, localLoader } from './helpers.mjs'

const fixtures = loadFixtures()

test('raw hex and PASERK forms round-trip for v3 and v4', () => {
  const load = localLoader()
  for (const version of ['v3', 'v4']) {
    const bridge = bridgeFixtureKeys(version, fixtures.keys[version], { load })
    assert.equal(bridge.raw.secretHex, fixtures.keys[version].secretHex)
    assert.equal(bridge.raw.publicHex, fixtures.keys[version].publicHex)
    assert.equal(bridge.paserk.secretPaserk, fixtures.keys[version].secretPaserk)
    assert.equal(bridge.paserk.publicPaserk, fixtures.keys[version].publicPaserk)
  }
})

test('key bridge plan records setup-only conversions', () => {
  const plan = keyBridgePlan(['panva', 'paseto-kit', 'paseto-wasm'], 'v3')
  assert.equal(keyRepresentation('paseto-wasm'), 'hex')
  assert.deepEqual(plan.map((entry) => entry.keyRepresentation), ['paserk', 'paserk', 'hex'])
  assert.equal(plan[2].conversions[0].timing, 'setup')
  assert.ok(plan.every((entry) => entry.timedConversion === false))
})

test('sign with raw hex and verify with PASERK, then the reverse, for v3 and v4', async () => {
  const adapters = await createAllTestAdapters()
  const byId = Object.fromEntries(adapters.map((adapter) => [adapter.id, adapter]))
  const load = localLoader()
  const message = fixtures.messages.get('0')

  for (const version of ['v3', 'v4']) {
    const bridge = bridgeFixtureKeys(version, fixtures.keys[version], { load })
    const paserkKeys = await byId.panva.importKeys(version, fixtures.keys[version])
    const rawKeys = await byId['paseto-wasm'].importKeys(version, bridge.raw)
    const wasmTier = version === 'v3' ? 'stateful' : 'default'

    const rawToken = await byId['paseto-wasm'].sign(version, rawKeys, message, fixtures.footer, null, wasmTier)
    const verifiedByPaserk = await byId.panva.verify(version, paserkKeys, rawToken, fixtures.footer, null, { tier: 'default' })
    assert.equal(verifiedByPaserk, message)

    const paserkToken = await byId.panva.sign(version, paserkKeys, message, fixtures.footer, null, 'default')
    const verifiedByRaw = await byId['paseto-wasm'].verify(version, rawKeys, paserkToken, fixtures.footer, null, { tier: wasmTier })
    assert.equal(verifiedByRaw, message)
  }
})
