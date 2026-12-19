import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { capabilityMatrix, defaultTier, supports } from '../adapters/contract.mjs'
import { createAllTestAdapters, loadFixtures } from './helpers.mjs'

const fixtures = loadFixtures()
const adapters = await createAllTestAdapters()
const message = fixtures.messages.get('0')

function formatMatrix(matrix) {
  const lines = [
    'participant | versions | operations | tiers | sync | serialization',
    '--- | --- | --- | --- | --- | ---',
  ]
  for (const row of matrix) {
    const tiers = Object.entries(row.keyTiers).map(([version, values]) => `${version}:${values.join('/')}`).join(';')
    lines.push(`${row.participant} | ${row.versions.join(',')} | ${row.operations.join(',')} | ${tiers} | ${row.sync} | ${row.serialization.join(',')}`)
  }
  return lines.join('\n')
}

test('capability matrix is complete and printed for reviewers', () => {
  const matrix = capabilityMatrix(adapters)
  console.log(`\n${formatMatrix(matrix)}\n`)
  assert.equal(matrix.length, 3)
  assert.ok(matrix.every((row) => row.versions.length === 2))
  assert.ok(matrix.every((row) => row.operations.includes('sign') && row.operations.includes('verify')))
  assert.deepEqual(matrix.find((row) => row.participant === 'paseto-wasm').gaps, [])
})

test('every supported protocol/operation/tier combination round-trips', async () => {
  for (const adapter of adapters) {
    const capabilities = adapter.capabilities()
    for (const version of capabilities.versions) {
      const keys = await adapter.importKeys(version, fixtures.keys[version])
      const tiers = capabilities.keyTiers[version]

      for (const operation of ['keygen', 'sign', 'verify']) {
        assert.equal(supports(adapter, version, operation), true)
        if (operation === 'keygen') {
          const generated = await adapter.createKeys(version)
          assert.ok(generated, `${adapter.id} ${version} keygen returned keys`)
          continue
        }

        if (operation === 'sign') {
          for (const tier of tiers) {
            const token = await adapter.sign(version, keys, message, fixtures.footer, null, tier)
            assert.match(token, new RegExp(`^${version}\\.public\\.`))
            const verified = await adapter.verify(version, keys, token, fixtures.footer, null, { tier })
            assert.equal(verified, message)
          }
        }

        if (operation === 'verify') {
          const token = await adapter.sign(version, keys, message, fixtures.footer, null, defaultTier(adapter, version))
          for (const tier of tiers) {
            const verified = await adapter.verify(version, keys, token, fixtures.footer, null, { tier })
            assert.equal(verified, message)
          }
        }
      }
    }
  }
})

test('v3 stateful and stateless tiers produce mutually verifiable tokens', async () => {
  const wasm = adapters.find((adapter) => adapter.id === 'paseto-wasm')
  const keys = await wasm.importKeys('v3', fixtures.keys.v3)
  for (const signerTier of ['stateful', 'stateless']) {
    const token = await wasm.sign('v3', keys, message, fixtures.footer, null, signerTier)
    for (const verifierTier of ['stateful', 'stateless']) {
      const verified = await wasm.verify('v3', keys, token, fixtures.footer, null, { tier: verifierTier })
      assert.equal(verified, message)
    }
    for (const other of adapters.filter((adapter) => adapter.id !== 'paseto-wasm')) {
      const otherKeys = await other.importKeys('v3', fixtures.keys.v3)
      assert.equal(await other.verify('v3', otherKeys, token, fixtures.footer, null, { tier: 'default' }), message)
    }
  }
})

test('v4 tokens are byte-identical; v3 tokens are randomized but cross-verify', async () => {
  const v4Tokens = []
  for (const adapter of adapters) {
    const keys = await adapter.importKeys('v4', fixtures.keys.v4)
    v4Tokens.push(await adapter.sign('v4', keys, message, fixtures.footer, null, 'default'))
  }
  assert.equal(new Set(v4Tokens).size, 1, 'v4 signatures must be deterministic')

  let randomized = 0
  const v3Tokens = []
  for (const adapter of adapters) {
    const keys = await adapter.importKeys('v3', fixtures.keys.v3)
    const first = await adapter.sign('v3', keys, message, fixtures.footer, null, defaultTier(adapter, 'v3'))
    const second = await adapter.sign('v3', keys, message, fixtures.footer, null, defaultTier(adapter, 'v3'))
    if (first !== second) randomized += 1
    v3Tokens.push({ producer: adapter.id, token: first })
  }
  assert.ok(randomized > 0, 'at least one v3 implementation must use randomized ECDSA nonces')
  for (const { token } of v3Tokens) {
    for (const adapter of adapters) {
      const keys = await adapter.importKeys('v3', fixtures.keys.v3)
      assert.equal(
        await adapter.verify('v3', keys, token, fixtures.footer, null, { tier: defaultTier(adapter, 'v3') }),
        message,
      )
    }
  }
})
