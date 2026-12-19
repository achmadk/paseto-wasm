import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { ConfigError, DEFAULT_PAYLOAD_SIZES, defaultConfig, resolvePayloadIds, validateConfig } from '../src/config.mjs'
import { loadFixtures } from './helpers.mjs'

test('default config validates', () => {
  const config = validateConfig(defaultConfig())
  assert.equal(config.environmentId, 'local-dev')
  assert.deepEqual(config.payloadSizes, DEFAULT_PAYLOAD_SIZES)
  assert.equal(config.protocol, 'both')
})

test('invalid environment ID names the field', () => {
  assert.throws(
    () => validateConfig(defaultConfig({ environmentId: 'INVALID ENV' })),
    (error) => error instanceof ConfigError && error.field === 'environmentId',
  )
})

test('invalid protocol and repetitions name their fields', () => {
  assert.throws(
    () => validateConfig(defaultConfig({ protocol: 'v2' })),
    (error) => error instanceof ConfigError && error.field === 'protocol',
  )
  assert.throws(
    () => validateConfig(defaultConfig({ repetitions: 0 })),
    (error) => error instanceof ConfigError && error.field === 'repetitions',
  )
})

test('unknown payload ids are rejected against fixtures', () => {
  const fixtures = loadFixtures()
  assert.deepEqual(resolvePayloadIds(fixtures, ['0', '1024']), ['0', '1024'])
  assert.throws(
    () => resolvePayloadIds(fixtures, ['999999']),
    (error) => error instanceof ConfigError && error.field === 'payloadSizes',
  )
})
