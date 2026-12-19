import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import {
  AdapterContractError,
  assertAdapter,
  capabilityMatrix,
  defaultTier,
  supports,
  validateCapabilities,
} from '../adapters/contract.mjs'

function validAdapter(overrides = {}) {
  return {
    id: 'fake',
    packageName: 'fake',
    packageVersion: '1.0.0',
    capabilities() {
      return {
        versions: ['v3', 'v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v3: ['stateful', 'stateless'], v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
    async createKeys() {},
    async importKeys() {},
    async sign() {},
    async verify() {},
    ...overrides,
  }
}

test('accepts a complete adapter and exposes a capability matrix', () => {
  const adapter = assertAdapter(validAdapter())
  const matrix = capabilityMatrix([adapter])
  assert.equal(matrix[0].participant, 'fake')
  assert.deepEqual(matrix[0].gaps, [])
  assert.equal(matrix[0].keyTiers.v3.length, 2)
})

test('rejects an adapter missing a required method', () => {
  const adapter = validAdapter()
  delete adapter.sign
  assert.throws(
    () => assertAdapter(adapter),
    (error) => error instanceof AdapterContractError && /required method sign/.test(error.message),
  )
})

test('rejects capabilities with an unknown version or missing field', () => {
  assert.throws(
    () => validateCapabilities({
      versions: ['v2'],
      operations: ['sign'],
      keyTiers: { v2: ['default'] },
      serialization: ['string'],
      sync: true,
      claimValidation: true,
    }),
    AdapterContractError,
  )
  assert.throws(
    () => validateCapabilities({
      versions: ['v4'],
      operations: ['sign'],
      keyTiers: { v4: ['default'] },
      serialization: ['string'],
      sync: true,
    }),
    /claimValidation/,
  )
})

test('supports returns false for a capability gap instead of a time', () => {
  const v4Only = validAdapter({
    capabilities() {
      return {
        versions: ['v4'],
        operations: ['sign', 'verify'],
        keyTiers: { v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
  })
  assert.equal(supports(v4Only, 'v3', 'sign'), false)
  assert.equal(supports(v4Only, 'v4', 'sign'), true)
  assert.equal(defaultTier(v4Only, 'v4'), 'default')
})
