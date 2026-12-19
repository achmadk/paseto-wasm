import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { buildSchedule } from '../src/runner/scheduler.mjs'
import { defaultConfig } from '../src/config.mjs'
import { loadFixtures } from './helpers.mjs'
import { createFakeAdapter } from './fake-adapters.mjs'

const fixtures = loadFixtures()

function config(overrides = {}) {
  return defaultConfig({
    payloadSizes: ['0', '64'],
    repetitions: 2,
    protocol: 'both',
    operation: 'sign',
    measure: 'latency',
    mode: 'warm',
    ...overrides,
  })
}

test('the same seed reproduces the same interleaved schedule', () => {
  const adapters = [createFakeAdapter('alpha'), createFakeAdapter('beta'), createFakeAdapter('gamma')]
  const first = buildSchedule(config({ seed: 7 }), fixtures, adapters)
  const second = buildSchedule(config({ seed: 7 }), fixtures, adapters)
  assert.deepEqual(
    first.schedule.map((entry) => entry.blockId),
    second.schedule.map((entry) => entry.blockId),
  )
  assert.deepEqual(first.metadata.blockGroups, second.metadata.blockGroups)
})

test('a different seed changes the participant order', () => {
  const adapters = [createFakeAdapter('alpha'), createFakeAdapter('beta'), createFakeAdapter('gamma')]
  const first = buildSchedule(config({ seed: 1 }), fixtures, adapters)
  const second = buildSchedule(config({ seed: 2 }), fixtures, adapters)
  assert.notDeepEqual(
    first.metadata.blockGroups.map((group) => group.order),
    second.metadata.blockGroups.map((group) => group.order),
  )
})

test('each block group contains every capable participant and key tier exactly once', () => {
  const adapters = [createFakeAdapter('alpha'), createFakeAdapter('beta'), createFakeAdapter('gamma')]
  const { metadata } = buildSchedule(config(), fixtures, adapters)
  for (const group of metadata.blockGroups) {
    assert.equal(new Set(group.order).size, group.order.length)
    assert.equal(new Set(group.order.map((entry) => entry.split(':')[0])).size, 3)
    assert.ok(group.order.length >= 3)
  }
})

test('capability gaps never receive scheduled blocks', () => {
  const adapters = [
    createFakeAdapter('alpha'),
    createFakeAdapter('beta', { omitVersion: 'v3' }),
  ]
  const { schedule } = buildSchedule(config({ protocol: 'both' }), fixtures, adapters)
  assert.equal(schedule.some((entry) => entry.participant === 'beta' && entry.protocol === 'v3'), false)
  assert.ok(schedule.some((entry) => entry.participant === 'beta' && entry.protocol === 'v4'))
})

test('server measurements exclude key generation and use T3 only', () => {
  const adapters = [createFakeAdapter('alpha')]
  const { schedule } = buildSchedule(config({ measure: 'server', operation: 'all', repetitions: 1, payloadSizes: ['0'] }), fixtures, adapters)
  assert.ok(schedule.length > 0)
  assert.equal(schedule.every((entry) => entry.tier === 'T3'), true)
  assert.equal(schedule.some((entry) => entry.operation === 'keygen'), false)
})

test('normalized scheduler uses T2 and one block per concurrency level and key tier', () => {
  const adapters = [createFakeAdapter('alpha')]
  const { schedule } = buildSchedule(config({ measure: 'concurrency', repetitions: 1, payloadSizes: ['0'] }), fixtures, adapters)
  const byFamily = new Map()
  for (const entry of schedule) {
    const key = `${entry.protocol}:${entry.keyTier}`
    if (!byFamily.has(key)) byFamily.set(key, [])
    byFamily.get(key).push(entry.concurrency)
  }
  assert.deepEqual(
    [...byFamily.values()].every((levels) => [...levels].sort((left, right) => left - right).join(',') === '1,4,16,64'),
    true,
  )
  assert.equal(byFamily.size, 3)
  assert.equal(schedule.every((entry) => entry.tier === 'T2'), true)
})
