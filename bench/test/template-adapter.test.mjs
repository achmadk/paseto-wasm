import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { createTemplateAdapter } from '../adapters/examples/template.mjs'
import { capabilityMatrix } from '../adapters/contract.mjs'
import { createPackageLoader } from '../src/loader.mjs'
import { BENCH_ROOT } from '../src/participants.mjs'
import { loadFixtures } from './helpers.mjs'

const fixtures = loadFixtures()

test('the documented adapter template passes contract and round-trip conformance', async () => {
  const adapter = await createTemplateAdapter({
    load: createPackageLoader(BENCH_ROOT),
    packageVersion: '0.0.0-test',
  })
  const keys = await adapter.importKeys('v4', fixtures.keys.v4)
  const message = fixtures.messages.get('0')
  const token = await adapter.sign('v4', keys, message, fixtures.footer, null, 'default')
  assert.match(token, /^v4\.public\./)
  assert.equal(await adapter.verify('v4', keys, token, fixtures.footer, null, {
    tier: 'default',
    validateClaims: true,
  }), message)

  const [row] = capabilityMatrix([adapter])
  assert.deepEqual(row.gaps, ['v3'])
  assert.deepEqual(row.keyTiers, { v4: ['default'] })
})
