import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { GateFailure, runGate } from '../src/gate/index.mjs'
import { loadFixtures } from './helpers.mjs'
import { createFakeAdapter, createFakeAdapters } from './fake-adapters.mjs'

const fixtures = loadFixtures()

async function runWith(adapters, outputDir) {
  return runGate({
    adapters,
    fixtures,
    environmentId: 'test-env',
    replicaId: 'r1',
    outputDir,
    now: () => new Date('2026-12-08T00:00:00Z'),
  })
}

function gateDir() {
  return mkdtempSync(join(tmpdir(), 'paseto-gate-'))
}

function checkByName(report, fragment) {
  return report.checks.find((entry) => entry.name === fragment)
}

test('passing fake adapters exit cleanly and write no timing records', async () => {
  const dir = gateDir()
  try {
    const report = await runWith(createFakeAdapters(), dir)
    assert.equal(report.passed, true)
    assert.ok(report.summary.total > 0)
    assert.ok(existsSync(join(dir, 'gate-report.json')))
    assert.ok(existsSync(join(dir, 'gate-report.md')))
    assert.equal(existsSync(join(dir, 'results.jsonl')), false)
    assert.equal(existsSync(join(dir, 'results.json')), false)
    const markdown = readFileSync(join(dir, 'gate-report.md'), 'utf8')
    assert.match(markdown, /Correctness Gate Report/)
    assert.match(markdown, /Capability Matrix/)
    assert.match(markdown, /Cross-Verification/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

const failureCases = [
  ['keygen', { alpha: { failKeygen: true } }, 'keygen:v4:alpha'],
  ['sign', { alpha: { failSign: true } }, 'sign:v4:alpha:default'],
  ['verify', { alpha: { failVerify: true } }, 'verify:v4:alpha:default'],
  ['cross-verification', { beta: { rejectProducer: true } }, 'cross:v4:alpha:default->beta'],
  ['byte equality', { beta: { corruptV4: true } }, 'byte-equality:v4'],
  ['tamper rejection', { alpha: { acceptExpired: true } }, 'tamper:v4:expired:alpha'],
  ['64 KiB boundary', { gamma: { hugeToken: true } }, 'boundary:v4:gamma:44KiB'],
]

for (const [label, mutations, checkName] of failureCases) {
  test(`${label} failure aborts with exit code 2 and no timing records`, async () => {
    const dir = gateDir()
    try {
      await assert.rejects(
        runWith(createFakeAdapters(mutations), dir),
        (error) => {
          assert.ok(error instanceof GateFailure)
          assert.equal(error.exitCode, 2)
          assert.match(error.message, /Correctness gate failed/)
          const failed = error.report.checks.find((entry) => entry.name === checkName)
          assert.ok(failed, `expected failed check ${checkName}`)
          assert.equal(failed.status, 'fail')
          return true
        },
      )
      assert.equal(existsSync(join(dir, 'gate-report.json')), true)
      assert.equal(existsSync(join(dir, 'results.jsonl')), false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
}

test('capability gaps are recorded and never reported as timings', async () => {
  const dir = gateDir()
  try {
    const adapters = [
      createFakeAdapter('alpha'),
      createFakeAdapter('beta', { omitVersion: 'v3' }),
      createFakeAdapter('gamma', { omitOperation: 'sign' }),
    ]
    const report = await runWith(adapters, dir)
    const beta = report.capabilityMatrix.find((row) => row.participant === 'beta')
    const gamma = report.capabilityMatrix.find((row) => row.participant === 'gamma')
    assert.deepEqual(beta.gaps, ['v3'])
    assert.deepEqual(beta.versions, ['v4'])
    assert.equal(gamma.operations.includes('sign'), false)
    assert.equal(report.checks.some((entry) => entry.name.includes('sign:v3:beta')), false)
    assert.equal(report.checks.some((entry) => entry.name.includes('sign:v4:gamma')), false)
    assert.ok(report.crossVerification.some((row) => row.result === 'capability-gap'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('an interrupted gate preserves the failure report for inspection', async () => {
  const dir = gateDir()
  try {
    const broken = createFakeAdapter('alpha', { failVerify: true })
    await assert.rejects(runWith([broken], dir), GateFailure)
    const report = JSON.parse(readFileSync(join(dir, 'gate-report.json'), 'utf8'))
    assert.equal(report.passed, false)
    assert.ok(report.checks.some((entry) => entry.status === 'fail'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
