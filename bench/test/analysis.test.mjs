import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { bootstrapCI, bootstrapFromRecords } from '../src/analyze/bootstrap.mjs'
import { aaNoiseFloor } from '../src/analyze/aa.mjs'
import { holmAdjust, pairwiseEquivalence, tost } from '../src/analyze/tost.mjs'
import { blockDiagnostics, unstableSummary } from '../src/analyze/diagnostics.mjs'
import { tieLabel } from '../src/analyze/ties.mjs'
import { syntheticRecord } from './synthetic-records.mjs'

function closeTo(actual, expected, tolerance, message) {
  assert.ok(Math.abs(actual - expected) <= tolerance, `${message}: expected ${expected} ± ${tolerance}, got ${actual}`)
}

test('hierarchical bootstrap returns a CI around a known mean and is deterministic', () => {
  const runs = [
    [[1, 2, 3], [4, 5, 6]],
    [[2, 3, 4], [5, 6, 7]],
  ]
  const first = bootstrapCI(runs, { resamples: 500, seed: 42 })
  const second = bootstrapCI(runs, { resamples: 500, seed: 42 })
  assert.deepEqual(first, second)
  closeTo(first.mean, 4, 0.001, 'mean')
  assert.ok(first.ciLow <= first.mean && first.mean <= first.ciHigh)
  assert.equal(first.design, 'hierarchical')
})

test('bootstrap handles skewed samples and a single-replica fallback', () => {
  const skewed = [[[1, 1, 1, 1, 1, 1, 1, 1, 1, 100]]]
  const result = bootstrapCI(skewed, { resamples: 500, seed: 7 })
  assert.equal(result.design, 'single-replica-fallback')
  assert.ok(result.reducedDesign)
  assert.ok(result.mean > 1)
  assert.ok(result.ciLow >= 1)
})

test('bootstrapFromRecords groups records by run and keeps the seed deterministic', () => {
  const records = [
    syntheticRecord({ runId: 'run-a', samples: [10, 11, 12] }),
    syntheticRecord({ runId: 'run-a', samples: [13, 14, 15], scheduleIndex: 1 }),
    syntheticRecord({ runId: 'run-b', samples: [20, 21, 22] }),
  ]
  const first = bootstrapFromRecords(records, { resamples: 300, seed: 9 })
  const second = bootstrapFromRecords(records, { resamples: 300, seed: 9 })
  assert.deepEqual(first, second)
  assert.equal(first.nRuns, 2)
  assert.equal(first.nBlocks, 3)
})

test('A/A noise floor is centered near zero for symmetric blocks', () => {
  const records = []
  for (let index = 0; index < 8; index += 1) {
    records.push(syntheticRecord({
      participant: 'paseto-wasm',
      blockId: `aa:${index}`,
      scheduleIndex: index,
      median: index % 2 === 0 ? 100 : 100,
      samples: [100, 100],
    }))
  }
  const aa = aaNoiseFloor(records, { seed: 1 })
  assert.ok(aa.samples > 0)
  closeTo(aa.meanLogRatio, 0, 1e-9, 'A/A mean log ratio')
  assert.equal(aa.mdeRelative, 0)
  assert.equal(aa.mdeAbsolute, 0)
})

test('A/A reports a positive MDE when block ratios vary across families', () => {
  const records = []
  let index = 0
  for (const [payloadBytes, values] of [
    [64, [100, 110, 110, 120, 100, 110, 110, 120]],
    [256, [100, 103, 103, 106, 100, 103, 103, 106]],
  ]) {
    for (const median of values) {
      records.push(syntheticRecord({
        participant: 'paseto-wasm',
        blockId: `aa:${payloadBytes}:${index}`,
        scheduleIndex: index,
        payloadBytes,
        median,
        samples: [median, median],
      }))
      index += 1
    }
  }
  const aa = aaNoiseFloor(records, { seed: 1 })
  assert.ok(aa.samples > 1)
  assert.ok(Number.isFinite(aa.mdeRelative))
  assert.ok(aa.mdeRelative > 0)
  assert.ok(aa.unit.length > 0)
})

test('TOST declares equivalence for equal groups and difference for clearly different groups', () => {
  const tied = tost([100, 101, 99], [100, 100, 100], 0.05)
  assert.equal(tied.equivalence, true)
  assert.ok(tied.rawP < 0.05)
  assert.ok(Number.isFinite(tied.ciLow) && Number.isFinite(tied.ciHigh))

  const different = tost([200, 201, 199], [100, 100, 100], 0.05)
  assert.equal(different.equivalence, false)
  assert.ok(different.rawP >= 0.05)
})

test('Holm correction is monotone and never lowers an adjusted p-value', () => {
  const entries = [
    { id: 'a', rawP: 0.001 },
    { id: 'b', rawP: 0.02 },
    { id: 'c', rawP: 0.2 },
  ]
  const adjusted = holmAdjust(entries, { alpha: 0.05 })
  for (const entry of adjusted) assert.ok(entry.adjustedP >= entry.rawP)
  assert.ok(adjusted.find((entry) => entry.id === 'a').equivalenceAfterHolm)
  assert.equal(adjusted.find((entry) => entry.id === 'c').equivalenceAfterHolm, false)
})

test('diagnostics report CV, first-to-last drift, and unstable-block counts', () => {
  const records = [
    syntheticRecord({ blockId: 'a', scheduleIndex: 0, median: 100, samples: [100] }),
    syntheticRecord({ blockId: 'b', scheduleIndex: 1, median: 110, samples: [110] }),
    syntheticRecord({ blockId: 'c', scheduleIndex: 2, median: 120, samples: [120], unstable: true }),
  ]
  const [diagnostic] = blockDiagnostics(records)
  assert.equal(diagnostic.firstBlock, 100)
  assert.equal(diagnostic.lastBlock, 120)
  closeTo(diagnostic.drift, 0.2, 1e-9, 'drift')
  assert.equal(diagnostic.unstableBlocks, 1)
  assert.deepEqual(unstableSummary(records), { unstableBlocks: 1, totalBlocks: 3 })
})

test('tie labeling uses the equivalence margin and the MDE with a reason', () => {
  const equal = tieLabel({ relativeDiff: 0.01, mdeRelative: 0.05, equivalence: false, margin: 0.05 })
  assert.equal(equal.label, 'statistically tied')
  assert.match(equal.reason, /MDE/)

  const equivalent = tieLabel({ relativeDiff: 0.03, mdeRelative: 0.01, equivalence: true, margin: 0.05 })
  assert.equal(equivalent.label, 'statistically tied')
  assert.match(equivalent.reason, /margin/)

  const different = tieLabel({ relativeDiff: 0.3, mdeRelative: 0.05, equivalence: false, margin: 0.05 })
  assert.equal(different.label, 'different')
  assert.match(different.reason, /exceeds/)
})

test('pairwise equivalence and diagnostics keep payload and cold/warm modes separate', () => {
  const records = []
  let index = 0
  for (const mode of ['warm', 'cold']) {
    for (const payloadBytes of [64, 256]) {
      for (const participant of ['paseto-wasm', 'panva']) {
        for (let block = 0; block < 2; block += 1) {
          records.push(syntheticRecord({
            participant,
            mode,
            payloadBytes,
            blockId: `${mode}:${payloadBytes}:${participant}:${block}`,
            scheduleIndex: index,
            median: mode === 'cold' ? 900 : 100,
            samples: [mode === 'cold' ? 900 : 100],
          }))
          index += 1
        }
      }
    }
  }

  const comparisons = pairwiseEquivalence(records)
  assert.equal(comparisons.length, 4)
  assert.deepEqual(
    new Set(comparisons.map((entry) => entry.family.split(':').slice(7).join(':'))),
    new Set(['64:warm', '64:cold', '256:warm', '256:cold']),
  )

  const diagnostics = blockDiagnostics(records)
  assert.equal(diagnostics.length, 4)
  assert.deepEqual(
    new Set(diagnostics.map((entry) => entry.family.split(':').slice(7).join(':'))),
    new Set(['64:warm', '64:cold', '256:warm', '256:cold']),
  )
})
