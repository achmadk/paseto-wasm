import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { ResultSchemaError, validateResultRecord } from '../src/schema.mjs'
import { assertOutputsConsistent, sortRecords, writeNormalizedResults } from '../src/output/writers.mjs'
import { syntheticRecord } from './synthetic-records.mjs'

test('a complete result record validates', () => {
  const parsed = validateResultRecord(syntheticRecord())
  assert.equal(parsed.schemaVersion, 1)
  assert.equal(parsed.statistics.median, 100)
})

test('a record missing a required field is rejected with the field name', () => {
  const record = syntheticRecord()
  delete record.participant
  assert.throws(
    () => validateResultRecord(record),
    (error) => {
      assert.ok(error instanceof ResultSchemaError)
      assert.match(error.message, /participant/)
      return true
    },
  )
})

test('an invalid statistic is rejected before it can be written', () => {
  const record = syntheticRecord()
  record.statistics.median = -1
  assert.throws(() => validateResultRecord(record), ResultSchemaError)
})

test('JSONL, normalized JSON, and CSV contain the same block IDs and row count', () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-output-'))
  try {
    const records = [
      syntheticRecord({ participant: 'panva', blockId: 'b2', scheduleIndex: 2 }),
      syntheticRecord({ participant: 'paseto-wasm', blockId: 'b1', scheduleIndex: 1 }),
      syntheticRecord({ participant: 'paseto-kit', blockId: 'b3', scheduleIndex: 3 }),
    ]
    writeNormalizedResults(dir, records, { complete: true })
    const consistency = assertOutputsConsistent(dir)
    assert.deepEqual(consistency, {
      jsonlRows: 3,
      jsonRows: 3,
      csvRows: 3,
      sameRowCount: true,
      sameBlockIds: true,
    })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('sortRecords is stable and orders by environment, protocol, and participant', () => {
  const records = [
    syntheticRecord({ environmentId: 'e2', participant: 'panva', blockId: 'x' }),
    syntheticRecord({ environmentId: 'e1', participant: 'paseto-wasm', blockId: 'y' }),
    syntheticRecord({ environmentId: 'e1', participant: 'panva', blockId: 'z' }),
  ]
  const sorted = sortRecords(records)
  assert.deepEqual(sorted.map((record) => record.blockId), ['z', 'y', 'x'])
})
