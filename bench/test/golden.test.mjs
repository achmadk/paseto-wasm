import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { absoluteSpec } from '../src/output/charts.mjs'
import { renderTable } from '../src/output/tables.mjs'
import { goldenTable } from './golden-fixtures.mjs'

const GOLDEN_DIR = join(import.meta.dirname, 'golden')

test('the Markdown table exactly matches its golden file', () => {
  const golden = readFileSync(join(GOLDEN_DIR, 'table.md'), 'utf8')
  assert.equal(renderTable(goldenTable), golden)
})

test('the absolute Vega-Lite spec exactly matches its golden file and keeps a zero baseline', () => {
  const golden = JSON.parse(readFileSync(join(GOLDEN_DIR, 'chart.json'), 'utf8'))
  const spec = absoluteSpec(goldenTable)
  assert.deepEqual(spec, golden)
  assert.equal(spec.encoding.y.scale.zero, true)
  // This is the guard the golden file exists for: truncating the axis must
  // fail loudly rather than silently exaggerating differences.
  spec.encoding.y.scale.zero = false
  assert.notDeepEqual(spec, golden)
})

test('removing a schema field changes the chart spec and fails the golden comparison', () => {
  const golden = JSON.parse(readFileSync(join(GOLDEN_DIR, 'chart.json'), 'utf8'))
  const broken = structuredClone(goldenTable)
  delete broken.participants[0].statistics.median
  assert.notDeepEqual(absoluteSpec(broken), golden)
})
