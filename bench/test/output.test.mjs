import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { generateOutputs } from '../src/output/index.mjs'
import { absoluteSpec, ratioSpec } from '../src/output/charts.mjs'
import { renderTable } from '../src/output/tables.mjs'
import { syntheticRecord } from './synthetic-records.mjs'

const environment = {
  schemaVersion: 1,
  environmentId: 'test-env',
  replicaId: 'r1',
  capturedAt: '2026-12-08T00:00:00Z',
  hostname: 'bench-host',
  platform: 'linux',
  arch: 'x64',
  kernel: '6.0.0',
  osImage: 'Test Linux',
  cpuModel: 'Test CPU',
  cores: { logical: 8, physical: 4, available: 8 },
  memoryBytes: 16 * 1024 ** 3,
  virtualization: 'none-detected',
  cgroup: { cpuMax: 'max', memoryMax: 'max' },
  node: { version: 'v26.0.0', execPath: '/usr/bin/node', flags: [] },
  packageManagers: { pnpm: '12.0.0', npm: '11.0.0' },
  toolchain: {
    rustc: 'rustc 1.0.0',
    cargo: 'cargo 1.0.0',
    wasmPack: 'wasm-pack 0.15.1',
    wasmBindgen: 'wasm-bindgen 0.2.0',
    rustflags: 'none',
    cargoTarget: 'none',
  },
  cpuStealTicks: 0,
  repository: { commit: 'abc123', dirty: false },
}

const gateReport = {
  schemaVersion: 1,
  environmentId: 'test-env',
  replicaId: 'r1',
  passed: true,
  summary: { total: 3, passed: 3, failed: 0, skipped: 0 },
  capabilityMatrix: [
    {
      participant: 'paseto-wasm',
      packageName: 'paseto-wasm',
      packageVersion: '2.1.0',
      versions: ['v3', 'v4'],
      operations: ['sign', 'verify', 'keygen'],
      keyTiers: { v3: ['stateful', 'stateless'], v4: ['default'] },
      serialization: ['string'],
      sync: true,
      claimValidation: true,
      gaps: [],
    },
    {
      participant: 'panva',
      packageName: 'paseto',
      packageVersion: '4.0.1',
      versions: ['v3', 'v4'],
      operations: ['sign', 'verify', 'keygen'],
      keyTiers: { v3: ['default'], v4: ['default'] },
      serialization: ['string'],
      sync: false,
      claimValidation: true,
      gaps: [],
    },
  ],
  checks: [],
  crossVerification: [],
  byteEquality: [],
  tamper: [],
  boundaries: { large: null, results: [], oversized: [], footerBoundary: [] },
}

function syntheticDataset() {
  const records = []
  let index = 0
  for (const [participant, median] of [['paseto-wasm', 100], ['panva', 130], ['paseto-kit', 90]]) {
    for (let block = 0; block < 4; block += 1) {
      records.push(syntheticRecord({
        participant,
        blockId: `${participant}:sign:${block}`,
        scheduleIndex: index,
        median: median * (1 + (block % 2 === 0 ? 0.02 : -0.02)),
        samples: [median * 0.98, median, median * 1.02],
      }))
      index += 1
    }
  }
  return records
}

async function buildOutputs(dir) {
  return generateOutputs({
    outputDir: dir,
    records: syntheticDataset(),
    environments: [environment],
    provenance: [],
    gateReports: [gateReport],
    complete: true,
  })
}

test('output pipeline writes JSONL, JSON, CSV, analysis, report, and SVG charts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    const { analysis, charts, consistency } = await buildOutputs(dir)
    for (const file of ['results.jsonl', 'results.json', 'results.csv', 'analysis.json', 'report.md']) {
      assert.equal(existsSync(join(dir, file)), true, `${file} should exist`)
    }
    assert.ok(charts.length > 0)
    assert.ok(readdirSync(join(dir, 'charts')).some((file) => file.endsWith('.svg')))
    assert.deepEqual(consistency.sameRowCount, true)
    assert.deepEqual(consistency.sameBlockIds, true)
    assert.ok(analysis.tables.length > 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('the report contains every required section and links raw data', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    await buildOutputs(dir)
    const report = readFileSync(join(dir, 'report.md'), 'utf8')
    for (const section of [
      '## Scope and neutrality',
      '## Environment: `test-env`',
      '### Correctness gate',
      '### Capability matrix',
      '### Noise floor and minimum detectable effect',
      '## Result tables',
      '### Charts',
      '### Pairwise equivalence',
      '### Negative results',
      '## Experimental builds',
      '## Threats to validity',
      '## Reproduction',
    ]) {
      assert.ok(report.includes(section), `missing section ${section}`)
    }
    assert.match(report, /results\.jsonl/)
    assert.match(report, /gate-report\.md/)
    assert.match(report, /archived reference/)
    const chartFile = readdirSync(join(dir, 'charts')).find((file) => file.endsWith('.svg'))
    const svg = readFileSync(join(dir, 'charts', chartFile), 'utf8')
    assert.match(svg, /us\/op/)
    assert.match(svg, /median/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('absolute chart axes start at zero and ratio charts are centered at 1.0', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    const { analysis } = await buildOutputs(dir)
    const table = analysis.tables[0]
    const spec = absoluteSpec(table)
    assert.equal(spec.encoding.y.scale.zero, true)
    assert.match(spec.encoding.y.axis.title, /median/)

    const comparisons = analysis.comparisons.filter((entry) => entry.environmentId === 'test-env')
    if (comparisons.length > 0) {
      const ratio = ratioSpec('test-env', comparisons[0].family, comparisons)
      const scale = ratio.layer[0].encoding.y.scale
      assert.equal(scale.zero, false)
      assert.ok(scale.domain[0] < 1 && scale.domain[1] > 1)
      assert.match(ratio.title.subtitle, /centered at 1\.0/)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('table rendering is stable and states unit, environment, and sample count', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    const { analysis } = await buildOutputs(dir)
    const markdown = renderTable(analysis.tables[0])
    assert.match(markdown, /^#### v4 sign/m)
    assert.match(markdown, /unit us\/op/)
    assert.match(markdown, /Samples/)
    assert.match(markdown, /95% CI/)
    assert.match(markdown, /test-env/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a multi-environment report keeps tables, comparisons, and charts separated', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    const secondEnvironment = {
      ...environment,
      environmentId: 'env-b',
      replicaId: 'r2',
      hostname: 'bench-host-b',
      cpuModel: 'Other CPU',
    }
    const records = []
    for (const [environmentId, median] of [['test-env', 100], ['env-b', 200]]) {
      for (const [participant, offset] of [['paseto-wasm', 0], ['panva', 20]]) {
        for (let block = 0; block < 4; block += 1) {
          records.push(syntheticRecord({
            environmentId,
            participant,
            blockId: `${environmentId}:${participant}:${block}`,
            scheduleIndex: records.length,
            median: median + offset + block,
            samples: [median + offset + block],
          }))
        }
      }
    }
    await generateOutputs({
      outputDir: dir,
      records,
      environments: [environment, secondEnvironment],
      provenance: [],
      gateReports: [],
      complete: true,
    })
    const report = readFileSync(join(dir, 'report.md'), 'utf8')
    const first = report.indexOf('## Environment: `test-env`')
    const second = report.indexOf('## Environment: `env-b`')
    assert.ok(first >= 0 && second > first)
    const sectionA = report.slice(first, second)
    const sectionB = report.slice(second)
    assert.match(sectionA, /_test-env —/)
    assert.doesNotMatch(sectionA, /_env-b —/)
    assert.match(sectionB, /_env-b —/)
    assert.doesNotMatch(sectionB, /_test-env —/)

    const analysis = JSON.parse(readFileSync(join(dir, 'analysis.json'), 'utf8'))
    for (const table of analysis.tables) {
      assert.equal(table.key.startsWith(`${table.environmentId}|`), true)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('ratio chart sample counts match the single payload and mode table', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-report-'))
  try {
    const records = []
    for (const payloadBytes of [64, 256]) {
      for (const participant of ['paseto-wasm', 'panva']) {
        for (let block = 0; block < 2; block += 1) {
          records.push(syntheticRecord({
            participant,
            payloadBytes,
            payloadLabel: `${payloadBytes} B`,
            blockId: `${payloadBytes}:${participant}:${block}`,
            scheduleIndex: records.length,
            median: participant === 'paseto-wasm' ? 100 : 120,
            samples: [participant === 'paseto-wasm' ? 100 : 120],
          }))
        }
      }
    }
    const { analysis, charts } = await generateOutputs({
      outputDir: dir,
      records,
      environments: [environment],
      provenance: [],
      gateReports: [],
      complete: true,
    })

    for (const payloadBytes of [64, 256]) {
      const chart = charts.find((entry) => entry.kind === 'ratio' && entry.family.includes(`:${payloadBytes}:`))
      const table = analysis.tables.find((entry) => entry.payloadBytes === payloadBytes && entry.mode === 'warm')
      const expected = table.participants.reduce((sum, entry) => sum + entry.sampleCount, 0)
      assert.ok(chart, `missing ratio chart for payload ${payloadBytes}`)
      assert.equal(chart.sampleCount, expected)
      assert.match(chart.caption, /matching table/)
      assert.doesNotMatch(chart.caption, /across matching payload groups/)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
