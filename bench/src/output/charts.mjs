// SVGs rendered from Vega-Lite specs. The SVG renderer is used directly so no
// native canvas dependency is required. Absolute-duration charts start at zero;
// ratio charts are explicitly centered at 1.0.
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import * as vega from 'vega'
import * as vegaLite from 'vega-lite'

function safeName(value) {
  return value.replaceAll(/[^a-zA-Z0-9._-]+/g, '_').replaceAll(/^_+|_+$/g, '') || 'chart'
}

async function renderSvg(spec) {
  const compiled = vegaLite.compile(spec).spec
  const view = new vega.View(vega.parse(compiled), { renderer: 'none' })
  return view.toSVG()
}

function groupCaption(table) {
  const payload = table.payloadLabel ? `, payload ${table.payloadLabel}` : ''
  return `${table.protocol} ${table.operation} ${table.measure} at concurrency ${table.concurrency ?? 1} (${table.tier}${payload}); unit ${table.unit}; n per participant in table`
}

export function absoluteSpec(table) {
  const values = table.participants.map((entry) => ({
    participant: entry.participant,
    median: entry.statistics.median,
    ciLow: entry.bootstrap.ciLow,
    ciHigh: entry.bootstrap.ciHigh,
    samples: entry.sampleCount,
  }))
  return {
    $schema: 'https://vega.github.io/schema/vega-lite/v6.json',
    width: 420,
    height: 260,
    title: {
      text: `${table.protocol} ${table.operation} ${table.measure} — ${table.environmentId}`,
      subtitle: groupCaption(table),
      subtitleColor: '#555',
    },
    data: { values },
    mark: { type: 'bar', tooltip: true },
    encoding: {
      x: { field: 'participant', type: 'nominal', sort: null, axis: { title: 'participant' } },
      y: {
        field: 'median',
        type: 'quantitative',
        scale: { zero: true, nice: true },
        axis: { title: `median ${table.unit}` },
      },
      color: { field: 'participant', type: 'nominal', legend: null },
      tooltip: [
        { field: 'participant', type: 'nominal' },
        { field: 'median', type: 'quantitative', title: `median ${table.unit}` },
        { field: 'ciLow', type: 'quantitative', title: 'CI low' },
        { field: 'ciHigh', type: 'quantitative', title: 'CI high' },
        { field: 'samples', type: 'quantitative', title: 'samples' },
      ],
    },
  }
}

export function ratioSpec(environmentId, family, comparisons) {
  const values = comparisons.map((entry) => ({
    participant: entry.participant,
    ratio: 1 + entry.relativeDiff,
    tie: entry.tie,
  }))
  const maxDelta = Math.max(0.05, ...values.map((entry) => Math.abs(entry.ratio - 1)))
  const spread = Math.min(0.95, maxDelta * 1.25)
  return {
    $schema: 'https://vega.github.io/schema/vega-lite/v6.json',
    width: 420,
    height: 260,
    title: {
      text: `ratio to ${comparisons[0]?.baseline ?? 'baseline'} — ${environmentId}`,
      subtitle: `${family}; centered at 1.0 (equal performance); unitless ratio of medians`,
      subtitleColor: '#555',
    },
    data: { values },
    layer: [
      {
        mark: { type: 'bar', tooltip: true },
        encoding: {
          x: { field: 'participant', type: 'nominal', axis: { title: 'participant' } },
          y: {
            field: 'ratio',
            type: 'quantitative',
            scale: { domain: [1 - spread, 1 + spread], zero: false },
            axis: { title: 'ratio of medians (1.0 = tied)' },
          },
          color: { field: 'tie', type: 'nominal', legend: null },
          tooltip: [
            { field: 'participant', type: 'nominal' },
            { field: 'ratio', type: 'quantitative', format: '.3f' },
            { field: 'tie', type: 'nominal' },
          ],
        },
      },
      {
        mark: { type: 'rule', color: '#333', strokeDash: [4, 4] },
        encoding: { y: { datum: 1 } },
      },
    ],
  }
}

export async function renderCharts(analysis, outputDir) {
  const chartDir = join(outputDir, 'charts')
  mkdirSync(chartDir, { recursive: true })
  const charts = []
  let index = 0

  for (const table of analysis.tables) {
    if (table.participants.length === 0) continue
    const name = `${String(index).padStart(2, '0')}-${safeName(table.key)}.svg`
    const svg = await renderSvg(absoluteSpec(table))
    writeFileSync(join(chartDir, name), svg)
    charts.push({
      path: `charts/${name}`,
      kind: 'absolute',
      environmentId: table.environmentId,
      protocol: table.protocol,
      operation: table.operation,
      measure: table.measure,
      tier: table.tier,
      payloadLabel: table.payloadLabel,
      unit: table.unit,
      sampleCount: Math.max(...table.participants.map((entry) => entry.sampleCount)),
      caption: groupCaption(table),
    })
    index += 1
  }

  const comparisonsByFamily = new Map()
  for (const entry of analysis.comparisons) {
    if (!comparisonsByFamily.has(entry.family)) comparisonsByFamily.set(entry.family, [])
    comparisonsByFamily.get(entry.family).push(entry)
  }
  for (const [family, comparisons] of comparisonsByFamily) {
    const environmentId = comparisons[0].environmentId
    const [familyEnvironment, familyProtocol, familyOperation, familyTier, familyKeyTier, familyMeasure, familyConcurrency, familyPayload, familyMode] = family.split(':')
    const payloadBytes = familyPayload === undefined || familyPayload === 'none' ? null : Number(familyPayload)
    const matchingTables = analysis.tables.filter((table) =>
      table.environmentId === familyEnvironment
      && table.protocol === familyProtocol
      && table.operation === familyOperation
      && table.tier === familyTier
      && table.keyTier === familyKeyTier
      && table.measure === familyMeasure
      && table.concurrency === Number(familyConcurrency ?? 1)
      && table.payloadBytes === payloadBytes
      && table.mode === (familyMode ?? 'warm'))
    const sampleCount = matchingTables.reduce(
      (sum, table) => sum + table.participants.reduce((inner, entry) => inner + entry.sampleCount, 0),
      0,
    )
    const name = `${String(index).padStart(2, '0')}-ratio-${safeName(family)}.svg`
    const svg = await renderSvg(ratioSpec(environmentId, family, comparisons))
    writeFileSync(join(chartDir, name), svg)
    charts.push({
      path: `charts/${name}`,
      kind: 'ratio',
      environmentId,
      family,
      unit: 'ratio',
      sampleCount,
      caption: `${family}; ratio of medians with 1.0 as the null; n=${sampleCount} samples in the matching table; equivalence margin applied per table`,
    })
    index += 1
  }

  return charts
}
