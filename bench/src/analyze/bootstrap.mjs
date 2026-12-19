// Hierarchical bootstrap confidence intervals.
//
// Runs are the top level, blocks are nested in runs, and samples are nested in
// blocks. When only one replica exists the design falls back to resampling
// blocks and samples and records that reduced design explicitly.
import { mean, quantileSorted } from 'simple-statistics'
import { mulberry32 } from './random.mjs'

function percentile(sorted, fraction) {
  return quantileSorted(sorted, fraction)
}

function resample(values, random) {
  const output = new Array(values.length)
  for (let index = 0; index < values.length; index += 1) {
    output[index] = values[Math.floor(random() * values.length)]
  }
  return output
}

function meanBlocks(blocks) {
  const flat = blocks.flat()
  return flat.length === 0 ? 0 : mean(flat)
}

export function bootstrapCI(runs, { resamples = 10_000, seed = 20261025, confidence = 0.95 } = {}) {
  if (!Array.isArray(runs) || runs.length === 0) {
    return {
      mean: 0,
      ciLow: 0,
      ciHigh: 0,
      resamples: 0,
      confidence,
      design: 'empty',
      nRuns: 0,
      nBlocks: 0,
      nSamples: 0,
    }
  }
  const normalized = runs.map((run) => (Array.isArray(run) ? run : run.blocks ?? []))
  const allBlocks = normalized.flat()
  const allSamples = allBlocks.flat()
  const random = mulberry32(seed)
  const estimates = new Array(resamples)
  const singleReplica = normalized.length < 2

  for (let iteration = 0; iteration < resamples; iteration += 1) {
    let selectedRuns
    if (singleReplica) {
      selectedRuns = [normalized[0]]
    } else {
      selectedRuns = resample(normalized, random)
    }
    const blockMeans = []
    for (const run of selectedRuns) {
      if (run.length === 0) continue
      const blocks = resample(run, random)
      for (const block of blocks) {
        if (block.length === 0) continue
        blockMeans.push(mean(resample(block, random)))
      }
    }
    estimates[iteration] = blockMeans.length === 0 ? 0 : mean(blockMeans)
  }

  estimates.sort((left, right) => left - right)
  const tail = (1 - confidence) / 2
  return {
    mean: allSamples.length === 0 ? 0 : mean(allSamples),
    ciLow: percentile(estimates, tail),
    ciHigh: percentile(estimates, 1 - tail),
    resamples,
    confidence,
    design: singleReplica ? 'single-replica-fallback' : 'hierarchical',
    nRuns: normalized.length,
    nBlocks: allBlocks.length,
    nSamples: allSamples.length,
    reducedDesign: singleReplica,
  }
}

export function bootstrapFromRecords(records, { resamples = 10_000, seed = 20261025 } = {}) {
  const byRun = new Map()
  for (const record of records) {
    if (!byRun.has(record.runId)) byRun.set(record.runId, [])
    const samples = record.samples?.length ? record.samples : record.batchMeans ?? [record.statistics.median]
    byRun.get(record.runId).push(samples)
  }
  return bootstrapCI([...byRun.values()], { resamples, seed })
}
