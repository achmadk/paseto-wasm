// Timing and memory measurement inside an isolated worker.
import { monitorEventLoopDelay, performance } from 'node:perf_hooks'
import { summarize } from '../analyze/statistics.mjs'

export const TARGET_BATCH_NS = 50_000_000n
export const MAX_BATCH_SIZE = 65_536
export const BATCH_COUNT = 8
export const WARMUP_WINDOW_CALLS = 10
export const WARMUP_MAX_WINDOWS = 20
export const WARMUP_BUDGET_MS = 2_000
export const PLATEAU_THRESHOLD = 0.10

function now() {
  return process.hrtime.bigint()
}

function us(nanoseconds) {
  return Number(nanoseconds) / 1000
}

async function timeBatch(run, size) {
  const samples = new Array(size)
  const start = now()
  for (let index = 0; index < size; index += 1) {
    const callStart = now()
    await run()
    samples[index] = us(now() - callStart)
  }
  return { samples, batchNs: now() - start }
}

export async function adaptiveBatchSize(run) {
  let batchSize = 1
  while (batchSize < MAX_BATCH_SIZE) {
    const { batchNs } = await timeBatch(run, batchSize)
    if (batchNs >= TARGET_BATCH_NS) return batchSize
    batchSize = Math.min(MAX_BATCH_SIZE, batchSize * 2)
  }
  return batchSize
}

export async function runWarmup(run, { windowCalls = WARMUP_WINDOW_CALLS, maxWindows = WARMUP_MAX_WINDOWS } = {}) {
  const windows = []
  const started = performance.now()
  let reachedPlateau = false
  while (windows.length < maxWindows) {
    const { samples } = await timeBatch(run, windowCalls)
    windows.push(summarize(samples).median)
    if (windows.length >= 4) {
      const recent = windows.slice(-4)
      const changes = recent.slice(1).map((value, index) => {
        const previous = recent[index]
        return previous === 0 ? 0 : Math.abs(value - previous) / previous
      })
      // A slow monotonic rise can keep each successive change below 10% while
      // still drifting far from the first window. Require both stability of
      // successive windows and a narrow overall band before declaring plateau.
      const lowest = Math.min(...recent)
      const highest = Math.max(...recent)
      const spread = lowest === 0 ? 0 : (highest - lowest) / lowest
      if (changes.every((change) => change < PLATEAU_THRESHOLD) && spread < PLATEAU_THRESHOLD) {
        reachedPlateau = true
        break
      }
    }
    if (performance.now() - started > WARMUP_BUDGET_MS) break
  }
  return {
    windows,
    reachedPlateau,
    unstable: !reachedPlateau,
  }
}

export async function measureLatency(run, { batchCount = BATCH_COUNT } = {}) {
  const batchSize = await adaptiveBatchSize(run)
  const samples = []
  const batchMeans = []
  for (let batch = 0; batch < batchCount; batch += 1) {
    const result = await timeBatch(run, batchSize)
    samples.push(...result.samples)
    batchMeans.push(result.samples.reduce((sum, value) => sum + value, 0) / result.samples.length)
  }
  return {
    batchSize,
    samples,
    batchMeans,
    statistics: summarize(samples),
    unit: 'us/op',
  }
}

export async function measureThroughput(run, { batchCount = BATCH_COUNT } = {}) {
  const batchSize = await adaptiveBatchSize(run)
  const samples = []
  const rates = []
  for (let batch = 0; batch < batchCount; batch += 1) {
    const result = await timeBatch(run, batchSize)
    samples.push(...result.samples)
    const seconds = Number(result.batchNs) / 1e9
    rates.push(seconds === 0 ? 0 : batchSize / seconds)
  }
  return {
    batchSize,
    samples,
    batchMeans: rates,
    statistics: summarize(rates),
    unit: 'ops/s',
  }
}

function rss() {
  return process.memoryUsage().rss
}

function maxRss() {
  return process.resourceUsage().maxRSS * 1024
}

export async function measureMemory(run) {
  if (global.gc) global.gc()
  await new Promise((resolve) => setTimeout(resolve, 10))
  const baselineRss = rss()
  const peakStart = maxRss()
  const timing = await measureLatency(run, { batchCount: 4 })
  const peakRss = Math.max(peakStart, maxRss())
  if (global.gc) global.gc()
  await new Promise((resolve) => setTimeout(resolve, 10))
  const retainedRss = rss()
  return {
    ...timing,
    memory: {
      baselineRss,
      peakRss,
      retainedRss,
      wasmBytes: null,
    },
  }
}

function histogramMs(histogram) {
  return {
    p50Ms: histogram.percentile(50) / 1e6,
    p99Ms: histogram.percentile(99) / 1e6,
    maxMs: histogram.max / 1e6,
  }
}

export async function measureConcurrency(run, { level, sync }) {
  const histogram = monitorEventLoopDelay({ resolution: 10 })
  histogram.enable()
  const samples = []
  const start = now()

  if (sync) {
    for (let index = 0; index < level; index += 1) {
      const callStart = now()
      await run()
      samples.push(us(now() - callStart))
    }
  } else {
    let cursor = 0
    const workers = Array.from({ length: Math.min(level, 256) }, async () => {
      while (cursor < level) {
        cursor += 1
        const callStart = now()
        await run()
        samples.push(us(now() - callStart))
      }
    })
    await Promise.all(workers)
  }

  const elapsedNs = now() - start
  histogram.disable()
  return {
    samples,
    batchSize: level,
    statistics: summarize(samples),
    unit: 'us/op',
    concurrencyMode: sync ? 'sequential-only' : 'parallel',
    eventLoopLag: histogramMs(histogram),
    elapsedMs: us(elapsedNs) / 1000,
  }
}

export async function measureCold(run) {
  const start = now()
  const firstStart = now()
  await run()
  const firstOperationMs = us(now() - firstStart) / 1000
  return {
    samples: [firstOperationMs * 1000],
    batchSize: 1,
    statistics: summarize([firstOperationMs * 1000]),
    unit: 'us/op',
    firstOperationMs,
    coldOperationMs: us(now() - start) / 1000,
  }
}
