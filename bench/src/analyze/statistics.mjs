// Summary statistics for one measurement block. Durations are stored in
// microseconds per operation unless a caller explicitly passes another unit.
import { mean, median, quantileSorted, standardDeviation } from 'simple-statistics'

export function summarize(samples) {
  if (!Array.isArray(samples) || samples.length === 0) {
    return { median: 0, mean: 0, p50: 0, p90: 0, p95: 0, p99: 0, max: 0, cv: 0 }
  }
  const sorted = [...samples].sort((left, right) => left - right)
  const average = mean(sorted)
  const deviation = sorted.length > 1 ? standardDeviation(sorted) : 0
  const percentile = (value) => quantileSorted(sorted, value)
  return {
    median: median(sorted),
    mean: average,
    p50: percentile(0.5),
    p90: percentile(0.9),
    p95: percentile(0.95),
    p99: percentile(0.99),
    max: sorted[sorted.length - 1],
    cv: average === 0 ? 0 : deviation / average,
  }
}

export function toMicroseconds(nanoseconds) {
  return Number(nanoseconds) / 1000
}

export function throughputPerSecond(microsecondsPerOperation) {
  return microsecondsPerOperation <= 0 ? 0 : 1_000_000 / microsecondsPerOperation
}
