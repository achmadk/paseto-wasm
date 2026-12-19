#!/usr/bin/env node
// Separate load-generator process. It never shares a process with the adapter
// server so contention is measured, not hidden.
import autocannon from 'autocannon'

function readSpec() {
  const raw = process.env.PASETO_BENCH_LOAD_SPEC
  if (!raw) throw new Error('PASETO_BENCH_LOAD_SPEC is required')
  return JSON.parse(raw)
}

async function main() {
  const spec = readSpec()
  const payload = {
    protocol: spec.protocol ?? 'v4',
    payloadId: spec.payloadId ?? '0',
    tier: spec.tier ?? 'default',
  }
  const result = await autocannon({
    url: `${spec.url}/${spec.operation === 'verify' ? 'verify' : 'sign'}`,
    connections: spec.connections ?? 10,
    duration: spec.duration ?? 2,
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
    timeout: 10,
  })
  const errors = Number(result.errors ?? 0) + Number(result.non2xx ?? 0) + Number(result.timeouts ?? 0)
  process.stdout.write(`${JSON.stringify({
    requestsPerSecond: result.requests?.average ?? 0,
    latencyP50Ms: result.latency?.p50 ?? 0,
    latencyP90Ms: result.latency?.p90 ?? 0,
    latencyP95Ms: result.latency?.p97_5 ?? 0,
    latencyP99Ms: result.latency?.p99 ?? 0,
    latencyMeanMs: result.latency?.mean ?? 0,
    latencyMaxMs: result.latency?.max ?? 0,
    errors,
    totalRequests: result.requests?.total ?? 0,
    durationSec: spec.duration ?? 2,
    connections: spec.connections ?? 10,
  })}\n`)
}

main().catch((error) => {
  console.error(error?.stack || String(error))
  process.exitCode = 1
})
