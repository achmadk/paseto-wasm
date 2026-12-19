// Synthetic records used only by tests. They satisfy the versioned result
// schema and never touch the published packages.
export function syntheticRecord(overrides = {}) {
  const participant = overrides.participant ?? 'paseto-wasm'
  const median = overrides.median ?? 100
  const samples = overrides.samples ?? [median * 0.9, median, median * 1.1]
  const statistics = overrides.statistics ?? {
    median,
    mean: median,
    p50: median,
    p90: median * 1.1,
    p95: median * 1.15,
    p99: median * 1.2,
    max: median * 1.3,
    cv: 0.05,
  }
  return {
    schemaVersion: 1,
    runId: overrides.runId ?? 'run-1',
    environmentId: overrides.environmentId ?? 'test-env',
    replicaId: overrides.replicaId ?? 'r1',
    dateUtc: overrides.dateUtc ?? '2026-12-08',
    blockId: overrides.blockId ?? `${participant}:${overrides.scheduleIndex ?? 0}`,
    participant,
    packageName: overrides.packageName ?? participant,
    packageVersion: overrides.packageVersion ?? '1.0.0',
    integrity: overrides.integrity ?? null,
    protocol: overrides.protocol ?? 'v4',
    operation: overrides.operation ?? 'sign',
    tier: overrides.tier ?? 'T2',
    keyTier: overrides.keyTier ?? 'default',
    concurrency: overrides.concurrency ?? 1,
    concurrencyMode: overrides.concurrencyMode ?? 'parallel',
    payloadBytes: overrides.payloadBytes ?? 256,
    payloadLabel: overrides.payloadLabel ?? '256 B',
    mode: overrides.mode ?? 'warm',
    measure: overrides.measure ?? 'latency',
    warmup: overrides.warmup ?? { reachedPlateau: true, windows: [median], unstable: false },
    unstable: overrides.unstable ?? false,
    nodeFlags: overrides.nodeFlags ?? [],
    sampleCount: overrides.sampleCount ?? samples.length,
    batchSize: overrides.batchSize ?? 1,
    unit: overrides.unit ?? 'us/op',
    samples,
    statistics,
    memory: overrides.memory ?? null,
    eventLoopLag: overrides.eventLoopLag ?? null,
    coldStart: overrides.coldStart ?? null,
    server: overrides.server ?? null,
    seed: overrides.seed ?? 20261025,
    scheduleIndex: overrides.scheduleIndex ?? 0,
    status: overrides.status ?? 'complete',
    experimental: overrides.experimental ?? false,
    source: overrides.source ?? 'registry',
    notes: overrides.notes ?? [],
  }
}

export function syntheticRecords({ participants = ['paseto-wasm', 'panva'], blocks = 4, medians = {} } = {}) {
  const records = []
  let index = 0
  for (const participant of participants) {
    const median = medians[participant] ?? 100
    for (let block = 0; block < blocks; block += 1) {
      records.push(syntheticRecord({
        participant,
        blockId: `${participant}:v4:sign:${block}`,
        median: median * (1 + (block % 2 === 0 ? 0.01 : -0.01)),
        scheduleIndex: index,
      }))
      index += 1
    }
  }
  return records
}
