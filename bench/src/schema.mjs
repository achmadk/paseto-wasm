// Versioned result schema shared by JSONL, normalized JSON, and CSV.
import { z } from 'zod'

export const RESULT_SCHEMA_VERSION = 1
export const PROTOCOLS = ['v3', 'v4']
export const OPERATIONS = ['sign', 'verify', 'keygen']
export const TIERS = ['T0', 'T1', 'T2', 'T3']
export const MODES = ['cold', 'warm']
export const MEASURES = ['latency', 'throughput', 'memory', 'concurrency', 'server']
export const STATUSES = ['complete', 'unstable', 'interrupted']

const NonEmpty = z.string().min(1)
const NonNegative = z.number().finite().nonnegative()
const PositiveInt = z.number().int().positive()

export const StatisticsSchema = z.object({
  median: NonNegative,
  mean: NonNegative,
  p50: NonNegative,
  p90: NonNegative,
  p95: NonNegative,
  p99: NonNegative,
  max: NonNegative,
  cv: NonNegative,
})

export const MemorySchema = z.object({
  baselineRss: NonNegative,
  peakRss: NonNegative,
  retainedRss: NonNegative,
  wasmBytes: NonNegative.nullable(),
})

export const WarmupSchema = z.object({
  reachedPlateau: z.boolean(),
  windows: z.array(NonNegative),
  unstable: z.boolean(),
})

export const EventLoopLagSchema = z.object({
  p50Ms: NonNegative,
  p99Ms: NonNegative,
  maxMs: NonNegative,
})

export const ColdStartSchema = z.object({
  processSpawnMs: NonNegative.nullable(),
  moduleLoadMs: NonNegative,
  adapterInitMs: NonNegative,
  firstOperationMs: NonNegative,
  totalMs: NonNegative,
})

export const ServerSchema = z.object({
  requestsPerSecond: NonNegative,
  latencyP50Ms: NonNegative,
  latencyP99Ms: NonNegative,
  errors: z.number().int().nonnegative(),
  pinned: z.boolean(),
  loadGenerator: NonEmpty,
})

export const ResultRecordSchema = z.object({
  schemaVersion: z.literal(RESULT_SCHEMA_VERSION),
  runId: NonEmpty,
  environmentId: NonEmpty,
  replicaId: NonEmpty,
  dateUtc: NonEmpty,
  blockId: NonEmpty,
  participant: NonEmpty,
  packageName: NonEmpty,
  packageVersion: NonEmpty,
  integrity: NonEmpty.nullable(),
  protocol: z.enum(PROTOCOLS),
  operation: z.enum(OPERATIONS),
  tier: z.enum(TIERS),
  keyTier: NonEmpty,
  concurrency: PositiveInt,
  concurrencyMode: z.enum(['parallel', 'sequential-only']),
  payloadBytes: z.number().int().nonnegative().nullable(),
  payloadLabel: NonEmpty.nullable(),
  mode: z.enum(MODES),
  measure: z.enum(MEASURES),
  warmup: WarmupSchema,
  unstable: z.boolean(),
  nodeFlags: z.array(z.string()),
  sampleCount: z.number().int().nonnegative(),
  batchSize: PositiveInt,
  unit: NonEmpty,
  samples: z.array(NonNegative).optional(),
  batchMeans: z.array(NonNegative).optional(),
  statistics: StatisticsSchema,
  memory: MemorySchema.nullable(),
  eventLoopLag: EventLoopLagSchema.nullable(),
  coldStart: ColdStartSchema.nullable(),
  server: ServerSchema.nullable(),
  seed: z.number().int().nonnegative(),
  scheduleIndex: z.number().int().nonnegative(),
  status: z.enum(STATUSES),
  experimental: z.boolean(),
  source: z.enum(['registry', 'local-build']),
  notes: z.array(z.string()).default([]),
})

export class ResultSchemaError extends Error {
  constructor(message, details = {}) {
    super(message)
    this.name = 'ResultSchemaError'
    this.details = details
  }
}

export function validateResultRecord(record) {
  const parsed = ResultRecordSchema.safeParse(record)
  if (!parsed.success) {
    const issue = parsed.error.issues[0]
    throw new ResultSchemaError(
      `Invalid result record at ${issue.path.join('.') || '<root>'}: ${issue.message}`,
      { path: issue.path, record },
    )
  }
  return parsed.data
}

export const CSV_COLUMNS = [
  'schemaVersion',
  'runId',
  'environmentId',
  'replicaId',
  'dateUtc',
  'blockId',
  'participant',
  'packageName',
  'packageVersion',
  'integrity',
  'protocol',
  'operation',
  'tier',
  'keyTier',
  'concurrency',
  'concurrencyMode',
  'payloadBytes',
  'payloadLabel',
  'mode',
  'measure',
  'sampleCount',
  'batchSize',
  'unit',
  'statistics.median',
  'statistics.mean',
  'statistics.p50',
  'statistics.p90',
  'statistics.p95',
  'statistics.p99',
  'statistics.max',
  'statistics.cv',
  'memory.baselineRss',
  'memory.peakRss',
  'memory.retainedRss',
  'memory.wasmBytes',
  'eventLoopLag.p50Ms',
  'eventLoopLag.p99Ms',
  'eventLoopLag.maxMs',
  'server.requestsPerSecond',
  'server.latencyP50Ms',
  'server.latencyP99Ms',
  'server.errors',
  'unstable',
  'status',
  'experimental',
  'source',
  'seed',
  'scheduleIndex',
]

export function csvRow(record) {
  const value = (path) => path.split('.').reduce((current, key) => current?.[key], record)
  return Object.fromEntries(CSV_COLUMNS.map((column) => [column, value(column)]))
}
