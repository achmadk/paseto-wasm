// CLI configuration schema and validation.
//
// Every field that shapes a run is validated before provenance resolution or
// measurement. Invalid input fails with a named field, never a partial run.
import { resolve } from 'node:path'
import { z } from 'zod'

export const DEFAULT_PAYLOAD_SIZES = ['0', '64', '256', '1024', '4096', '16384', '32768', '45056']
export const HEADLINE_PARTICIPANTS = ['panva', 'paseto-kit', 'paseto-wasm']

export const EnvironmentIdSchema = z
  .string()
  .min(1, 'environmentId is required')
  .regex(
    /^[a-z0-9][a-z0-9._-]*$/,
    'environmentId must start with a lowercase letter or digit and contain only lowercase letters, digits, dot, underscore, or dash',
  )

export const ReplicaIdSchema = z
  .string()
  .min(1, 'replicaId is required')
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, 'replicaId must contain only letters, digits, dot, underscore, or dash')

export const ConfigSchema = z.object({
  environmentId: EnvironmentIdSchema,
  replicaId: ReplicaIdSchema,
  seed: z.number().int().nonnegative('seed must be a non-negative integer'),
  protocol: z.enum(['v3', 'v4', 'both'], { message: 'protocol must be v3, v4, or both' }),
  operation: z.enum(['sign', 'verify', 'keygen', 'all'], {
    message: 'operation must be sign, verify, keygen, or all',
  }),
  tier: z.enum(['T0', 'T1', 'T2', 'T3', 'stateful', 'stateless', 'all'], {
    message: 'tier must be T0, T1, T2, T3, stateful, stateless, or all',
  }),
  payloadSizes: z
    .array(z.string().min(1))
    .min(1, 'payloadSizes must contain at least one payload id')
    .default(DEFAULT_PAYLOAD_SIZES),
  repetitions: z.number().int().positive('repetitions must be a positive integer'),
  outputDir: z.string().min(1, 'outputDir is required'),
  mode: z.enum(['cold', 'warm', 'both'], { message: 'mode must be cold, warm, or both' }),
  measure: z.enum(['latency', 'throughput', 'memory', 'concurrency', 'server', 'all'], {
    message: 'measure must be latency, throughput, memory, concurrency, server, or all',
  }),
  participants: z.array(z.string().min(1)).min(1, 'participants must contain at least one id'),
  localBuild: z.boolean(),
  experimental: z.boolean(),
})

export class ConfigError extends Error {
  constructor(field, message) {
    super(message)
    this.name = 'ConfigError'
    this.field = field
  }
}

export function defaultConfig(overrides = {}) {
  return {
    environmentId: process.env.PASETO_BENCH_ENV_ID ?? 'local-dev',
    replicaId: process.env.PASETO_BENCH_REPLICA_ID ?? 'r1',
    seed: 20261025,
    protocol: 'both',
    operation: 'all',
    tier: 'T2',
    payloadSizes: DEFAULT_PAYLOAD_SIZES,
    repetitions: 1,
    outputDir: resolve(import.meta.dirname, '..', 'results'),
    mode: 'warm',
    measure: 'latency',
    participants: HEADLINE_PARTICIPANTS,
    localBuild: false,
    experimental: false,
    ...overrides,
  }
}

export function validateConfig(raw) {
  const result = ConfigSchema.safeParse(raw)
  if (!result.success) {
    const issue = result.error.issues[0]
    const field = issue.path.length ? issue.path.join('.') : 'config'
    throw new ConfigError(field, issue.message)
  }
  return result.data
}

export function resolveProtocols(protocol) {
  return protocol === 'both' ? ['v3', 'v4'] : [protocol]
}

export function resolvePayloadIds(fixtures, ids) {
  const available = new Set(fixtures.payloads.sizes.map((payload) => payload.id))
  for (const id of ids) {
    if (!available.has(String(id))) {
      throw new ConfigError('payloadSizes', `unknown payload size id ${id}`)
    }
  }
  return ids.map(String)
}
