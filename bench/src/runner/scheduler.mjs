// Seeded block scheduler.
//
// A block group is one protocol x operation x measure x mode x payload x
// repetition. Every participant variant in that group is shuffled with the
// run seed, so all participants see the same block boundary in a randomized
// order. Each variant becomes one isolated worker execution.
import { supports } from '../../adapters/contract.mjs'
import { ConfigError, resolveProtocols, resolvePayloadIds } from '../config.mjs'
import { mulberry32, shuffled } from '../analyze/random.mjs'

export const CONCURRENCY_LEVELS = [1, 4, 16, 64]
export const MICRO_MEASURES = ['latency', 'throughput', 'memory']
export const ALL_MEASURES = ['latency', 'throughput', 'memory', 'concurrency', 'server']

function resolveOperations(config) {
  return config.operation === 'all' ? ['sign', 'verify', 'keygen'] : [config.operation]
}

function resolveMeasures(config) {
  return config.measure === 'all' ? ALL_MEASURES : [config.measure]
}

function resolveModes(config, measure) {
  if (measure === 'server' || measure === 'concurrency') return ['warm']
  return config.mode === 'both' ? ['cold', 'warm'] : [config.mode]
}

function tierFilterAllows(config, tier) {
  if (config.tier === 'all') return true
  if (config.tier === 'T2' || config.tier === 'T3') return true
  if (config.tier === 'stateful' || config.tier === 'stateless') return tier === config.tier
  return config.tier === 'T2'
}

function variantsFor(adapter, { version, operation, config, measure, payloadId, concurrency }) {
  const capabilities = adapter.capabilities()
  if (!supports(adapter, version, operation)) return []
  // The HTTP harness exposes sign and verify routes only; key generation is a
  // microbenchmark and is never reported as a server request.
  if (measure === 'server' && operation === 'keygen') return []
  if (config.tier === 'T3' && measure !== 'server') return []
  if (config.tier === 'T0' || config.tier === 'T1') {
    throw new ConfigError('tier', `${config.tier} primitive and framing tiers are diagnostic and are not scheduled as library blocks`)
  }

  const tiers = operation === 'keygen' ? ['default'] : capabilities.keyTiers[version]
  const chosenTiers = tiers.filter((tier) => tierFilterAllows(config, tier))
  if (chosenTiers.length === 0) return []

  const variants = []
  for (const keyTier of chosenTiers) {
    variants.push({
      participant: adapter.id,
      keyTier,
      concurrency,
      concurrencySuffix: measure === 'concurrency' ? `:c${concurrency}` : '',
    })
  }
  return variants.map((variant) => ({ ...variant, payloadId, version, operation, measure }))
}

export function buildSchedule(config, fixtures, adapters) {
  const payloadIds = resolvePayloadIds(fixtures, config.payloadSizes)
  const protocols = resolveProtocols(config.protocol)
  const operations = resolveOperations(config)
  const measures = resolveMeasures(config)
  const random = mulberry32(config.seed)
  const schedule = []
  const blockGroups = []

  for (let repetition = 0; repetition < config.repetitions; repetition += 1) {
    for (const protocol of protocols) {
      for (const operation of operations) {
        for (const measure of measures) {
          for (const mode of resolveModes(config, measure)) {
            const points = operation === 'keygen' ? [null] : payloadIds
            for (const payloadId of points) {
              const levels = measure === 'concurrency' ? CONCURRENCY_LEVELS : [1]
              for (const concurrency of levels) {
                const variants = adapters.flatMap((adapter) => variantsFor(adapter, {
                  version: protocol,
                  operation,
                  config,
                  measure,
                  payloadId,
                  concurrency,
                }))
                if (variants.length === 0) continue
                const ordered = shuffled(variants, random)
                const concurrencySegment = measure === 'concurrency' ? `:c${concurrency}` : ''
                const blockGroupId = [config.environmentId, config.replicaId, repetition, protocol, operation, measure, mode, payloadId ?? 'keygen'].join(':') + concurrencySegment
                blockGroups.push({
                  blockGroupId,
                  protocol,
                  operation,
                  measure,
                  mode,
                  payloadId,
                  concurrency,
                  repetition,
                  order: ordered.map((variant) => `${variant.participant}:${variant.keyTier}`),
                })
                for (const variant of ordered) {
                  schedule.push({
                    blockGroupId,
                    blockId: `${blockGroupId}:${variant.participant}:${variant.keyTier}${variant.concurrencySuffix}`,
                    scheduleIndex: schedule.length,
                    participant: variant.participant,
                    protocol,
                    operation,
                    measure,
                    mode,
                    payloadId,
                    keyTier: variant.keyTier,
                    concurrency: variant.concurrency,
                    repetition,
                    seed: config.seed,
                    tier: measure === 'server' ? 'T3' : 'T2',
                  })
                }
              }
            }
          }
        }
      }
    }
  }

  return {
    schedule,
    metadata: {
      seed: config.seed,
      environmentId: config.environmentId,
      replicaId: config.replicaId,
      repetitions: config.repetitions,
      blockGroups,
      createdAt: new Date().toISOString(),
    },
  }
}

export function scheduleSummary(schedule) {
  return schedule.map((entry) =>
    `${String(entry.scheduleIndex).padStart(4, '0')} ${entry.blockId} (${entry.mode}, ${entry.measure}, ${entry.tier})`,
  ).join('\n')
}
