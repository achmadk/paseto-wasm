// Gate checks: round-trips, cross-verification, byte equality, and boundaries.
import { createHash } from 'node:crypto'
import { canonicalMessage } from '../fixtures.mjs'
import { defaultTier, supports } from '../../adapters/contract.mjs'

export const TOKEN_LIMIT_BYTES = 64 * 1024
export const FOOTER_LIMIT_BYTES = 1024

export function hashToken(token) {
  return createHash('sha256').update(token).digest('hex')
}

export function messagesEqual(left, right) {
  try {
    return JSON.stringify(JSON.parse(left)) === JSON.stringify(JSON.parse(right))
  } catch {
    return left === right
  }
}

function keySummary(keys) {
  return {
    hasSecret: Boolean(keys?.secret ?? keys?.secretKey ?? keys?.secretHex),
    hasPublic: Boolean(keys?.public ?? keys?.publicKey ?? keys?.publicHex),
  }
}

export function tiersFor(adapter, version, operation) {
  const capabilities = adapter.capabilities()
  return capabilities.keyTiers[version] ?? []
}

export async function runRoundTripChecks({ adapters, fixtures, check }) {
  const message = fixtures.messages.get('0')
  for (const adapter of adapters) {
    for (const version of adapter.capabilities().versions) {
      for (const operation of adapter.capabilities().operations) {
        if (operation === 'keygen') {
          await check(`keygen:${version}:${adapter.id}`, async () => {
            const keys = await adapter.createKeys(version)
            const summary = keySummary(keys)
            if (!summary.hasSecret || !summary.hasPublic) {
              throw new Error(`key generation did not return both key halves: ${JSON.stringify(summary)}`)
            }
            return summary
          }, { adapter: adapter.id, version, operation })
          continue
        }

        const tiers = operation === 'sign' ? tiersFor(adapter, version, operation) : [undefined]
        for (const tier of tiers) {
          await check(`${operation}:${version}:${adapter.id}:${tier ?? 'default'}`, async () => {
            const keys = await adapter.importKeys(version, fixtures.keys[version])
            if (operation === 'sign') {
              const token = await adapter.sign(version, keys, message, fixtures.footer, null, tier)
              if (typeof token !== 'string' || !token.startsWith(`${version}.public.`)) {
                throw new Error(`sign returned an invalid token prefix`)
              }
              return { tokenBytes: Buffer.byteLength(token, 'utf8'), tier: tier ?? 'default' }
            }
            const token = await adapter.sign(version, keys, message, fixtures.footer, null, defaultTier(adapter, version))
            const verified = await adapter.verify(version, keys, token, fixtures.footer, null, { tier })
            if (!messagesEqual(verified, message)) {
              throw new Error('verify returned different canonical message bytes')
            }
            return { tier: tier ?? 'default' }
          }, { adapter: adapter.id, version, operation, tier: tier ?? 'default' })
        }
      }
    }
  }
}

export async function runCrossVerification({ adapters, fixtures, check }) {
  const matrix = []
  for (const version of ['v3', 'v4']) {
    const participants = adapters.filter((adapter) => supports(adapter, version, 'sign'))
    const message = fixtures.messages.get('0')
    const producerTokens = new Map()
    for (const producer of participants) {
      const producerTiers = tiersFor(producer, version, 'sign')
      for (const tier of producerTiers) {
        const keys = await producer.importKeys(version, fixtures.keys[version])
        const token = await producer.sign(version, keys, message, fixtures.footer, null, tier)
        producerTokens.set(`${producer.id}:${tier}`, token)
      }
    }

    for (const [producerKey, token] of producerTokens) {
      const [producerId, producerTier] = producerKey.split(':')
      for (const verifier of adapters) {
        if (!supports(verifier, version, 'verify')) {
          matrix.push({
            protocol: version,
            producer: producerId,
            producerTier,
            verifier: verifier.id,
            result: 'capability-gap',
            failureReason: 'verify not supported',
          })
          continue
        }
        // Verification itself is tier-independent; use the adapter's default
        // verifier path so the row measures compatibility, not a harness tier.
        const verifierTier = verifier.capabilities().keyTiers[version][0]
        await check(
          `cross:${version}:${producerId}:${producerTier}->${verifier.id}`,
          async () => {
            const keys = await verifier.importKeys(version, fixtures.keys[version])
            const verified = await verifier.verify(version, keys, token, fixtures.footer, null, {
              tier: verifierTier,
            })
            if (!messagesEqual(verified, message)) {
              throw new Error('cross-verified message differs from the canonical message')
            }
            return { producerTier, verifierTier }
          },
          {
            protocol: version,
            producer: producerId,
            producerTier,
            verifier: verifier.id,
            onResult: (result) => matrix.push({
              protocol: version,
              producer: producerId,
              producerTier,
              verifier: verifier.id,
              result: result.status,
              failureReason: result.error ?? null,
            }),
          },
        )
      }
    }
  }
  return matrix
}

export async function runByteEquality({ adapters, fixtures, check }) {
  const message = fixtures.messages.get('0')
  const tokens = {}
  for (const adapter of adapters) {
    if (!supports(adapter, 'v4', 'sign')) continue
    const keys = await adapter.importKeys('v4', fixtures.keys.v4)
    tokens[adapter.id] = await adapter.sign('v4', keys, message, fixtures.footer, null, 'default')
  }

  const hashes = Object.fromEntries(Object.entries(tokens).map(([id, token]) => [id, hashToken(token)]))
  const unique = new Set(Object.values(tokens))
  const record = {
    protocol: 'v4',
    expected: 'identical bytes',
    equal: unique.size === 1,
    tokens: hashes,
  }
  await check('byte-equality:v4', async () => {
    if (!record.equal) {
      throw new Error(`v4 tokens differ across implementations: ${JSON.stringify(hashes)}`)
    }
    return record
  }, { protocol: 'v4', operation: 'sign' })

  const v3 = {
    protocol: 'v3',
    skipped: true,
    reason: 'v3.public signatures are not guaranteed byte-deterministic (panva/paseto uses randomized ECDSA nonces; other implementations may use deterministic nonces), so compatibility is checked by cross-verification',
  }
  await check('byte-equality:v3:skipped', async () => v3, { protocol: 'v3', operation: 'sign' })
  return [record, v3]
}

export async function runBoundaryChecks({ adapters, fixtures, check }) {
  const large = fixtures.payloads.sizes.find((payload) => payload.id === '45056')
  const largeMessage = canonicalMessage(fixtures.claims, large)
  const results = []

  for (const adapter of adapters) {
    for (const version of adapter.capabilities().versions) {
      if (!supports(adapter, version, 'sign')) continue
      await check(`boundary:${version}:${adapter.id}:44KiB`, async () => {
        const keys = await adapter.importKeys(version, fixtures.keys[version])
        const tier = defaultTier(adapter, version)
        const token = await adapter.sign(version, keys, largeMessage, fixtures.footer, null, tier)
        const bytes = Buffer.byteLength(token, 'utf8')
        const record = {
          protocol: version,
          participant: adapter.id,
          payloadDataBytes: large.dataBytes,
          messageBytes: Buffer.byteLength(largeMessage, 'utf8'),
          tokenBytes: bytes,
          underLimit: bytes < TOKEN_LIMIT_BYTES,
        }
        results.push(record)
        if (!record.underLimit) {
          throw new Error(`44 KiB point produced a ${bytes}-byte token, at or above the 64 KiB limit`)
        }
        return record
      }, { adapter: adapter.id, version, boundary: '64KiB-token' })
    }
  }

  const oversizedData = 50 * 1024
  const oversizedMessage = canonicalMessage(fixtures.claims, { data: 'a'.repeat(oversizedData) })
  const oversized = []
  for (const adapter of adapters) {
    if (!supports(adapter, 'v4', 'sign')) continue
    const keys = await adapter.importKeys('v4', fixtures.keys.v4)
    const record = {
      participant: adapter.id,
      protocol: 'v4',
      payloadDataBytes: oversizedData,
      messageBytes: Buffer.byteLength(oversizedMessage, 'utf8'),
      accepted: false,
      tokenBytes: null,
      limitation: null,
    }
    try {
      const token = await adapter.sign('v4', keys, oversizedMessage, fixtures.footer, null, 'default')
      record.accepted = true
      record.tokenBytes = Buffer.byteLength(token, 'utf8')
    } catch (error) {
      record.limitation = error.message
    }
    oversized.push(record)
    await check(`boundary:v4:${adapter.id}:oversized`, async () => record, {
      adapter: adapter.id,
      boundary: 'oversized-payload',
    })
  }

  const footerOver = 'f'.repeat(FOOTER_LIMIT_BYTES + 1)
  const footerBoundary = []
  for (const adapter of adapters) {
    if (!supports(adapter, 'v4', 'sign')) continue
    const keys = await adapter.importKeys('v4', fixtures.keys.v4)
    let accepted = false
    let errorMessage = null
    try {
      await adapter.sign('v4', keys, fixtures.messages.get('0'), footerOver, null, 'default')
      accepted = true
    } catch (error) {
      errorMessage = error.message
    }
    const record = { participant: adapter.id, footerBytes: FOOTER_LIMIT_BYTES + 1, accepted, error: errorMessage }
    footerBoundary.push(record)
    await check(`boundary:v4:${adapter.id}:oversized-footer`, async () => record, {
      adapter: adapter.id,
      boundary: '1024B-footer',
    })
  }

  return { large, results, oversized, footerBoundary }
}
