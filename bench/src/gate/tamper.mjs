// Negative-path gate: every verifier that claims support must reject tampered,
// wrong-key, expired, and malformed tokens.
import { supports } from '../../adapters/contract.mjs'

function flipSegmentByte(value, index, position) {
  const segments = value.split('.')
  const segment = segments[index]
  if (!segment || segment.length === 0) return value
  const bytes = Buffer.from(segment, 'base64url')
  if (bytes.length === 0) return value
  const offset = position === 'last' ? bytes.length - 1 : 0
  bytes[offset] ^= 0x01
  segments[index] = bytes.toString('base64url')
  return segments.join('.')
}

export function tamperCases(version, token) {
  return [
    {
      case: 'payload',
      description: 'one message byte changed before the signature',
      token: flipSegmentByte(token, 2, 'first'),
      footer: (fixtures) => fixtures.footer,
    },
    {
      case: 'footer',
      description: 'one footer byte changed',
      token: flipSegmentByte(token, 3, 'first'),
      footer: (fixtures) => fixtures.footer,
    },
    {
      case: 'signature',
      description: 'one signature byte changed',
      token: flipSegmentByte(token, 2, 'last'),
      footer: (fixtures) => fixtures.footer,
    },
  ]
}

export function expiredMessage(fixtures) {
  return JSON.stringify({
    ...fixtures.claims,
    exp: '2020-01-01T00:00:00Z',
  })
}

export async function runTamperSuite({ adapters, fixtures, check }) {
  const records = []
  for (const version of ['v3', 'v4']) {
    const producer = adapters.find((adapter) => supports(adapter, version, 'sign'))
    if (!producer) {
      records.push({ protocol: version, case: 'producer', result: 'capability-gap' })
      continue
    }
    const producerKeys = await producer.importKeys(version, fixtures.keys[version])
    const producerTier = producer.capabilities().keyTiers[version][0]
    const message = fixtures.messages.get('0')
    const token = await producer.sign(version, producerKeys, message, fixtures.footer, null, producerTier)

    const cases = tamperCases(version, token)
    cases.push({
      case: 'wrongKey',
      description: 'a different public key',
      token,
      footer: () => fixtures.footer,
      wrongKey: true,
    })
    cases.push({
      case: 'expired',
      description: 'exp claim in the past',
      token: await producer.sign(
        version,
        producerKeys,
        expiredMessage(fixtures),
        fixtures.footer,
        null,
        producerTier,
      ),
      footer: () => fixtures.footer,
      validateClaims: true,
      now: new Date('2026-01-01T00:00:00Z'),
    })
    cases.push({
      case: 'malformed',
      description: 'not a PASETO token',
      token: 'not-a-paseto-token',
      footer: () => fixtures.footer,
    })

    for (const testCase of cases) {
      for (const verifier of adapters) {
        if (!supports(verifier, version, 'verify')) {
          records.push({
            protocol: version,
            case: testCase.case,
            verifier: verifier.id,
            result: 'capability-gap',
            failureReason: 'verify not supported',
          })
          continue
        }
        const record = {
          protocol: version,
          case: testCase.case,
          description: testCase.description,
          verifier: verifier.id,
          result: 'pass',
          failureReason: null,
        }
        await check(
          `tamper:${version}:${testCase.case}:${verifier.id}`,
          async () => {
            const keys = testCase.wrongKey
              ? await verifier.createKeys(version)
              : await verifier.importKeys(version, fixtures.keys[version])
            const verifyKeys = testCase.wrongKey
              ? {
                  public: keys.public,
                  publicKey: keys.publicKey,
                  publicHex: keys.publicHex,
                }
              : keys
            let rejected = false
            let reason = null
            try {
              await verifier.verify(version, verifyKeys, testCase.token, testCase.footer(fixtures), null, {
                tier: verifier.capabilities().keyTiers[version][0],
                validateClaims: Boolean(testCase.validateClaims),
                now: testCase.now,
              })
            } catch (error) {
              rejected = true
              reason = error.message
            }
            record.verifierReason = reason
            if (!rejected) {
              record.result = 'fail'
              record.failureReason = 'verifier accepted a tampered input'
              throw new Error(record.failureReason)
            }
            return record
          },
          {
            protocol: version,
            case: testCase.case,
            verifier: verifier.id,
            onResult: (result) => {
              records.push({
                ...record,
                result: result.status,
                failureReason: result.error ?? null,
              })
            },
          },
        )
      }
    }
  }
  return records
}
