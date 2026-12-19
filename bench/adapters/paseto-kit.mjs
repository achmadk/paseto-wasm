// paseto-kit 0.2.1 adapter.
//
// paseto-kit is synchronous and ships v4 at the top level and v3 under the v3
// namespace. Keys are imported from canonical PASERK during setup. The sign
// path receives the canonical message string directly, so no harness JSON
// serialization is added to the timed region.
import { assertAdapter } from './contract.mjs'

function decodePayload(payload) {
  if (typeof payload === 'string') return payload
  if (payload instanceof Uint8Array) return Buffer.from(payload).toString('utf8')
  return JSON.stringify(payload)
}

function validationOptions(options) {
  if (!options.validateClaims) return undefined
  return { exp: true, nbf: true, clockToleranceSec: 0 }
}

export async function createPasetoKitAdapter({ load, packageVersion = '0.2.1' }) {
  const kit = await load.esm('paseto-kit')

  const adapter = {
    id: 'paseto-kit',
    displayName: 'paseto-kit',
    packageName: 'paseto-kit',
    packageVersion,
    capabilities() {
      return {
        versions: ['v3', 'v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v3: ['default'], v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      return version === 'v4' ? kit.generateKeyPair() : kit.v3.generateKeyPair()
    },
    async importKeys(version, fixtureKeys) {
      const namespace = version === 'v4' ? kit : kit.v3
      return {
        secretKey: namespace.fromPaserk(fixtureKeys.secretPaserk),
        publicKey: namespace.fromPaserk(fixtureKeys.publicPaserk),
      }
    },
    async sign(version, keys, message, footer, implicit) {
      const opts = { footer: footer ?? undefined, assertion: implicit ?? undefined }
      return version === 'v4'
        ? kit.sign(keys.secretKey, message, opts)
        : kit.v3.sign(keys.secretKey, message, opts)
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      const opts = {
        footer: footer ?? undefined,
        assertion: implicit ?? undefined,
        validate: validationOptions(options),
      }
      const result = version === 'v4'
        ? kit.verify(keys.publicKey, token, opts)
        : kit.v3.verify(keys.publicKey, token, opts)
      return decodePayload(result.payload)
    },
    wasmMemoryBytes() {
      return null
    },
  }
  return assertAdapter(adapter)
}
