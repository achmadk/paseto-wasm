// Minimal adapter template used by the documentation and its conformance test.
//
// It wraps paseto-kit here only so the template is runnable in this repository.
// Replace the import with the package under test, keep setup outside the timed
// region, and declare every unsupported version/operation/tier as a capability
// gap instead of inventing a measurement.
import { assertAdapter } from '../contract.mjs'

export async function createTemplateAdapter({ load, packageVersion = '0.0.0' }) {
  const lib = await load.esm('paseto-kit')

  const adapter = {
    id: 'template',
    displayName: 'template adapter',
    packageName: 'your-package',
    packageVersion,
    capabilities() {
      return {
        versions: ['v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      if (version !== 'v4') throw new Error(`template adapter does not support ${version}`)
      return lib.generateKeyPair()
    },
    async importKeys(version, fixtureKeys) {
      if (version !== 'v4') throw new Error(`template adapter does not support ${version}`)
      return {
        secretKey: lib.fromPaserk(fixtureKeys.secretPaserk),
        publicKey: lib.fromPaserk(fixtureKeys.publicPaserk),
      }
    },
    async sign(version, keys, message, footer, implicit) {
      if (version !== 'v4') throw new Error(`template adapter does not support ${version}`)
      return lib.sign(keys.secretKey, message, {
        footer: footer ?? undefined,
        assertion: implicit ?? undefined,
      })
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      if (version !== 'v4') throw new Error(`template adapter does not support ${version}`)
      const result = lib.verify(keys.publicKey, token, {
        footer: footer ?? undefined,
        assertion: implicit ?? undefined,
        validate: options.validateClaims ? { exp: true, nbf: true, clockToleranceSec: 0 } : undefined,
      })
      return typeof result.payload === 'string' ? result.payload : JSON.stringify(result.payload)
    },
  }
  return assertAdapter(adapter)
}
