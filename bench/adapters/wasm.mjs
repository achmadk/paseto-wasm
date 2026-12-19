// paseto-wasm 2.1.0 adapter (v4 and v3 entry points).
//
// V4 exposes the shipped synchronous API. V3 exposes two T2 tiers:
//   stateful:  V3Signer / V3Verifier (key parsed and public key derived once)
//   stateless: sign_v3_public / verify_v3_public (key re-parsed per call)
// Both V3 tiers produce interchangeable tokens and are reported separately.
import { assertAdapter } from './contract.mjs'

const signerCache = new WeakMap()
const verifierCache = new WeakMap()

function assertClaimsCurrent(message, now) {
  let claims
  try {
    claims = JSON.parse(message)
  } catch {
    return
  }
  const current = now instanceof Date ? now.getTime() : Date.now()
  if (typeof claims.exp === 'string' && Date.parse(claims.exp) <= current) {
    throw new Error('expired token')
  }
  if (typeof claims.nbf === 'string' && Date.parse(claims.nbf) > current) {
    throw new Error('token is not yet valid')
  }
}

export async function createPasetoWasmAdapter({ load, packageVersion = '2.1.0', localBuild = false }) {
  const v4 = load.require('paseto-wasm/v4')
  const v3 = load.require('paseto-wasm/v3')

  const adapter = {
    id: 'paseto-wasm',
    displayName: 'paseto-wasm',
    packageName: 'paseto-wasm',
    packageVersion,
    localBuild,
    capabilities() {
      return {
        versions: ['v3', 'v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v3: ['stateful', 'stateless'], v4: ['default'] },
        serialization: ['string'],
        sync: true,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      return version === 'v4'
        ? v4.generate_v4_public_key_pair()
        : v3.generate_v3_public_key_pair()
    },
    async importKeys(version, fixtureKeys) {
      return { secret: fixtureKeys.secretHex, public: fixtureKeys.publicHex }
    },
    async sign(version, keys, message, footer, implicit, tier = 'default') {
      if (version === 'v4') {
        return v4.sign_v4_public(keys.secret, message, footer, implicit)
      }
      if (tier === 'stateful') {
        let signer = signerCache.get(keys)
        if (!signer) {
          signer = new v3.V3Signer(keys.secret)
          signerCache.set(keys, signer)
        }
        return signer.sign(message, footer, implicit)
      }
      return v3.sign_v3_public(keys.secret, message, footer, implicit)
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      let message
      if (version === 'v4') {
        message = v4.verify_v4_public(keys.public, token, footer, implicit)
      } else if (options.tier === 'stateful') {
        let verifier = verifierCache.get(keys)
        if (!verifier) {
          verifier = new v3.V3Verifier(keys.public)
          verifierCache.set(keys, verifier)
        }
        message = verifier.verify(token, footer, implicit)
      } else {
        message = v3.verify_v3_public(keys.public, token, footer, implicit)
      }
      if (options.validateClaims) assertClaimsCurrent(message, options.now)
      return message
    },
    wasmMemoryBytes() {
      for (const mod of [v4, v3]) {
        const memory = mod.__wasm?.memory ?? mod.__wbindgen_wasm_module?.memory
        if (memory?.buffer) return memory.buffer.byteLength
      }
      return null
    },
  }
  return assertAdapter(adapter)
}
