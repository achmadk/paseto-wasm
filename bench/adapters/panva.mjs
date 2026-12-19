// panva/paseto 4.0.1 adapter.
//
// The library is async and WebCrypto-backed. Keys are imported from canonical
// PASERK once during setup; sign/verify use the composed PublicProtocol and
// therefore include the library's normal per-call claim serialization and
// validation work.
import { assertAdapter } from './contract.mjs'

const VERSION_MODULES = {
  v4: 'paseto/v4/public',
  v3: 'paseto/v3/public',
}

function uint8(value) {
  return value === null || value === undefined ? undefined : Buffer.from(value, 'utf8')
}

async function buildProtocol(load, version) {
  const { PublicProtocol } = await load.esm('paseto')
  const mod = await load.esm(VERSION_MODULES[version])
  return new PublicProtocol(
    mod.GenerateKeyPairFactory,
    mod.SignFactory,
    mod.VerifyFactory,
    mod.ImportPublicKeyFactory,
    mod.ImportSecretKeyFactory,
  )
}

export async function createPanvaAdapter({ load, packageVersion = '4.0.1' }) {
  const protocols = {
    v4: await buildProtocol(load, 'v4'),
    v3: await buildProtocol(load, 'v3'),
  }

  const adapter = {
    id: 'panva',
    displayName: 'panva/paseto',
    packageName: 'paseto',
    packageVersion,
    capabilities() {
      return {
        versions: ['v3', 'v4'],
        operations: ['sign', 'verify', 'keygen'],
        keyTiers: { v3: ['default'], v4: ['default'] },
        serialization: ['string'],
        sync: false,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      return protocols[version].GenerateKeyPair()
    },
    async importKeys(version, fixtureKeys) {
      const protocol = protocols[version]
      const [secretKey, publicKey] = await Promise.all([
        protocol.ImportSecretKey(fixtureKeys.secretPaserk),
        protocol.ImportPublicKey(fixtureKeys.publicPaserk),
      ])
      return { secretKey, publicKey }
    },
    async sign(version, keys, message, footer, implicit) {
      return protocols[version].Sign(keys.secretKey, JSON.parse(message), {
        footer: uint8(footer),
        implicitAssertion: uint8(implicit),
      })
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      const result = await protocols[version].Verify(keys.publicKey, token, {
        footer: uint8(footer),
        implicitAssertion: uint8(implicit),
        now: options.now instanceof Date ? options.now : undefined,
      })
      return JSON.stringify(result.claims)
    },
    wasmMemoryBytes() {
      return null
    },
  }
  return assertAdapter(adapter)
}
