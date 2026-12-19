// Key representation bridging.
//
// The canonical fixtures carry the same keypair as raw hex and PASERK. Each
// adapter imports the representation its public API accepts. Conversion is a
// setup cost and is recorded so an in-call conversion can never be mistaken for
// measured signing or verification work.
import { createLocalLoader } from './loader.mjs'

export const KEY_REPRESENTATIONS = {
  panva: 'paserk',
  'paseto-kit': 'paserk',
  'paseto-wasm': 'hex',
}

export function keyRepresentation(participant) {
  return KEY_REPRESENTATIONS[participant] ?? 'unknown'
}

function wasmModules(load) {
  return {
    v4: load.require('paseto-wasm/v4'),
    v3: load.require('paseto-wasm/v3'),
  }
}

function paserkFunctions(modules, version) {
  if (version === 'v4') {
    return {
      secret: (hex) => modules.v4.key_to_paserk_secret(hex),
      public: (hex) => modules.v4.key_to_paserk_public(hex),
      toSecret: (paserk) => modules.v4.paserk_secret_to_key(paserk),
      toPublic: (paserk) => modules.v4.paserk_public_to_key(paserk),
    }
  }
  return {
    secret: (hex) => modules.v3.key_to_paserk_v3_secret(hex),
    public: (hex) => modules.v3.key_to_paserk_v3_public(hex),
    toSecret: (paserk) => modules.v3.paserk_v3_secret_to_key(paserk),
    toPublic: (paserk) => modules.v3.paserk_v3_public_to_key(paserk),
  }
}

export function bridgeFixtureKeys(version, fixtureKeys, { load = createLocalLoader(process.cwd()) } = {}) {
  const modules = wasmModules(load)
  const functions = paserkFunctions(modules, version)

  const raw = {
    secretHex: functions.toSecret(fixtureKeys.secretPaserk),
    publicHex: functions.toPublic(fixtureKeys.publicPaserk),
  }
  if (raw.secretHex !== fixtureKeys.secretHex) {
    throw new Error(`${version} PASERK secret did not round-trip to the fixture raw hex`)
  }
  if (raw.publicHex !== fixtureKeys.publicHex) {
    throw new Error(`${version} PASERK public did not round-trip to the fixture raw hex`)
  }

  return {
    raw,
    paserk: {
      secretPaserk: functions.secret(raw.secretHex),
      publicPaserk: functions.public(raw.publicHex),
    },
    representations: ['hex', 'paserk'],
  }
}

export function keyBridgePlan(participants, version) {
  return participants.map((participant) => {
    const representation = keyRepresentation(participant)
    return {
      participant,
      protocol: version,
      keyRepresentation: representation,
      conversions: representation === 'hex'
        ? [{ from: 'paserk', to: 'hex', timing: 'setup' }]
        : [],
      timedConversion: false,
    }
  })
}
