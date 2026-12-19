// Operation preparation and invocation shared by timing, memory, concurrency,
// server, and profiling measurements.
import { defaultTier } from '../../adapters/contract.mjs'

export async function prepareOperation(spec, adapter, fixtures) {
  const version = spec.protocol
  if (spec.operation === 'keygen') {
    return {
      version,
      keys: null,
      message: null,
      footer: fixtures.footer,
      token: null,
      run: () => adapter.createKeys(version),
    }
  }

  const keys = await adapter.importKeys(version, fixtures.keys[version])
  const message = fixtures.messages.get(String(spec.payloadId))
  if (message === undefined) throw new Error(`Unknown payload id ${spec.payloadId}`)
  const footer = fixtures.footer
  const tier = spec.keyTier ?? defaultTier(adapter, version)

  if (spec.operation === 'sign') {
    return {
      version,
      keys,
      message,
      footer,
      token: null,
      run: () => adapter.sign(version, keys, message, footer, null, tier),
    }
  }

  const token = await adapter.sign(version, keys, message, footer, null, tier)
  return {
    version,
    keys,
    message,
    footer,
    token,
    run: () => adapter.verify(version, keys, token, footer, null, { tier, validateClaims: true }),
  }
}

export function callBefore(before, run) {
  return async () => {
    await before?.()
    return run()
  }
}
