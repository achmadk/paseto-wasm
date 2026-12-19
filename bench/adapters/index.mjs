// Adapter registry for the headline participants.
import { createPanvaAdapter } from './panva.mjs'
import { createPasetoKitAdapter } from './paseto-kit.mjs'
import { createPasetoWasmAdapter } from './wasm.mjs'

export const ADAPTER_DEFINITIONS = {
  panva: {
    id: 'panva',
    display: 'panva/paseto',
    packageName: 'paseto',
    version: '4.0.1',
    factory: createPanvaAdapter,
  },
  'paseto-kit': {
    id: 'paseto-kit',
    display: 'paseto-kit',
    packageName: 'paseto-kit',
    version: '0.2.1',
    factory: createPasetoKitAdapter,
  },
  'paseto-wasm': {
    id: 'paseto-wasm',
    display: 'paseto-wasm',
    packageName: 'paseto-wasm',
    version: '2.1.0',
    factory: createPasetoWasmAdapter,
  },
}

export function adapterDefinition(id) {
  const definition = ADAPTER_DEFINITIONS[id]
  if (!definition) throw new Error(`Unknown adapter ${id}`)
  return definition
}

export async function createAdapter(id, options) {
  const definition = adapterDefinition(id)
  const adapter = await definition.factory({ ...options, packageVersion: definition.version })
  adapter.displayName = adapter.displayName ?? definition.display
  return adapter
}
