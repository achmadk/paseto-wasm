// Adapter contract shared by every benchmark participant.
//
// An adapter translates one library's public API into normalized inputs and
// outputs. It must not tune the library, cache work that the library would do
// per call, or hide an unsupported operation.
export const REQUIRED_METHODS = ['capabilities', 'createKeys', 'importKeys', 'sign', 'verify']
export const REQUIRED_CAPABILITY_FIELDS = ['versions', 'operations', 'keyTiers', 'serialization', 'sync', 'claimValidation']
export const PROTOCOLS = ['v3', 'v4']
export const OPERATIONS = ['sign', 'verify', 'keygen']

export class AdapterContractError extends Error {
  constructor(message) {
    super(message)
    this.name = 'AdapterContractError'
  }
}

function assertArrayOfStrings(value, field) {
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
    throw new AdapterContractError(`capabilities().${field} must be an array of strings`)
  }
}

export function validateCapabilities(capabilities) {
  if (capabilities === null || typeof capabilities !== 'object') {
    throw new AdapterContractError('capabilities() must return an object')
  }
  for (const field of REQUIRED_CAPABILITY_FIELDS) {
    if (!(field in capabilities)) {
      throw new AdapterContractError(`capabilities() is missing ${field}`)
    }
  }
  assertArrayOfStrings(capabilities.versions, 'versions')
  assertArrayOfStrings(capabilities.operations, 'operations')
  assertArrayOfStrings(capabilities.serialization, 'serialization')
  if (capabilities.keyTiers === null || typeof capabilities.keyTiers !== 'object') {
    throw new AdapterContractError('capabilities().keyTiers must be an object keyed by protocol version')
  }
  for (const version of capabilities.versions) {
    if (!Array.isArray(capabilities.keyTiers[version]) || capabilities.keyTiers[version].length === 0) {
      throw new AdapterContractError(`capabilities().keyTiers.${version} must be a non-empty array`)
    }
  }
  if (typeof capabilities.sync !== 'boolean') {
    throw new AdapterContractError('capabilities().sync must be a boolean')
  }
  if (typeof capabilities.claimValidation !== 'boolean') {
    throw new AdapterContractError('capabilities().claimValidation must be a boolean')
  }
  for (const version of capabilities.versions) {
    if (!PROTOCOLS.includes(version)) {
      throw new AdapterContractError(`unsupported protocol version ${version}`)
    }
  }
  for (const operation of capabilities.operations) {
    if (!OPERATIONS.includes(operation)) {
      throw new AdapterContractError(`unsupported operation ${operation}`)
    }
  }
  return capabilities
}

export function assertAdapter(adapter) {
  if (adapter === null || typeof adapter !== 'object') {
    throw new AdapterContractError('adapter must be an object')
  }
  for (const method of REQUIRED_METHODS) {
    if (typeof adapter[method] !== 'function') {
      throw new AdapterContractError(`adapter is missing required method ${method}()`)
    }
  }
  if (typeof adapter.id !== 'string' || adapter.id.length === 0) {
    throw new AdapterContractError('adapter.id must be a non-empty string')
  }
  validateCapabilities(adapter.capabilities())
  return adapter
}

export function supports(adapter, version, operation, tier) {
  const capabilities = adapter.capabilities()
  if (!capabilities.versions.includes(version)) return false
  if (!capabilities.operations.includes(operation)) return false
  if (operation === 'keygen') return true
  const tiers = capabilities.keyTiers[version] ?? []
  return tier === undefined || tiers.includes(tier)
}

export function defaultTier(adapter, version) {
  return adapter.capabilities().keyTiers[version][0]
}

export function capabilityMatrix(adapters) {
  return adapters.map((adapter) => {
    const capabilities = adapter.capabilities()
    return {
      participant: adapter.id,
      packageName: adapter.packageName,
      packageVersion: adapter.packageVersion,
      versions: capabilities.versions,
      operations: capabilities.operations,
      keyTiers: capabilities.keyTiers,
      serialization: capabilities.serialization,
      sync: capabilities.sync,
      claimValidation: capabilities.claimValidation,
      wasmMemory: typeof adapter.wasmMemoryBytes === 'function',
      gaps: PROTOCOLS.filter((version) => !capabilities.versions.includes(version)),
    }
  })
}
