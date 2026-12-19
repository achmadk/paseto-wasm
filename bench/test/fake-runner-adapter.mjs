// Deterministic adapter used by runner tests. It is loaded by the worker from
// a file path, never registered as a headline participant.
export function createAdapter(options = {}) {
  const id = options.id ?? 'fake-runner'
  const delayUs = options.delayUs ?? 100
  const rising = options.rising ?? false
  const allocate = options.allocate ?? false
  const sync = options.sync ?? false
  let calls = 0
  const retained = []

  async function pause() {
    calls += 1
    const duration = rising ? delayUs * (1 + calls * 0.25) : delayUs
    await new Promise((resolve) => setTimeout(resolve, duration / 1000))
  }

  return {
    id,
    packageName: `fake-${id}`,
    packageVersion: '1.0.0',
    capabilities() {
      return {
        versions: options.versions ?? ['v4'],
        operations: options.operations ?? ['sign', 'verify', 'keygen'],
        keyTiers: { v4: ['default'], v3: ['default'] },
        serialization: ['string'],
        sync,
        claimValidation: false,
      }
    },
    async createKeys(version) {
      await pause()
      return { secret: `secret-${version}`, public: `public-${version}` }
    },
    async importKeys(version) {
      return { secret: `secret-${version}`, public: `public-${version}` }
    },
    async sign(version, keys, message, footer) {
      if (options.hang) {
        // Keep the worker alive so the orchestrator's timeout is what ends it.
        setInterval(() => {}, 1000)
        return new Promise(() => {})
      }
      await pause()
      if (allocate && retained.length < 1024) retained.push(new Uint8Array(64 * 1024))
      return `${version}.public.${Buffer.from(JSON.stringify({ message, footer, keys: keys.public })).toString('base64url')}`
    },
    async verify(version, keys, token) {
      await pause()
      const segments = token.split('.')
      if (segments.length < 3 || segments[0] !== version) throw new Error('bad token')
      const body = JSON.parse(Buffer.from(segments[2], 'base64url').toString('utf8'))
      if (body.keys !== keys.public) throw new Error('wrong key')
      return body.message
    },
    wasmMemoryBytes() {
      return options.wasmBytes ?? null
    },
  }
}
