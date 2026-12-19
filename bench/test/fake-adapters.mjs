// Deterministic in-memory adapters used only by tests. They implement the
// adapter contract with a simple authenticated encoding so the gate and runner
// can be exercised without any published package.
import { createHash, randomUUID } from 'node:crypto'

function encode(value) {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')
}

function decode(value) {
  return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
}

function digest(parts) {
  return createHash('sha256').update(parts.join('\u0000')).digest('hex')
}

function publicOf(keys) {
  return keys.public ?? keys.publicKey ?? keys.publicHex
}

function secretOf(keys) {
  return keys.secret ?? keys.secretKey ?? keys.secretHex
}

export function createFakeAdapter(id = 'fake', mutations = {}) {
  const versions = mutations.omitVersion ? ['v3', 'v4'].filter((version) => version !== mutations.omitVersion) : ['v3', 'v4']
  const operations = mutations.omitOperation
    ? ['sign', 'verify', 'keygen'].filter((operation) => operation !== mutations.omitOperation)
    : ['sign', 'verify', 'keygen']

  return {
    id,
    displayName: id,
    packageName: `fake-${id}`,
    packageVersion: '1.0.0',
    capabilities() {
      return {
        versions,
        operations,
        keyTiers: {
          v3: ['stateful', 'stateless'],
          v4: ['default'],
        },
        serialization: ['string'],
        sync: false,
        claimValidation: true,
      }
    },
    async createKeys(version) {
      if (mutations.failKeygen) throw new Error(`${id} keygen failure`)
      return {
        secret: `secret-${id}-${version}`,
        public: `public-${id}-${version}`,
        secretKey: `secret-${id}-${version}`,
        publicKey: `public-${id}-${version}`,
      }
    },
    async importKeys(version, fixtureKeys) {
      return {
        secret: fixtureKeys.secretHex,
        public: fixtureKeys.publicHex,
        secretKey: fixtureKeys.secretHex,
        publicKey: fixtureKeys.publicHex,
      }
    },
    async sign(version, keys, message, footer, implicit, tier = 'default') {
      if (mutations.failSign) throw new Error(`${id} sign failure`)
      const body = {
        // v4 tokens must be byte-identical across fake producers, so the
        // producer marker is only present where the test needs to reject it.
        producer: version === 'v3' || mutations.rejectProducer ? id : undefined,
        message,
        footer: footer ?? null,
        implicit: implicit ?? null,
        tier,
        nonce: version === 'v3' && !mutations.deterministicV3 ? randomUUID() : '',
        publicKey: publicOf(keys),
        corruptV4: mutations.corruptV4 && version === 'v4' ? 'corrupt' : null,
      }
      const signature = digest([JSON.stringify(body), publicOf(keys), secretOf(keys)])
      let token = `${version}.public.${encode({ ...body, signature })}`
      if (footer) token += `.${Buffer.from(footer, 'utf8').toString('base64url')}`
      if (mutations.hugeToken && Buffer.byteLength(message, 'utf8') > 40 * 1024) {
        token += Buffer.alloc(24 * 1024, 1).toString('base64url')
      }
      return token
    },
    async verify(version, keys, token, footer, implicit, options = {}) {
      if (mutations.failVerify) throw new Error(`${id} verify failure`)
      const segments = token.split('.')
      if (segments.length < 3 || segments[0] !== version || segments[1] !== 'public') {
        throw new Error('malformed token')
      }
      let body
      try {
        body = decode(segments[2])
      } catch {
        throw new Error('malformed token payload')
      }
      if (mutations.rejectProducer && body.producer !== id) {
        throw new Error(`rejects token from ${body.producer}`)
      }
      if (body.footer !== (footer ?? null)) throw new Error('footer mismatch')
      if (body.implicit !== (implicit ?? null)) throw new Error('implicit assertion mismatch')
      const expectedFooter = footer ? Buffer.from(footer, 'utf8').toString('base64url') : null
      if ((segments[3] ?? null) !== expectedFooter) throw new Error('footer segment mismatch')

      const { signature, ...unsigned } = body
      const expected = digest([JSON.stringify(unsigned), publicOf(keys), secretOf(keys)])
      if (!mutations.acceptTampered && signature !== expected) {
        throw new Error('signature mismatch')
      }
      if (options.validateClaims) {
        let claims
        try {
          claims = JSON.parse(body.message)
        } catch {
          throw new Error('claims are not JSON')
        }
        const now = options.now instanceof Date ? options.now.getTime() : Date.now()
        if (!mutations.acceptExpired && typeof claims.exp === 'string' && Date.parse(claims.exp) <= now) throw new Error('expired token')
        if (typeof claims.nbf === 'string' && Date.parse(claims.nbf) > now) throw new Error('token not yet valid')
      }
      return body.message
    },
    wasmMemoryBytes() {
      return null
    },
  }
}

export function createFakeAdapters(mutationsById = {}) {
  return ['alpha', 'beta', 'gamma'].map((id) => createFakeAdapter(id, mutationsById[id] ?? {}))
}
