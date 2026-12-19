#!/usr/bin/env node
// Minimal per-adapter HTTP server used only by the T3 server harness.
// It exposes the same JSON routes for every participant so the load generator
// sees identical request and response shapes.
import { createServer } from 'node:http'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createAdapter } from '../../adapters/index.mjs'
import { createLocalLoader, createPackageLoader } from '../loader.mjs'
import { validateFixtures, DEFAULT_FIXTURE_ROOT } from '../fixtures.mjs'
import { defaultTier } from '../../adapters/contract.mjs'

const BENCH_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

function readSpec() {
  const raw = process.env.PASETO_BENCH_SERVER_SPEC
  if (!raw) throw new Error('PASETO_BENCH_SERVER_SPEC is required')
  return JSON.parse(raw)
}

function loaderFor(spec) {
  if (spec.loader?.kind === 'local') return createLocalLoader(spec.repoRoot ?? BENCH_ROOT)
  if (spec.loader?.kind === 'published') return createPackageLoader(spec.loader.installRoot)
  return createPackageLoader(BENCH_ROOT)
}

async function readBody(request) {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  if (chunks.length === 0) return {}
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

function json(response, status, value) {
  const body = JSON.stringify(value)
  response.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
  response.end(body)
}

async function main() {
  const spec = readSpec()
  const fixtures = validateFixtures(spec.fixtureRoot ?? DEFAULT_FIXTURE_ROOT)
  const adapter = await createAdapter(spec.participant, {
    load: loaderFor(spec),
    localBuild: spec.loader?.kind === 'local',
  })
  const keyCache = new Map()
  const tokenCache = new Map()

  async function keysFor(protocol) {
    if (!keyCache.has(protocol)) keyCache.set(protocol, await adapter.importKeys(protocol, fixtures.keys[protocol]))
    return keyCache.get(protocol)
  }

  async function tokenFor(protocol, payloadId, tier) {
    const cacheKey = `${protocol}:${payloadId}:${tier}`
    if (!tokenCache.has(cacheKey)) {
      const message = fixtures.messages.get(String(payloadId))
      if (message === undefined) throw new Error(`Unknown payload id ${payloadId}`)
      tokenCache.set(
        cacheKey,
        await adapter.sign(protocol, await keysFor(protocol), message, fixtures.footer, null, tier),
      )
    }
    return tokenCache.get(cacheKey)
  }

  const server = createServer(async (request, response) => {
    try {
      if (request.method === 'GET' && request.url === '/health') {
        return json(response, 200, { ok: true })
      }
      if (request.method === 'POST' && (request.url === '/sign' || request.url === '/verify')) {
        const body = await readBody(request)
        const protocol = body.protocol === 'v3' ? 'v3' : 'v4'
        const tier = body.tier ?? defaultTier(adapter, protocol)
        const payloadId = body.payloadId ?? '0'
        if (request.url === '/sign') {
          const message = fixtures.messages.get(String(payloadId))
          if (message === undefined) return json(response, 400, { error: `unknown payload ${payloadId}` })
          const token = await adapter.sign(protocol, await keysFor(protocol), message, fixtures.footer, null, tier)
          return json(response, 200, { token })
        }
        const token = await tokenFor(protocol, payloadId, tier)
        const message = await adapter.verify(protocol, await keysFor(protocol), token, fixtures.footer, null, {
          tier,
          validateClaims: true,
        })
        return json(response, 200, { message })
      }
      return json(response, 404, { error: 'not found' })
    } catch (error) {
      return json(response, 500, { error: error.message })
    }
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  process.stdout.write(`${JSON.stringify({ ready: true, port: address.port, participant: adapter.id })}\n`)

  const shutdown = () => server.close(() => process.exit(0))
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

main().catch((error) => {
  console.error(error?.stack || String(error))
  process.exitCode = 1
})
