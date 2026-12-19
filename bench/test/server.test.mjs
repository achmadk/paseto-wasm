import { spawn } from 'node:child_process'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'

const BENCH_ROOT = resolve(import.meta.dirname, '..')
const REPO_ROOT = resolve(BENCH_ROOT, '..')
const SERVER = join(BENCH_ROOT, 'src', 'server', 'adapter-server.mjs')

function startServer() {
  return new Promise((resolveReady, reject) => {
    const child = spawn(process.execPath, [SERVER], {
      env: {
        ...process.env,
        PASETO_BENCH_SERVER_SPEC: JSON.stringify({
          participant: 'paseto-wasm',
          loader: { kind: 'local' },
          repoRoot: REPO_ROOT,
        }),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => {
      stdout += chunk
      for (const line of stdout.split('\n')) {
        if (!line.trim()) continue
        try {
          const parsed = JSON.parse(line)
          if (parsed.ready) {
            resolveReady({ child, port: parsed.port })
            return
          }
        } catch {
          // Wait for the ready frame.
        }
      }
    })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('exit', (code) => reject(new Error(`server exited with ${code}: ${stderr}`)))
  })
}

test('the per-adapter server exposes identical sign and verify routes', async () => {
  const { child, port } = await startServer()
  try {
    const health = await fetch(`http://127.0.0.1:${port}/health`)
    assert.equal(health.status, 200)
    for (const protocol of ['v4', 'v3']) {
      const signed = await fetch(`http://127.0.0.1:${port}/sign`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ protocol, payloadId: '0' }),
      })
      const { token } = await signed.json()
      assert.match(token, new RegExp(`^${protocol}\\.public\\.`))

      const verified = await fetch(`http://127.0.0.1:${port}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ protocol, payloadId: '0' }),
      })
      const body = await verified.json()
      assert.equal(verified.status, 200)
      assert.match(body.message, /"data":"/)
    }
    const missing = await fetch(`http://127.0.0.1:${port}/sign`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ protocol: 'v4', payloadId: 'does-not-exist' }),
    })
    assert.equal(missing.status, 400)
  } finally {
    child.kill('SIGTERM')
    await new Promise((resolveExit) => {
      child.once('exit', resolveExit)
      setTimeout(() => {
        child.kill('SIGKILL')
        resolveExit()
      }, 2000)
    })
  }
})
