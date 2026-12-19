import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { runProfiles, summarizeCpuProfile } from '../src/profile.mjs'
import { createTestAdapter } from './helpers.mjs'

test('CPU profile summaries rank self samples and flag WASM frames', () => {
  const profile = {
    startTime: 0,
    endTime: 3_000_000,
    nodes: [
      { id: 1, callFrame: { functionName: 'sign', url: 'file:///app/sign.js', lineNumber: 4 }, hitCount: 10 },
      { id: 2, callFrame: { functionName: 'wasm-function[42]', url: 'file:///app/pkg/paseto_wasm_bg.wasm', lineNumber: 0 }, hitCount: 20 },
      { id: 3, callFrame: { functionName: '(anonymous)', url: '', lineNumber: 0 }, hitCount: 0 },
    ],
    samples: [1, 1, 2, 2, 2, 2],
  }
  const summary = summarizeCpuProfile(profile)
  assert.equal(summary.totalSamples, 6)
  assert.equal(summary.frames[0].frame.includes('wasm-function'), true)
  assert.equal(summary.frames[0].selfPercent > 50, true)
  assert.equal(summary.wasmFrames, 1)
  assert.match(summary.symbolization, /partially symbolized/)
})

test('profile capture writes raw cpuprofiles and explicit partial-symbolization summaries', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'paseto-profile-'))
  try {
    const adapter = await createTestAdapter('paseto-wasm')
    const profiles = await runProfiles({
      adapters: [adapter],
      loaders: { 'paseto-wasm': { kind: 'local' } },
      outputDir: dir,
      environmentId: 'test-env',
      replicaId: 'r1',
      durationMs: 250,
      protocols: ['v4'],
      operations: ['sign', 'verify'],
    })
    assert.equal(profiles.length, 2)
    assert.ok(existsSync(join(dir, 'profiles', 'paseto-wasm', 'paseto-wasm-v4-sign-default.cpuprofile')))
    assert.ok(existsSync(join(dir, 'profiles', 'paseto-wasm', 'paseto-wasm-v4-verify-default.cpuprofile')))
    assert.ok(existsSync(join(dir, 'profiles', 'profile-summary.json')))
    for (const profile of profiles) {
      assert.equal(profile.environmentId, 'test-env')
      assert.match(profile.symbolization, /symbolized/)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
