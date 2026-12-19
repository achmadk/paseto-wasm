import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import { EnvironmentSchema, captureEnvironment } from '../src/environment.mjs'

function fakeExec(command, args) {
  if (command === 'git') {
    return Promise.resolve({
      stdout: args[0] === 'rev-parse' ? '0123456789abcdef0123456789abcdef01234567' : '',
      stderr: '',
    })
  }
  return Promise.resolve({ stdout: `${command} 1.2.3`, stderr: '' })
}

function walkStrings(value, path = [], found = []) {
  if (typeof value === 'string') {
    found.push([path.join('.'), value])
  } else if (value && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) walkStrings(entry, [...path, key], found)
  }
  return found
}

test('captured environment validates and has no empty values', async () => {
  const environment = await captureEnvironment({
    environmentId: 'e1-wsl-i5-1235u',
    replicaId: 'r1',
    repoRoot: process.cwd(),
    exec: fakeExec,
    now: () => new Date('2026-12-08T00:00:00Z'),
  })
  EnvironmentSchema.parse(environment)
  assert.equal(environment.environmentId, 'e1-wsl-i5-1235u')
  assert.equal(environment.replicaId, 'r1')
  assert.equal(environment.repository.commit, '0123456789abcdef0123456789abcdef01234567')
  const empties = walkStrings(environment).filter(([, value]) => value.trim().length === 0)
  assert.deepEqual(empties, [])
  assert.ok(environment.cores.logical > 0)
  assert.ok(environment.memoryBytes > 0)
})
