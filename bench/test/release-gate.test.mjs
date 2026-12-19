import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import {
  ReleaseGateError,
  checkReleaseGate,
  REQUIRED_ENTRY_POINTS,
} from '../src/release-gate.mjs'

function writeRelease(root, { version = '2.1.0', omit = null } = {}) {
  const packageDir = join(root, 'node_modules', 'paseto-wasm')
  mkdirSync(packageDir, { recursive: true })
  const exports = {}
  for (const entry of REQUIRED_ENTRY_POINTS) {
    if (entry === omit) continue
    const prefix = entry === '.' ? '' : `${entry.slice(2)}/`
    const importPath = `./pkg/${prefix}paseto_wasm.js`
    const requirePath = `./pkg/${prefix}cjs/paseto_wasm.cjs`
    const typesPath = `./pkg/${prefix}paseto_wasm.d.ts`
    for (const relative of [importPath, requirePath, typesPath]) {
      mkdirSync(join(packageDir, relative, '..'), { recursive: true })
      writeFileSync(join(packageDir, relative), '')
    }
    exports[entry] = { import: importPath, require: requirePath, types: typesPath }
  }
  writeFileSync(join(packageDir, 'package.json'), JSON.stringify({ name: 'paseto-wasm', version, exports }))
  return packageDir
}

test('release gate fails clearly when the registry has no 2.1.0', async () => {
  await assert.rejects(
    checkReleaseGate({
      resolve: async () => {
        throw new Error('E404')
      },
      install: async () => {
        throw new Error('must not install')
      },
    }),
    (error) => {
      assert.ok(error instanceof ReleaseGateError)
      assert.equal(error.exitCode, 3)
      assert.match(error.message, /not available from the registry/)
      assert.match(error.message, /publishing it is a prerequisite/)
      return true
    },
  )
})

test('release gate records entry points when the published fixture exists', async () => {
  const root = mkdtempSync(join(tmpdir(), 'paseto-release-'))
  try {
    let installed = null
    const gate = await checkReleaseGate({
      root,
      resolve: async () => ({
        name: 'paseto-wasm',
        version: '2.1.0',
        integrity: 'sha512-release',
        tarball: 'https://registry.npmjs.org/paseto-wasm/-/paseto-wasm-2.1.0.tgz',
      }),
      install: async ({ participant, name, version }) => {
        const packageDir = writeRelease(root, { version })
        installed = { participant, packageName: name, version, integrity: 'sha512-release', tarball: 'https://registry.npmjs.org/paseto-wasm/-/paseto-wasm-2.1.0.tgz', installedPath: packageDir, installRoot: root, files: { hashed: [] } }
        return installed
      },
    })
    assert.equal(gate.passed, true)
    assert.equal(gate.version, '2.1.0')
    assert.deepEqual(Object.keys(gate.entryPoints), REQUIRED_ENTRY_POINTS)
    assert.equal(installed.packageName, 'paseto-wasm')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('release gate fails when an advertised entry point is missing', async () => {
  const root = mkdtempSync(join(tmpdir(), 'paseto-release-'))
  try {
    await assert.rejects(
      checkReleaseGate({
        root,
        resolve: async () => ({ version: '2.1.0', integrity: 'sha512-release', tarball: 'https://example.test/x.tgz' }),
        install: async ({ participant, name, version }) => {
          const packageDir = writeRelease(root, { version, omit: './v6' })
          return { participant, packageName: name, version, integrity: 'sha512-release', tarball: 'https://example.test/x.tgz', installedPath: packageDir, installRoot: root, files: { hashed: [] } }
        },
      }),
      /missing export \.\/v6/,
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
