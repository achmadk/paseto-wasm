#!/usr/bin/env node
// Pack the package, install the tarball into a fresh project, and verify every
// declared entry point loads from both ESM and CommonJS. This is the release
// smoke test that catches missing generated files before `npm publish`.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const tempRoot = mkdtempSync(join(tmpdir(), 'paseto-wasm-tarball-'))
const packDir = join(tempRoot, 'pack')
const projectDir = join(tempRoot, 'project')

const ENTRY_POINTS = ['.', './v3', './v4', './v5', './v6']
const EXPECTED_EXPORTS = {
  '.': ['generate_v4_local_key', 'sign_v4_public', 'verify_v4_public'],
  './v3': ['generate_v3_public_key_pair', 'sign_v3_public', 'verify_v3_public', 'V3Signer', 'V3Verifier'],
  './v4': ['generate_v4_local_key', 'sign_v4_public', 'verify_v4_public'],
  './v5': ['generate_v5_local_key', 'encrypt_v5_local', 'decrypt_v5_local'],
  './v6': ['generate_v6_local_key', 'sign_v6_public', 'verify_v6_public'],
}

function run(command, args, options = {}) {
  return execFileSync(command, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...options,
  })
}

function fail(message) {
  console.error(`\nTarball smoke test failed: ${message}`)
  process.exitCode = 1
  throw new Error(message)
}

function assert(condition, message) {
  if (!condition) fail(message)
}

function checkInstalledPackage(installedDir, tarballFiles) {
  const manifest = JSON.parse(readFileSync(join(installedDir, 'package.json'), 'utf8'))
  assert(manifest.version === '2.1.0', `installed version is ${manifest.version}, expected 2.1.0`)

  for (const entry of ENTRY_POINTS) {
    const exportConfig = manifest.exports?.[entry]
    assert(exportConfig, `package.json is missing export ${entry}`)
    for (const key of ['import', 'require', 'types']) {
      const relative = exportConfig[key]
      assert(relative, `export ${entry} is missing its ${key} path`)
      assert(existsSync(join(installedDir, relative)), `installed package is missing ${entry} ${key} file: ${relative}`)
      const packedPath = relative.replace(/^\.\//, '')
      assert(
        tarballFiles.has(packedPath) || tarballFiles.has(`package/${packedPath}`),
        `tarball is missing ${entry} ${key} file: ${relative}`,
      )
    }
  }
}

function writeFixture(project, name, contents) {
  writeFileSync(join(project, name), contents)
}

function main() {
  mkdirSync(packDir, { recursive: true })
  mkdirSync(projectDir, { recursive: true })

  console.log('Packing paseto-wasm...')
  const packOutput = JSON.parse(
    run('npm', ['pack', '--json', '--pack-destination', packDir], { cwd: repoRoot }),
  )
  const packed = packOutput[0]
  assert(packed?.filename, 'npm pack did not report a filename')
  const tarball = join(packDir, packed.filename)
  const tarballFiles = new Set((packed.files ?? []).map((file) => file.path))
  console.log(`Packed ${packed.filename} (${packed.entryCount} files)`)

  writeFileSync(
    join(projectDir, 'package.json'),
    JSON.stringify({ name: 'paseto-wasm-tarball-smoke', private: true, type: 'module' }, null, 2) + '\n',
  )

  console.log('Installing tarball into a fresh project...')
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', tarball], { cwd: projectDir })

  const installedDir = join(projectDir, 'node_modules', 'paseto-wasm')
  checkInstalledPackage(installedDir, tarballFiles)

  writeFixture(
    projectDir,
    'esm-smoke.mjs',
    `import * as root from 'paseto-wasm'
import * as v3 from 'paseto-wasm/v3'
import * as v4 from 'paseto-wasm/v4'
import * as v5 from 'paseto-wasm/v5'
import * as v6 from 'paseto-wasm/v6'

const modules = { '.': root, './v3': v3, './v4': v4, './v5': v5, './v6': v6 }
const expected = ${JSON.stringify(EXPECTED_EXPORTS, null, 2)}
for (const [entry, names] of Object.entries(expected)) {
  for (const name of names) {
    if (!(name in modules[entry])) {
      throw new Error(\`ESM import \${entry} is missing export \${name}\`)
    }
  }
}
console.log('ESM_OK')
`,
  )

  writeFixture(
    projectDir,
    'cjs-smoke.cjs',
    `const root = require('paseto-wasm')
const v3 = require('paseto-wasm/v3')
const v4 = require('paseto-wasm/v4')
const v5 = require('paseto-wasm/v5')
const v6 = require('paseto-wasm/v6')

const modules = { '.': root, './v3': v3, './v4': v4, './v5': v5, './v6': v6 }
const expected = ${JSON.stringify(EXPECTED_EXPORTS, null, 2)}
for (const [entry, names] of Object.entries(expected)) {
  for (const name of names) {
    if (!(name in modules[entry])) {
      throw new Error(\`CJS require \${entry} is missing export \${name}\`)
    }
  }
}

const keyPair = v3.generate_v3_public_key_pair()
const signer = new v3.V3Signer(keyPair.secret)
const verifier = new v3.V3Verifier(keyPair.public)
const payload = '{"sub":"tarball-smoke"}'
const token = signer.sign(payload, null, null)
const verified = verifier.verify(token, null, null)
if (verified !== payload) {
  throw new Error('V3Signer/V3Verifier round-trip failed')
}
if (v3.verify_v3_public(keyPair.public, token, null, null) !== payload) {
  throw new Error('V3Signer token did not verify with the stateless API')
}
console.log('CJS_OK')
`,
  )

  const esmOutput = run(process.execPath, ['esm-smoke.mjs'], { cwd: projectDir })
  assert(esmOutput.includes('ESM_OK'), 'ESM smoke test did not report success')
  const cjsOutput = run(process.execPath, ['cjs-smoke.cjs'], { cwd: projectDir })
  assert(cjsOutput.includes('CJS_OK'), 'CJS smoke test did not report success')

  console.log('ESM and CJS entry points load; V3Signer/V3Verifier round-trip passed.')
  console.log(`Tarball smoke test passed: ${packed.filename}`)
}

try {
  main()
} catch (error) {
  if (!process.exitCode) {
    console.error(error?.stack || String(error))
    process.exitCode = 1
  }
} finally {
  rmSync(tempRoot, { recursive: true, force: true })
}
