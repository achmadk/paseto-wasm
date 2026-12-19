import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { strict as assert } from 'node:assert'
import {
  ProvenanceError,
  assertInstalledProvenance,
  assertPublishedSpec,
  hashShippedFiles,
  isLocalSpecifier,
  parseNpmView,
  provenanceSummary,
} from '../src/provenance.mjs'

const VALID_VIEW = JSON.stringify({
  version: '4.0.1',
  'dist.integrity': 'sha512-abc',
  'dist.tarball': 'https://registry.npmjs.org/paseto/-/paseto-4.0.1.tgz',
})

test('parses a valid registry view fixture', () => {
  const record = parseNpmView(VALID_VIEW, 'paseto', '4.0.1')
  assert.deepEqual(record, {
    name: 'paseto',
    version: '4.0.1',
    integrity: 'sha512-abc',
    tarball: 'https://registry.npmjs.org/paseto/-/paseto-4.0.1.tgz',
  })
})

test('rejects file, link, workspace, and git specifiers', () => {
  for (const specifier of ['file:../paseto', 'link:../paseto', 'workspace:*', 'git+https://example.com/x.git']) {
    assert.equal(isLocalSpecifier(specifier), true)
    assert.throws(
      () => assertPublishedSpec(specifier, '4.0.1'),
      (error) => error instanceof ProvenanceError && /local path or git/.test(error.message),
    )
  }
  assert.throws(
    () => assertPublishedSpec('paseto', '^4.0.1'),
    (error) => error instanceof ProvenanceError && /exact registry version/.test(error.message),
  )
})

test('rejects a registry view whose version differs or whose tarball is local', () => {
  assert.throws(
    () => parseNpmView(VALID_VIEW, 'paseto', '4.0.2'),
    (error) => error instanceof ProvenanceError && /expected 4\.0\.2/.test(error.message),
  )
  assert.throws(
    () => parseNpmView(
      JSON.stringify({ version: '4.0.1', 'dist.integrity': 'sha512-abc', 'dist.tarball': 'file:./paseto.tgz' }),
      'paseto',
      '4.0.1',
    ),
    /not an HTTP\(S\) artifact/,
  )
})

test('hashes shipped wasm and type files, sorted by path', () => {
  const root = mkdtempSync(join(tmpdir(), 'paseto-hash-'))
  try {
    mkdirSync(join(root, 'pkg', 'v3'), { recursive: true })
    writeFileSync(join(root, 'pkg', 'paseto_wasm_bg.wasm'), 'wasm-v4')
    writeFileSync(join(root, 'pkg', 'paseto_wasm.d.ts'), 'types-v4')
    writeFileSync(join(root, 'pkg', 'v3', 'paseto_wasm_bg.wasm'), 'wasm-v3')
    writeFileSync(join(root, 'README.md'), 'readme')

    const result = hashShippedFiles(root)
    assert.deepEqual(result.hashed.map((file) => file.path), ['pkg/paseto_wasm.d.ts', 'pkg/paseto_wasm_bg.wasm', 'pkg/v3/paseto_wasm_bg.wasm'])
    assert.ok(result.files.every((file) => /^[0-9a-f]{64}$/.test(file.sha256)))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('installed provenance requires matching name/version and rejects local lock entries', () => {
  const root = mkdtempSync(join(tmpdir(), 'paseto-provenance-'))
  try {
    const packageDir = join(root, 'node_modules', 'paseto')
    mkdirSync(packageDir, { recursive: true })
    writeFileSync(join(packageDir, 'package.json'), JSON.stringify({ name: 'paseto', version: '4.0.1' }))
    assert.equal(assertInstalledProvenance(packageDir, { name: 'paseto', version: '4.0.1' }).version, '4.0.1')
    assert.throws(
      () => assertInstalledProvenance(packageDir, { name: 'paseto', version: '4.0.2' }),
      /does not match/,
    )

    writeFileSync(
      join(root, 'package-lock.json'),
      JSON.stringify({ packages: { 'node_modules/paseto': { resolved: 'file:../paseto' } } }),
    )
    assert.throws(
      () => assertInstalledProvenance(packageDir, { name: 'paseto', version: '4.0.1' }),
      /local, link, or git specifier/,
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('provenance summary includes hashed entry points', () => {
  const summary = provenanceSummary({
    participant: 'paseto',
    packageName: 'paseto',
    version: '4.0.1',
    integrity: 'sha512-abc',
    tarball: 'https://example.test/paseto.tgz',
    installedPath: '/tmp/paseto',
    files: { hashed: [{ path: 'pkg/paseto_wasm_bg.wasm', sha256: 'a'.repeat(64) }] },
  })
  assert.equal(summary.version, '4.0.1')
  assert.equal(summary.hashed.length, 1)
})
