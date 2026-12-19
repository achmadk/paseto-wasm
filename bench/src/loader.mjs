// Module loaders.
//
// A published run gets a loader rooted at the fresh provenance install
// directory. A local development run gets a loader that maps paseto-wasm to the
// repository's built pkg/ tree and is always labeled non-headline.
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export function createPackageLoader(packageRoot) {
  packageRoot = resolve(packageRoot)
  const require = createRequire(join(packageRoot, 'package.json'))
  return {
    root: packageRoot,
    resolve(specifier) {
      return require.resolve(specifier)
    },
    require(specifier) {
      return require(specifier)
    },
    async esm(specifier) {
      return import(pathToFileURL(require.resolve(specifier)).href)
    },
  }
}

export function createLocalLoader(repoRoot) {
  repoRoot = resolve(repoRoot)
  const require = createRequire(join(repoRoot, 'package.json'))
  const localSpecifiers = {
    'paseto-wasm': join(repoRoot, 'pkg', 'cjs', 'paseto_wasm.cjs'),
    'paseto-wasm/v4': join(repoRoot, 'pkg', 'cjs', 'paseto_wasm.cjs'),
    'paseto-wasm/v3': join(repoRoot, 'pkg', 'v3', 'cjs', 'paseto_wasm.cjs'),
    'paseto-wasm/v5': join(repoRoot, 'pkg', 'v5', 'cjs', 'paseto_wasm.cjs'),
    'paseto-wasm/v6': join(repoRoot, 'pkg', 'v6', 'cjs', 'paseto_wasm.cjs'),
  }
  return {
    root: repoRoot,
    local: true,
    resolve(specifier) {
      return localSpecifiers[specifier] ?? require.resolve(specifier)
    },
    require(specifier) {
      return require(localSpecifiers[specifier] ?? specifier)
    },
    async esm(specifier) {
      return import(pathToFileURL(localSpecifiers[specifier] ?? require.resolve(specifier)).href)
    },
  }
}
