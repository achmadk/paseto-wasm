// Shared test helpers. Tests never require the published paseto-wasm package;
// the wasm adapter reads the local pkg/ tree through the local loader.
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createAdapter } from '../adapters/index.mjs'
import { validateFixtures } from '../src/fixtures.mjs'
import { createLocalLoader, createPackageLoader } from '../src/loader.mjs'

export const BENCH_ROOT = resolve(fileURLToPath(import.meta.url), '..', '..')
export const REPO_ROOT = resolve(BENCH_ROOT, '..')

export function loadFixtures() {
  return validateFixtures()
}

export function packageLoader() {
  return createPackageLoader(BENCH_ROOT)
}

export function localLoader() {
  return createLocalLoader(REPO_ROOT)
}

export async function createTestAdapter(id) {
  if (id === 'paseto-wasm') {
    return createAdapter(id, { load: localLoader(), localBuild: true })
  }
  return createAdapter(id, { load: packageLoader() })
}

export async function createAllTestAdapters() {
  return Promise.all(['panva', 'paseto-kit', 'paseto-wasm'].map((id) => createTestAdapter(id)))
}

export function assert(condition, message) {
  if (!condition) throw new Error(message)
}
