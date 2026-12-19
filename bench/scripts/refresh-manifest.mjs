#!/usr/bin/env node
// Regenerate bench/fixtures/manifest.json after an intentional fixture change.
// Normal benchmark runs only validate the manifest; they never refresh it.
import { writeManifest } from '../src/fixtures.mjs'

const manifest = writeManifest()
console.log(
  `Wrote manifest.json: ${Object.keys(manifest.fixtures).length} fixture hashes, ${manifest.messages.length} canonical messages`,
)
