#!/usr/bin/env node
// Benchmark CLI. Each subcommand resolves the same validated config, then
// delegates to provenance, gating, measurement, profiling, or reporting.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { ConfigError, defaultConfig, validateConfig } from './config.mjs'

const USAGE = `paseto-wasm benchmark suite

Usage:
  node bench/src/cli.mjs bench [options]    run measurements
  node bench/src/cli.mjs verify [options]   run the correctness gate only
  node bench/src/cli.mjs profile [options]  capture CPU profiles
  node bench/src/cli.mjs report [options]   analyze results and render the report

Options:
  --environment-id <id>   environment identifier (default: local-dev)
  --replica-id <id>       replica identifier (default: r1)
  --seed <integer>        deterministic schedule seed (default: 20261025)
  --protocol <v3|v4|both>
  --operation <sign|verify|keygen|all>
  --tier <T0|T1|T2|T3|stateful|stateless|all>
  --payload-sizes <ids>   comma-separated payload ids (default: all canonical sizes)
  --repetitions <n>       measurement repetitions (default: 1)
  --output-dir <dir>      results directory (default: bench/results)
  --mode <cold|warm|both>
  --measure <latency|throughput|memory|concurrency|server|all>
  --participants <ids>    comma-separated participant ids (default: headline set)
  --local                 explicitly allow the local pkg/ build (never a headline run)
  --experimental          label local build configurations as experimental
  --config <file>         load defaults from a JSON config file
  --dry-run               print the resolved config and schedule without measuring
  -h, --help              show this help
`

function parseArgs(argv) {
  const options = {}
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    if (arg === '--') continue
    if (arg === '-h' || arg === '--help') {
      options.help = true
      continue
    }
    if (!arg.startsWith('--')) {
      throw new ConfigError('argv', `unexpected argument ${arg}`)
    }
    const key = arg.slice(2)
    const next = argv[index + 1]
    const takeValue = () => {
      if (next === undefined || next.startsWith('--')) {
        throw new ConfigError(key, `--${key} requires a value`)
      }
      index += 1
      return next
    }
    switch (key) {
      case 'environment-id':
        options.environmentId = takeValue()
        break
      case 'replica-id':
        options.replicaId = takeValue()
        break
      case 'seed':
        options.seed = Number(takeValue())
        break
      case 'protocol':
        options.protocol = takeValue()
        break
      case 'operation':
        options.operation = takeValue()
        break
      case 'tier':
        options.tier = takeValue()
        break
      case 'payload-sizes':
        options.payloadSizes = takeValue().split(',').map((value) => value.trim())
        break
      case 'repetitions':
        options.repetitions = Number(takeValue())
        break
      case 'output-dir':
        options.outputDir = resolve(takeValue())
        break
      case 'mode':
        options.mode = takeValue()
        break
      case 'measure':
        options.measure = takeValue()
        break
      case 'participants':
        options.participants = takeValue().split(',').map((value) => value.trim())
        break
      case 'local':
        options.localBuild = true
        break
      case 'experimental':
        options.experimental = true
        break
      case 'config':
        options.configFile = resolve(takeValue())
        break
      case 'dry-run':
        options.dryRun = true
        break
      default:
        throw new ConfigError(key, `unknown option --${key}`)
    }
  }
  return options
}

function loadConfigFile(file) {
  let raw
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch (error) {
    throw new ConfigError('config', `could not read ${file}: ${error.message}`)
  }
  return raw
}

export function resolveConfig(argv = process.argv.slice(3)) {
  const options = parseArgs(argv)
  if (options.help) return { help: true }
  const fileConfig = options.configFile ? loadConfigFile(options.configFile) : {}
  const { configFile, dryRun, help, ...cliConfig } = options
  return {
    config: validateConfig({ ...defaultConfig(), ...fileConfig, ...cliConfig }),
    dryRun: Boolean(dryRun),
  }
}

async function main() {
  const command = process.argv[2] ?? 'bench'
  if (command === '-h' || command === '--help' || command === 'help') {
    console.log(USAGE)
    return 0
  }
  if (!['bench', 'verify', 'profile', 'report'].includes(command)) {
    console.error(`Unknown command ${command}\n\n${USAGE}`)
    return 1
  }

  const resolved = resolveConfig(process.argv.slice(3))
  if (resolved.help) {
    console.log(USAGE)
    return 0
  }
  const { config, dryRun } = resolved

  if (command === 'report') {
    const { runReport } = await import('./report-cli.mjs')
    return runReport(config)
  }
  if (command === 'verify') {
    const { runVerifyCommand } = await import('./verify-cli.mjs')
    return runVerifyCommand(config)
  }
  if (command === 'profile') {
    const { runProfileCommand } = await import('./profile-cli.mjs')
    return runProfileCommand(config)
  }
  if (command === 'bench') {
    const { runBenchCommand } = await import('./bench-cli.mjs')
    return runBenchCommand(config, { dryRun })
  }
  return 1
}

main()
  .then((code) => {
    process.exitCode = code ?? 0
  })
  .catch((error) => {
    if (error instanceof ConfigError) {
      console.error(`Config error (${error.field}): ${error.message}`)
      process.exitCode = 1
      return
    }
    console.error(error?.stack || String(error))
    process.exitCode = error?.exitCode ?? 1
  })
