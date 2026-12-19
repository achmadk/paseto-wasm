// Environment capture. Every run records enough host and toolchain detail to
// keep its claims scoped to one machine image and toolchain.
import { existsSync, readFileSync } from 'node:fs'
import { hostname, availableParallelism, cpus, platform, arch, release, totalmem } from 'node:os'
import { execa } from 'execa'
import { z } from 'zod'

export const EnvironmentSchema = z.object({
  schemaVersion: z.literal(1),
  environmentId: z.string().min(1),
  replicaId: z.string().min(1),
  capturedAt: z.string().min(1),
  hostname: z.string().min(1),
  platform: z.string().min(1),
  arch: z.string().min(1),
  kernel: z.string().min(1),
  osImage: z.string().min(1),
  cpuModel: z.string().min(1),
  cores: z.object({
    logical: z.number().int().positive(),
    physical: z.number().int().positive(),
    available: z.number().int().positive(),
  }),
  memoryBytes: z.number().int().positive(),
  virtualization: z.string().min(1),
  cgroup: z.object({
    cpuMax: z.string().min(1),
    memoryMax: z.string().min(1),
  }),
  node: z.object({
    version: z.string().min(1),
    execPath: z.string().min(1),
    flags: z.array(z.string()),
  }),
  packageManagers: z.object({
    pnpm: z.string().min(1),
    npm: z.string().min(1),
  }),
  toolchain: z.object({
    rustc: z.string().min(1),
    cargo: z.string().min(1),
    wasmPack: z.string().min(1),
    wasmBindgen: z.string().min(1),
    rustflags: z.string().min(1),
    cargoTarget: z.string().min(1),
  }),
  cpuStealTicks: z.number().int().nonnegative(),
  repository: z.object({
    commit: z.string().min(1),
    dirty: z.boolean(),
  }),
})

function readOptional(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return null
  }
}

function nonEmpty(value, fallback = 'unknown') {
  const string = String(value ?? '').trim()
  return string.length > 0 ? string : fallback
}

function detectOsImage() {
  if (platform() === 'linux') {
    const releaseFile = readOptional('/etc/os-release')
    if (releaseFile) {
      const pretty = releaseFile.match(/^PRETTY_NAME="?([^"\n]+)"?/m)
      if (pretty) return pretty[1]
    }
    return `linux-${release()}`
  }
  if (platform() === 'darwin') return `macos-${release()}`
  return `${platform()}-${release()}`
}

function detectVirtualization() {
  if (process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP) return 'wsl2'
  const version = readOptional('/proc/version') ?? ''
  if (/microsoft/i.test(version)) return 'wsl'
  if (existsSync('/.dockerenv')) return 'container'
  return 'none-detected'
}

function physicalCoreCount() {
  const cpuinfo = readOptional('/proc/cpuinfo')
  if (!cpuinfo) return availableParallelism()
  const coreIds = new Set()
  for (const block of cpuinfo.split(/\n\n+/)) {
    const core = block.match(/^core id\s*:\s*(\d+)/m)
    const socket = block.match(/^physical id\s*:\s*(\d+)/m)
    if (core) coreIds.add(`${socket?.[1] ?? '0'}:${core[1]}`)
  }
  return coreIds.size || availableParallelism()
}

function cgroupLimits() {
  if (platform() === 'linux') {
    const cpuMax = readOptional('/sys/fs/cgroup/cpu.max')
    const memoryMax = readOptional('/sys/fs/cgroup/memory.max')
    if (cpuMax || memoryMax) {
      return {
        cpuMax: nonEmpty(cpuMax),
        memoryMax: nonEmpty(memoryMax),
      }
    }
    return {
      cpuMax: nonEmpty(readOptional('/sys/fs/cgroup/cpu/cpu.cfs_quota_us'), 'unlimited'),
      memoryMax: nonEmpty(readOptional('/sys/fs/cgroup/memory/memory.limit_in_bytes'), 'unlimited'),
    }
  }
  return { cpuMax: 'unavailable', memoryMax: 'unavailable' }
}

function cpuStealTicks() {
  if (platform() !== 'linux') return 0
  const stat = readOptional('/proc/stat')
  const line = stat?.split('\n').find((entry) => entry.startsWith('cpu '))
  if (!line) return 0
  const fields = line.trim().split(/\s+/).slice(1)
  return Number(fields[7] ?? 0) || 0
}

async function commandVersion(exec, command, args = ['--version'], fallback = 'unavailable') {
  try {
    const result = await exec(command, args, { reject: false, timeout: 5000 })
    return nonEmpty(result.stdout || result.stderr, fallback)
  } catch {
    return fallback
  }
}

export async function captureEnvironment({
  environmentId = 'local-dev',
  replicaId = 'r1',
  repoRoot = process.cwd(),
  exec = execa,
  now = () => new Date(),
} = {}) {
  const cpuList = cpus()
  let repository = { commit: 'unknown', dirty: false }
  try {
    const commit = await exec('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, reject: false })
    const status = await exec('git', ['status', '--porcelain'], { cwd: repoRoot, reject: false })
    repository = {
      commit: nonEmpty(commit.stdout),
      dirty: nonEmpty(status.stdout, '').length > 0,
    }
  } catch {
    // Keep explicit unknown values rather than an empty field.
  }

  const environment = {
    schemaVersion: 1,
    environmentId: nonEmpty(environmentId),
    replicaId: nonEmpty(replicaId),
    capturedAt: now().toISOString(),
    hostname: nonEmpty(hostname()),
    platform: nonEmpty(platform()),
    arch: nonEmpty(arch()),
    kernel: nonEmpty(release()),
    osImage: detectOsImage(),
    cpuModel: nonEmpty(cpuList[0]?.model),
    cores: {
      logical: cpuList.length || availableParallelism(),
      physical: physicalCoreCount(),
      available: availableParallelism(),
    },
    memoryBytes: totalmem(),
    virtualization: detectVirtualization(),
    cgroup: cgroupLimits(),
    node: {
      version: process.version,
      execPath: process.execPath,
      flags: [...process.execArgv],
    },
    packageManagers: {
      pnpm: await commandVersion(exec, 'pnpm'),
      npm: await commandVersion(exec, 'npm'),
    },
    toolchain: {
      rustc: await commandVersion(exec, 'rustc'),
      cargo: await commandVersion(exec, 'cargo'),
      wasmPack: await commandVersion(exec, 'wasm-pack'),
      wasmBindgen: await commandVersion(exec, 'wasm-bindgen'),
      rustflags: nonEmpty(process.env.RUSTFLAGS),
      cargoTarget: nonEmpty(process.env.CARGO_BUILD_TARGET),
    },
    cpuStealTicks: cpuStealTicks(),
    repository,
  }

  const parsed = EnvironmentSchema.safeParse(environment)
  if (!parsed.success) {
    throw new Error(`Captured environment failed validation: ${parsed.error.issues[0].message}`)
  }
  return parsed.data
}
