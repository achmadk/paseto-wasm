// Filesystem helpers with atomic writes and append-only JSONL semantics.
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync, writeSync } from 'node:fs'
import { dirname } from 'node:path'

export function ensureDir(path) {
  mkdirSync(path, { recursive: true })
}

export function writeTextAtomic(path, contents) {
  ensureDir(dirname(path))
  const temporary = `${path}.tmp-${process.pid}-${Date.now()}`
  writeFileSync(temporary, contents)
  renameSync(temporary, path)
}

export function writeJsonAtomic(path, value) {
  writeTextAtomic(path, `${JSON.stringify(value, null, 2)}\n`)
}

export function appendJsonLine(path, record) {
  ensureDir(dirname(path))
  const fd = openSync(path, 'a')
  try {
    writeSync(fd, `${JSON.stringify(record)}\n`)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

export function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

export function readJsonl(path) {
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line))
}

export function csvEscape(value) {
  if (value === null || value === undefined) return ''
  const string = String(value)
  return /[",\n\r]/.test(string) ? `"${string.replaceAll('"', '""')}"` : string
}

export function writeCsv(path, rows, columns) {
  const lines = [columns.join(',')]
  for (const row of rows) {
    lines.push(columns.map((column) => csvEscape(row[column])).join(','))
  }
  writeTextAtomic(path, `${lines.join('\n')}\n`)
}
