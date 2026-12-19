// Result writers. JSONL is append-only; normalized JSON and CSV are derived
// atomically from the same records with stable ordering and a shared schema.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { appendJsonLine, readJsonl, writeCsv, writeJsonAtomic, writeTextAtomic } from '../util/fs.mjs'
import { CSV_COLUMNS, RESULT_SCHEMA_VERSION, csvRow, validateResultRecord } from '../schema.mjs'

export function sortRecords(records) {
  return [...records].sort((left, right) => {
    const leftKey = [left.environmentId, left.protocol, left.operation, left.tier, left.keyTier, left.measure, left.payloadBytes ?? -1, left.participant, left.blockId].join('|')
    const rightKey = [right.environmentId, right.protocol, right.operation, right.tier, right.keyTier, right.measure, right.payloadBytes ?? -1, right.participant, right.blockId].join('|')
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0
  })
}

export function appendResult(outputDir, record) {
  validateResultRecord(record)
  appendJsonLine(join(outputDir, 'results.jsonl'), record)
}

export function loadResults(outputDir) {
  return readJsonl(join(outputDir, 'results.jsonl')).map(validateResultRecord)
}

export function writeJsonlResults(outputDir, records) {
  const sorted = sortRecords(records.map(validateResultRecord))
  const path = join(outputDir, 'results.jsonl')
  const existing = readJsonl(path)
  const identical = existing.length === sorted.length
    && existing.every((record, index) => record.runId === sorted[index].runId && record.blockId === sorted[index].blockId)
  if (!identical) {
    // Measurements append to JSONL atomically. A report directory may aggregate
    // records from several run directories, so a derived export rewrites the
    // root file when its record set changed.
    writeTextAtomic(path, `${sorted.map((record) => JSON.stringify(record)).join('\n')}\n`)
  } else if (!existsSync(path)) {
    for (const record of sorted) appendJsonLine(path, record)
  }
  return sorted
}

export function writeNormalizedResults(outputDir, records, metadata = {}) {
  const sorted = writeJsonlResults(outputDir, records)
  const document = {
    schemaVersion: RESULT_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    run: metadata.run ?? null,
    environment: metadata.environment ?? null,
    environments: metadata.environments ?? [],
    provenance: metadata.provenance ?? [],
    gate: metadata.gate ?? null,
    complete: metadata.complete ?? false,
    recordCount: sorted.length,
    records: sorted,
    analysis: metadata.analysis ?? null,
  }
  writeJsonAtomic(join(outputDir, 'results.json'), document)
  writeCsv(join(outputDir, 'results.csv'), sorted.map(csvRow), CSV_COLUMNS)
  return document
}

export function assertOutputsConsistent(outputDir) {
  const jsonl = loadResults(outputDir)
  const json = JSON.parse(readFileSync(join(outputDir, 'results.json'), 'utf8'))
  const csv = readCsv(join(outputDir, 'results.csv'))
  const jsonIds = new Set(json.records.map((record) => record.blockId))
  const csvIds = new Set(csv.map((row) => row.blockId))
  const jsonlIds = new Set(jsonl.map((record) => record.blockId))
  return {
    jsonlRows: jsonl.length,
    jsonRows: json.records.length,
    csvRows: csv.length,
    sameRowCount: jsonl.length === json.records.length && jsonl.length === csv.length,
    sameBlockIds: [...jsonlIds].every((id) => jsonIds.has(id) && csvIds.has(id))
      && jsonlIds.size === jsonIds.size
      && jsonlIds.size === csvIds.size,
  }
}

function readCsv(path) {
  const text = readFileSync(path, 'utf8').trim()
  const [header, ...lines] = text.split('\n')
  const columns = header.split(',')
  return lines.filter(Boolean).map((line) => {
    const values = line.match(/("([^"]|"")*"|[^,]*)(,|$)/g)?.slice(0, columns.length) ?? []
    return Object.fromEntries(columns.map((column, index) => {
      const raw = (values[index] ?? '').replace(/,$/, '')
      return [column, raw.startsWith('"') ? raw.slice(1, -1).replaceAll('""', '"') : raw]
    }))
  })
}
