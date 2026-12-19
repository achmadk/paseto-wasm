// Shared number and Markdown formatting.
export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replaceAll('\\', '\\\\')
    .replaceAll('|', '\\|')
    .replaceAll('\n', ' ')
}

export function formatNumber(value, digits = 3) {
  if (value === null || value === undefined || Number.isNaN(value)) return 'n/a'
  if (value === 0) return '0'
  const absolute = Math.abs(value)
  if (absolute >= 1000) {
    return value.toLocaleString('en-US', { maximumFractionDigits: Math.min(digits, 1) })
  }
  if (absolute >= 1) return Number(value.toFixed(digits)).toString()
  if (absolute >= 0.001) return Number(value.toFixed(Math.max(digits, 4))).toString()
  return value.toExponential(3)
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return 'n/a'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = Number(bytes)
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${Number(value.toFixed(2))} ${units[unit]}`
}

export function formatDurationMs(milliseconds) {
  return `${formatNumber(milliseconds)} ms`
}
