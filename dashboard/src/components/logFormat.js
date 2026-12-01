export const formatTimestamp = (value) => value ? new Date(value * 1000).toLocaleString() : '—'
export const severityClass = (level) => {
  const normalized = (level || '').toLowerCase()
  if (['fatal', 'critical', 'error'].some((value) => normalized.includes(value))) return 'level-error'
  if (['warn', 'warning'].some((value) => normalized.includes(value))) return 'level-warning'
  if (normalized.includes('success')) return 'level-success'
  return 'level-info'
}
