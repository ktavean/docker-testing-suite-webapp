/**
 * Scan history persistence — browser localStorage.
 *
 * The backend is stateless: completed scans are emitted in the SSE
 * `finish` event as a full scan record. The frontend appends that
 * record here, and renders the history list directly from localStorage.
 *
 * Quota handling: localStorage is typically ~5 MB. A single scan
 * record with full file content + event log can be ~50-200 KB.
 * We cap at MAX_ENTRIES; if a write fails with QuotaExceededError,
 * we drop the oldest entries one by one until it fits.
 */

const KEY     = 'dhh_history_v1'
const MAX_ENTRIES = 50

function safeParse(raw) {
  if (!raw) return []
  try {
    const data = JSON.parse(raw)
    return Array.isArray(data) ? data : []
  } catch {
    return []
  }
}

/** Read the full history list, newest first. */
export function loadHistory() {
  try {
    return safeParse(localStorage.getItem(KEY))
  } catch {
    // localStorage unavailable (privacy mode, etc.) — degrade silently
    return []
  }
}

/** Replace the entire history with `entries`. Returns true on success. */
export function saveHistory(entries) {
  // Newest-first ordering, capped at MAX_ENTRIES
  const sorted = [...entries].sort((a, b) =>
    (b.created_at || '').localeCompare(a.created_at || '')
  ).slice(0, MAX_ENTRIES)

  try {
    localStorage.setItem(KEY, JSON.stringify(sorted))
    return true
  } catch (e) {
    // Quota exceeded — drop oldest entries one by one and retry
    let trimmed = sorted.slice()
    while (trimmed.length > 1) {
      trimmed.pop()  // drop oldest
      try {
        localStorage.setItem(KEY, JSON.stringify(trimmed))
        return true
      } catch { /* keep trimming */ }
    }
    return false
  }
}

/**
 * Append (or replace, if id collides) a single scan record.
 * Returns true on successful write.
 */
export function appendScan(scan) {
  if (!scan || !scan.id) return false
  const all = loadHistory()
  // Drop any prior copy of this id (idempotency for accidental double-writes)
  const filtered = all.filter(s => s.id !== scan.id)
  filtered.unshift(scan)  // newest first
  return saveHistory(filtered)
}

/** Look up one scan by id. */
export function getScan(id) {
  if (!id) return null
  return loadHistory().find(s => s.id === id) || null
}

/** Remove one scan by id. */
export function deleteScan(id) {
  const all = loadHistory().filter(s => s.id !== id)
  return saveHistory(all)
}

/** Wipe the entire history. */
export function clearHistory() {
  try {
    localStorage.removeItem(KEY)
    return true
  } catch {
    return false
  }
}

/** Approximate size of stored history, for diagnostics. */
export function historyByteSize() {
  try {
    return (localStorage.getItem(KEY) || '').length
  } catch {
    return 0
  }
}
