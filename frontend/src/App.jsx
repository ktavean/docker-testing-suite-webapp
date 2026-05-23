import { useState, useCallback, useEffect } from 'react'
import UploadZone from './components/UploadZone'
import LiveConsole from './components/LiveConsole'
import ScanHistory from './components/ScanHistory'
import RemediatePanel from './components/RemediatePanel'
import ScoreSummary from './components/ScoreSummary'
import ImageResultPanel from './components/ImageResultPanel'
import { Shield } from 'lucide-react'
import { loadHistory, appendScan, getScan, deleteScan, clearHistory } from './lib/localStore'

export default function App() {
  const [logs,          setLogs]          = useState([])
  const [scanning,      setScanning]      = useState(false)
  const [currentScanId, setCurrentScanId] = useState(null)
  const [summary,       setSummary]       = useState(null)
  const [jobKind,       setJobKind]       = useState('dockerfile_compose')
  // Full scan record of the currently-viewed scan (active or from history).
  // Used by RemediatePanel/report download, since the backend is stateless
  // and needs the file contents in the request body.
  const [activeScan,    setActiveScan]    = useState(null)
  // Live history list. Hydrated once on mount, then updated locally
  // whenever a scan finishes or the user deletes an entry.
  const [history,       setHistory]       = useState([])

  // Hydrate from localStorage on first render
  useEffect(() => { setHistory(loadHistory()) }, [])

  // Subscribes to /api/jobs/{id}/stream and feeds the UI as events arrive.
  // Backend embeds the full scan record in the `finish` event, so we never
  // need a follow-up GET. localStorage is written ONLY on `finish` — if the
  // user refreshes mid-scan, the live stream is lost and nothing persists.
  const consumeStream = useCallback(async (job_id, kind) => {
    setCurrentScanId(job_id)
    setJobKind(kind)
    setActiveScan(null)
    try {
      const streamRes = await fetch(`/api/jobs/${job_id}/stream`)
      if (!streamRes.ok) throw new Error(`Stream failed: ${streamRes.status}`)

      // Read raw bytes and parse SSE manually — EventSource doesn't support
      // POST, and we want full control over reconnect/cancel semantics anyway.
      const reader  = streamRes.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        // A single chunk can split a JSON message in half. Append to buffer,
        // split on newlines, and stash the last (possibly-partial) line for
        // the next iteration.
        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop() ?? ''

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue
          const raw = line.slice(6).trim()
          if (!raw) continue
          try {
            const event = JSON.parse(raw)

            // Intermediate summary event — scanner emits this near the end
            // of the run with per-tool counts. Only fires for source scans.
            if (event.type === 'summary' && kind === 'dockerfile_compose') {
              setSummary({
                hadolint: event.hadolint, trivy: event.trivy,
                package:  event.package,  cis:   event.cis,
                files:    event.files || [], total: event.total ?? 0,
              })
              setLogs(prev => [...prev, event])
              continue
            }

            // Terminal event. event.scan is the full record the backend
            // built — same shape we store in localStorage.
            if (event.type === 'finish') {
              const scan = event.scan
              if (scan) {
                // Persist completed/failed/cancelled scans. We skip if the
                // status field is somehow unset (shouldn't happen in practice).
                if (scan.job_status) {
                  appendScan(scan)
                  setHistory(loadHistory())
                }
                setActiveScan(scan)

                // Image jobs don't have a separate `summary` event during
                // the stream, so we synthesize the panel input here from
                // the final scan record.
                if (kind === 'image') {
                  setSummary({
                    verdict:        scan.verdict,
                    total_findings: scan.total_findings,
                    ...(scan.summary || {}),
                  })
                } else {
                  // Source scans: keep the per-tool counts from the earlier
                  // summary event and layer on the final verdict + scoring.
                  setSummary(prev => ({
                    ...(prev || {}),
                    verdict:        scan.verdict,
                    total_findings: scan.total_findings,
                    summary:        scan.summary,
                  }))
                }
              }
              continue
            }

            setLogs(prev => [...prev, event])
          } catch {
            // Malformed JSON line — skip it rather than killing the stream.
          }
        }
      }
    } catch (e) {
      setLogs(prev => [...prev, { tool: 'system', type: 'error', message: `✗ ${e.message}` }])
    } finally {
      setScanning(false)
    }
  }, [])

  // ── Dockerfile / Compose submission ────────────────────────
  const handleScan = useCallback(async (filesArr, selection, imageInput = null) => {
    setScanning(true); setLogs([]); setSummary(null); setCurrentScanId(null)

    const formData = new FormData()
    const arr = Array.isArray(filesArr) ? filesArr : [filesArr]
    for (const f of arr) formData.append('files', f, f.name)
    if (selection) formData.append('scanners', JSON.stringify(selection))

    // Combined-scan extras: optional post-build target.
    if (imageInput) {
      if (imageInput.kind === 'tarball' && imageInput.file) {
        formData.append('image_tarball', imageInput.file, imageInput.file.name)
      } else if (imageInput.kind === 'ref' && imageInput.ref) {
        formData.append('image_ref', imageInput.ref)
      }
    }

    try {
      const submitRes = await fetch('/api/jobs', { method: 'POST', body: formData })
      if (!submitRes.ok) {
        const err = await submitRes.json().catch(() => ({}))
        throw new Error(err.detail || `Submit failed: ${submitRes.status}`)
      }
      const { job_id, kind } = await submitRes.json()
      // Server tells us which pipeline it picked: 'dockerfile_compose',
      // 'combined', or 'image'. Use that for downstream UI routing.
      await consumeStream(job_id, kind || 'dockerfile_compose')
    } catch (e) {
      setLogs(prev => [...prev, { tool: 'system', type: 'error', message: `✗ ${e.message}` }])
      setScanning(false)
    }
  }, [consumeStream])

  // Load a past scan from localStorage back into the active view.
  // We rebuild the summary panel state from scratch here because it isn't
  // stored separately — the only canonical record is the scan itself.
  const handleSelectHistoryScan = useCallback((scanId) => {
    const scan = getScan(scanId)
    if (!scan) return
    setCurrentScanId(scanId)
    setJobKind(scan.job_kind || 'dockerfile_compose')
    setLogs(scan.events || [])
    setActiveScan(scan)

    if (scan.job_kind === 'image') {
      setSummary({
        verdict:        scan.verdict,
        total_findings: scan.total_findings,
        ...(scan.summary || {}),
      })
    } else {
      // Pull per-tool counts off the summary event if it's present in the
      // log; fall back to the top-level counters stored on the scan record.
      const summaryEvent = (scan.events || []).find(e => e.type === 'summary')
      setSummary({
        hadolint:       summaryEvent?.hadolint ?? scan.hadolint_issues ?? 0,
        trivy:          summaryEvent?.trivy    ?? scan.trivy_issues    ?? 0,
        package:        summaryEvent?.package  ?? scan.package_issues  ?? 0,
        cis:            summaryEvent?.cis      ?? scan.cis_issues      ?? 0,
        files:          summaryEvent?.files    ?? [],
        total:          summaryEvent?.total    ?? 0,
        verdict:        scan.verdict,
        total_findings: scan.total_findings,
        summary:        scan.summary,
      })
    }
  }, [])

  const handleDeleteHistoryScan = useCallback((scanId) => {
    deleteScan(scanId)
    setHistory(loadHistory())
    if (currentScanId === scanId) {
      setCurrentScanId(null); setActiveScan(null)
      setSummary(null); setLogs([])
    }
  }, [currentScanId])

  const handleClearHistory = useCallback(() => {
    clearHistory()
    setHistory([])
    setCurrentScanId(null); setActiveScan(null)
    setSummary(null); setLogs([])
  }, [])

  const handleCancel = useCallback(async () => {
    if (!currentScanId) return
    try {
      await fetch(`/api/jobs/${currentScanId}/cancel`, { method: 'POST' })
    } catch (e) { console.error('cancel failed', e) }
  }, [currentScanId])

  return (
    <div className="app">
      <header className="header">
        <div className="header-inner">
          <div className="logo">
            <Shield size={20} strokeWidth={1.5} />
            <span className="logo-text">DOCKER<span className="logo-accent">HARDENING HUB</span></span>
            <span className="logo-sub">Testing Suite</span>
          </div>
          <div className="header-right">
            <span className="tool-tag">hadolint</span>
            <span className="tool-tag">trivy</span>
            <span className="tool-tag">osv</span>
            <span className="tool-tag">nvd</span>
            <span className="tool-tag">cis</span>
            <span className="tool-tag">dive</span>
          </div>
        </div>
      </header>

      <main className="main">
        <div className="left-col">
          <UploadZone
            onScan={handleScan}
            scanning={scanning}
          />
          {summary && (
            jobKind === 'image'
              ? <ImageResultPanel summary={summary} scan={activeScan}/>
              : <ScoreSummary summary={summary} scan={activeScan}/>
          )}
          <LiveConsole
            logs={logs}
            scanning={scanning}
            scanId={currentScanId}
            onCancel={handleCancel}
          />
        </div>
        <div className="right-col">
          <ScanHistory
            history={history}
            activeScanId={currentScanId}
            onSelectScan={handleSelectHistoryScan}
            onDeleteScan={handleDeleteHistoryScan}
            onClearAll={handleClearHistory}
          />
          {/* Remediate is Dockerfile-only; hide it for image jobs. */}
          {jobKind !== 'image' && (
            <RemediatePanel scan={activeScan} disabled={scanning}/>
          )}
        </div>
      </main>

      <style>{`
        .app { min-height:100vh; display:flex; flex-direction:column; background:var(--bg); }
        .header { border-bottom:1px solid var(--border); background:var(--surface); position:sticky; top:0; z-index:10; }
        .header-inner { max-width:1280px; margin:0 auto; padding:0 24px; height:56px; display:flex; align-items:center; justify-content:space-between; }
        .logo { display:flex; align-items:baseline; gap:10px; color:var(--accent); }
        .logo > svg { align-self:center; }                  /* icon stays vertically centred against the text */
        .logo-text { font-family:var(--font-display); font-size:22px; font-weight:700; letter-spacing:.1em; color:var(--text); line-height:1; }
        .logo-accent { color:var(--accent); }
        .logo-sub { font-family:var(--font-mono); font-size:10px; color:var(--text-dim); letter-spacing:.1em; border-left:1px solid var(--border-bright); padding-left:10px; margin-left:4px; line-height:1; text-indent:.1em; }
        .header-right { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
        .tool-tag { font-family:var(--font-mono); font-size:10px; color:var(--text-dim); border:1px solid var(--border); padding:3px 9px; border-radius:3px; letter-spacing:.05em; }
        .main { flex:1; max-width:1280px; margin:0 auto; width:100%; padding:28px 24px; display:grid; grid-template-columns:1fr 340px; gap:20px; align-items:start; }
        .left-col { display:flex; flex-direction:column; gap:16px; }
        .right-col { display:flex; flex-direction:column; gap:16px; position:sticky; top:72px; }
        @media (max-width:900px) { .main { grid-template-columns:1fr; } .right-col { position:static; } }
      `}</style>
    </div>
  )
}
