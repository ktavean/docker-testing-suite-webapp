# `routers/report.py`

The plain-text report renderer. The frontend POSTs a scan record (the
same shape it has in localStorage), and gets back a downloadable `.txt`
summary suitable for sharing in a PR comment, an audit ticket, or just
keeping alongside the source. Two layouts are produced depending on
`job_kind`: a Dockerfile/Compose layout that lists verdict + per-category
breakdown + per-file findings, and an image layout that shows size /
efficiency / wasted bytes plus the top wasted files. Both end with a
footer that includes the CVE data source (OSV or NVD fallback,
extracted from the event log) for traceability. Like
`routers/remediate.py`, this endpoint is fully stateless — the request
body is the entire input, the response body is the entire output, and
the server holds nothing between calls. The frontend sends the report
request whenever the user clicks the "Download Report" button on the
score panel.

## No notable algorithm

This module is text formatting, not algorithm. The longest function is
`_render_dockerfile_compose_report`, which is mostly f-string composition
in a specific order:

```python
def _render_dockerfile_compose_report(req: ReportRequest) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append("  DOCKER HARDENING HUB — SCAN REPORT")
    lines.append("=" * 70)
    lines.append(f"  Scan ID:   {req.id}")
    lines.append(f"  File:      {req.filename or req.label}")
    lines.append(f"  Verdict:   {req.verdict}")
    lines.append(f"  Findings:  {req.total_findings}")
    ...
```

Two helpers are worth a quick note:

**`_CATEGORY_ORDER`** is the canonical ordering for category sections.
We don't iterate `req.summary.categories` directly because dict order
in JSON is unreliable across language boundaries — the frontend sends
us back whatever Python emitted, but a future iteration might use a
different serializer. Pinning the order here means the report layout
is stable regardless of what order categories arrive in:

```python
_CATEGORY_ORDER = [
    "secrets", "critical_misconfig", "cve_base_image",
    "cve_packages", "best_practices", "code_quality",
]
```

**`_detect_cve_source`** walks the event log looking for any event
tagged with a `source` field (added by `package_scanner.py` —
either `"osv"` or `"nvd"`). This lets the report include "CVE source:
OSV.dev" or "CVE source: NVD (fallback — OSV unreachable)", giving the
reader context about whether the CVE results are high-confidence
(ecosystem-aware via OSV) or lower-confidence (CPE+keyword via NVD):

```python
def _detect_cve_source(events: list) -> str:
    for ev in events or []:
        src = ev.get("source")
        if src == "osv":      return "OSV.dev"
        if src == "nvd":      return "NVD (fallback — OSV unreachable)"
        if src == "fallback": return "NVD (fallback — OSV unreachable)"
    return "none"
```

This is a small detail but matters for trust: a user looking at the
report later can tell whether to take the package CVE list as gospel
or as best-effort.

Beyond these two helpers, the file is text concatenation. The response
is returned with `Content-Type: text/plain` and a
`Content-Disposition: attachment; filename=...` header so the browser
treats it as a download rather than rendering it inline.
