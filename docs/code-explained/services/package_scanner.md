# `services/package_scanner.py`

The thin orchestrator that hides the OSV-vs-NVD decision from everyone
else in the codebase. The scanner pipeline always calls `scan_packages`
and always sees events tagged `tool="package"`. Internally, this module
probes OSV.dev first (because it's ecosystem-aware and gives the best
results for distro packages) and only falls back to the curated-CPE NVD
client when OSV is unreachable. Each forwarded event from the underlying
scanner gets the `tool` field rewritten so the UI never has to switch
on `osv` vs `nvd` — the source is exposed only as an informational
`source` field on every event, which the report rendering uses to print
"CVE source: OSV" (or "NVD fallback — OSV unreachable").

## Algorithm — health-check fallback (lightweight circuit breaker)

```python
yield {"tool": "package", "type": "info", "file": display_name,
       "message": "▶ [package] Checking OSV.dev availability..."}

if await osv_health_check():
    yield {"tool": "package", "type": "info", "file": display_name,
           "message": "  ✓ OSV.dev reachable — using as primary source",
           "source": "osv"}
    async for ev in scan_packages_osv(packages, display_name, dockerfile_content):
        ev = {**ev, "tool": "package", "source": "osv"}
        yield ev
    return

# OSV is unreachable — flag it and try NVD.
yield {"tool": "package", "type": "warning", "file": display_name,
       "message": "  ⚠ OSV.dev unreachable — falling back to NVD API",
       "source": "fallback"}

async for ev in scan_packages_nvd(packages, display_name):
    ev = {**ev, "tool": "package", "source": "nvd"}
    yield ev
```

**The pattern.** This is a single-shot variant of the **circuit breaker
pattern**: probe the primary source before committing to it, and degrade
to the backup if the probe fails. We don't track state across requests
(a full circuit breaker would have closed/open/half-open states and
recovery logic), but the core idea — *don't even try the primary if you
have evidence it's down* — is the same.

**Why we do the health check at all.** The naive alternative is "always
try OSV, catch failures, then try NVD". That works but:

1. **Latency.** A failed OSV query can take 10s to time out. With 20
   packages in a Dockerfile, that's 200s of dead time before the
   fallback even starts.
2. **Partial-failure ambiguity.** If 3 of 20 OSV queries succeed and
   the rest time out, do we use the partial results or fall back?
   With a health probe we make one binary decision up front.
3. **User signal.** A single "OSV unreachable — falling back to NVD"
   line in the live console is clearer than 17 individual timeout
   warnings.

The probe itself is a cheap fixed query (`curl` package in the Debian
ecosystem) — it warms the connection, validates DNS + TLS + auth, and
returns within a couple of seconds when OSV is healthy.

**Event re-tagging.** The line `ev = {**ev, "tool": "package", "source": "osv"}`
rewrites two fields on every forwarded event. The downstream UI and
scoring code only see `tool="package"`, and the `source` field is purely
informational. This lets us swap the underlying scanner without touching
any consumer of the event stream.
