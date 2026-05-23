# `services/osv_scanner.py`

The primary CVE data source. OSV.dev (run by Google) aggregates 24+ feeds
including NVD, GitHub Advisory Database, and distro security trackers,
and crucially it's *ecosystem-aware*: querying for `curl` in the Debian
ecosystem returns Debian-tracked CVEs against Debian's `curl` package
version, not generic upstream curl findings that may or may not apply.
This gives us drastically fewer false positives than NVD's keyword
search. For each parsed package we POST to `/v1/query` with
`{name, ecosystem, version}` and filter the response down to critical/
high severity. Severity is read from `database_specific.severity` when
present (Debian/Alpine populate this) and falls back to inspecting CVSS
vector strings when not. Each scan emits the standard event shape; the
caller (`package_scanner.py`) re-tags the events with `tool="package"`.

## Algorithm — bridging blocking I/O onto the asyncio loop

OSV doesn't have an async Python client, so we use the stdlib's
synchronous `urllib.request`. Naively calling it from an async function
would freeze the event loop and block all SSE streaming for every other
connection while we wait on the HTTP response. The fix is
`asyncio.to_thread`:

```python
async def _query_osv(name: str, ecosystem: str, version: str | None) -> dict:
    """Hit the OSV query endpoint for one package."""
    payload = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version

    req = urllib.request.Request(
        OSV_API_URL,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "User-Agent":   "DockerHardeningHub/0.8 (osv-scanner)",
        },
        method="POST",
    )

    # urllib is blocking — push it onto a thread so we don't stall the loop.
    def _do():
        with urllib.request.urlopen(req, timeout=OSV_TIMEOUT) as resp:
            return json.loads(resp.read().decode())

    return await asyncio.to_thread(_do)
```

**What it does.** `asyncio.to_thread(fn)` schedules `fn` on the default
thread pool executor and returns an awaitable that resolves to its return
value. From the calling coroutine's perspective it looks like a normal
`await` — the event loop is free to run other tasks while the thread does
its blocking work.

**Why not just use aiohttp.** aiohttp would be the conventional answer,
but adding it just for OSV would mean another dependency, another set
of cert-handling edge cases, and another way the build can fail. The
stdlib already has a working HTTP client; pushing it onto a thread is
two lines and adds zero dependencies. At our volume (20 packages × <1s
each, run twice a day per user) the thread pool overhead is invisible.

**Severity extraction.** OSV records describe severity inconsistently
across upstream feeds:

```python
def _extract_severity(vuln: dict) -> str:
    """OSV puts severity in different places depending on the source."""
    db = vuln.get("database_specific") or {}
    if isinstance(db, dict):
        sev = db.get("severity")
        if sev:
            return SEVERITY_TO_LEVEL.get(sev.upper(), "medium")

    # Fall back to CVSS hints from the severity[] vectors.
    for entry in vuln.get("severity", []) or []:
        score = entry.get("score", "")
        if "C:H/I:H/A:H" in score or "CRITICAL" in score.upper():
            return "critical"
    return "medium"
```

Distro feeds (Debian, Alpine) put their own severity label in
`database_specific.severity`. GitHub Advisory uses CVSS vectors in the
`severity[]` array. We try the distro label first because it's the most
likely to reflect the actual exposure (a CVE may be marked CRITICAL by
upstream but unexploitable on Debian's build of the same package);
falling back to CVSS only when the distro label is missing.
