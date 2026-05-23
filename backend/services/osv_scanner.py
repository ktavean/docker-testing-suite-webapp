"""
OSV.dev CVE scanner — used as our primary source.

OSV is ecosystem-aware (knows that 'apt-get install curl' on Debian means
Debian:curl, not generic curl) and aggregates 24+ feeds, so it gives us
many fewer false positives than NVD keyword search.
"""
import asyncio
import json
import logging
import urllib.request
from typing import AsyncGenerator

from services.pkg_parser import OSV_ECOSYSTEMS, _parse_from_distro

logger = logging.getLogger("osv_scanner")

OSV_API_URL = "https://api.osv.dev/v1/query"
OSV_TIMEOUT = 10  # seconds per request

# Severity → our internal level. OSV uses these strings in
# database_specific.severity for Debian/Alpine records.
SEVERITY_TO_LEVEL = {
    "CRITICAL": "critical",
    "HIGH":     "high",
    "MEDIUM":   "medium",
    "MODERATE": "medium",  # GitHub Advisory uses this
    "LOW":      "low",
}


def _resolve_ecosystem(manager: str, distro_hint: str | None) -> str:
    """Look up the OSV ecosystem name, refining apt → Debian/Ubuntu."""
    base = OSV_ECOSYSTEMS.get(manager, "")
    if manager == "apt" and distro_hint:
        return distro_hint
    return base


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


async def osv_health_check() -> bool:
    """Quick liveness probe so we know whether to use OSV or fall back."""
    try:
        await _query_osv("curl", "Debian", None)
        return True
    except Exception as exc:
        logger.warning("OSV.dev health check failed: %s", exc)
        return False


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


async def scan_packages_osv(
    packages: list[dict], display_name: str, dockerfile_content: str = "",
) -> AsyncGenerator[dict, None]:
    if not packages:
        yield {"tool": "osv", "type": "info", "file": display_name,
               "message": "✓ No installable packages detected in RUN instructions"}
        return

    distro = _parse_from_distro(dockerfile_content) if dockerfile_content else None
    if distro:
        logger.info("OSV: detected base distro = %s", distro)

    yield {"tool": "osv", "type": "start", "file": display_name,
           "message": f"▶ [osv] Querying OSV.dev for {len(packages)} package(s)..."}

    total = 0
    skipped_unpinned = 0
    for pkg in packages:
        name = pkg["name"]
        ecosystem = _resolve_ecosystem(pkg["manager"], distro)

        if not ecosystem:
            yield {"tool": "osv", "type": "info", "file": display_name,
                   "message": f"  ⚠ {name} — no OSV ecosystem mapping for {pkg['manager']}"}
            continue

        # Option 1: refuse to scan unpinned packages. Hadolint (DL3008,
        # DL3013, DL3016, DL3018) and CIS-4.4 already flag missing pins.
        # Without a version, OSV would return the package's entire CVE
        # history — noisy and non-actionable. Make the policy explicit.
        if not pkg.get("version"):
            skipped_unpinned += 1
            yield {"tool": "osv", "type": "info", "file": display_name,
                   "message": f"  → {name}@{ecosystem} — skipped (no version pin; "
                              f"see DL3008/CIS-4.4 to enable scanning)"}
            continue

        try:
            data = await _query_osv(name, ecosystem, pkg.get("version"))
        except Exception as exc:
            logger.warning("OSV lookup failed for %s: %s", name, exc)
            yield {"tool": "osv", "type": "info", "file": display_name,
                   "message": f"  ⚠ {name} — OSV lookup failed: {str(exc)[:80]}"}
            continue

        severe = [
            (v, _extract_severity(v))
            for v in (data.get("vulns") or [])
            if _extract_severity(v) in ("critical", "high")
        ]

        if not severe:
            yield {"tool": "osv", "type": "info", "file": display_name,
                   "message": f"  ✓ {name}@{ecosystem} — no critical/high vulns found"}
            continue

        # Show the first 3; summarize the rest if there are more.
        for vuln, level in severe[:3]:
            vid = vuln.get("id", "OSV-?")
            summary = (vuln.get("summary") or vuln.get("details") or "")[:120]
            total += 1
            yield {"tool": "osv", "type": "issue", "file": display_name,
                   "level": level, "code": vid,
                   "message": f"[{level.upper()}] {vid} ({name}@{ecosystem}): {summary}"}
        if len(severe) > 3:
            yield {"tool": "osv", "type": "info", "file": display_name,
                   "message": f"  ... and {len(severe) - 3} more for {name}"}

    done_msg = f"■ OSV scan complete — {total} known vulnerability(ies)"
    if skipped_unpinned:
        done_msg += f"  ·  {skipped_unpinned} unpinned package(s) skipped"
    yield {"tool": "osv", "type": "done", "file": display_name,
           "message": done_msg,
           "count": total}
