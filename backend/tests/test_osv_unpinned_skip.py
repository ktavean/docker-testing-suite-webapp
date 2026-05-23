"""
Test for the OSV scanner's "unpinned packages are skipped" policy.

Hadolint (DL3008/DL3013/DL3016/DL3018) and CIS-4.4 already flag missing
pins. OSV should refuse to query unpinned packages and emit an info
event that surfaces the skip in the done summary.
"""
import asyncio
from services import osv_scanner


async def _fake_query(name, ecosystem, version):
    return {"vulns": []}


def test_osv_skips_unpinned_packages():
    """Packages with version=None should be skipped, pinned ones should query."""
    osv_scanner._query_osv = _fake_query

    pkgs = [
        {"name": "nginx",  "manager": "apt", "version": "1.24.0"},   # pinned
        {"name": "curl",   "manager": "apt", "version": None},       # unpinned → SKIP
        {"name": "python", "manager": "apt", "version": None},       # unpinned → SKIP
        {"name": "redis",  "manager": "apt", "version": "7.0.5"},    # pinned
    ]

    async def collect():
        return [ev async for ev in osv_scanner.scan_packages_osv(pkgs, "Dockerfile")]

    events = asyncio.run(collect())
    msgs = [ev.get("message", "") for ev in events]
    skipped = [m for m in msgs if "skipped (no version pin" in m]
    assert len(skipped) == 2, f"Expected 2 skip messages, got: {skipped}"
    # The done event must surface the count.
    done = next(ev for ev in events if ev.get("type") == "done")
    assert "2 unpinned" in done["message"]


def test_osv_does_not_skip_pinned():
    osv_scanner._query_osv = _fake_query
    pkgs = [{"name": "nginx", "manager": "apt", "version": "1.24.0"}]

    async def collect():
        return [ev async for ev in osv_scanner.scan_packages_osv(pkgs, "Dockerfile")]

    events = asyncio.run(collect())
    msgs = [ev.get("message", "") for ev in events]
    assert not any("skipped (no version pin" in m for m in msgs)
    done = next(ev for ev in events if ev.get("type") == "done")
    assert "unpinned" not in done["message"]
