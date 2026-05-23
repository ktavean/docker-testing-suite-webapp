"""
Tests for stream_trivy_for_image_input — the post-build Trivy scanner
that targets either a docker-archive tarball or a registry reference.

We mock out the underlying subprocess so the test runs offline.
"""
import asyncio
import json
import os
import tempfile
from unittest.mock import patch

from services import scanner


# Realistic Trivy JSON shape with a single critical CVE.
_TRIVY_OUT = json.dumps({
    "Results": [{
        "Vulnerabilities": [{
            "VulnerabilityID":  "CVE-2024-99999",
            "PkgName":          "openssl",
            "Severity":         "CRITICAL",
            "Title":            "remote code execution",
        }]
    }]
}).encode()


async def _fake_run_ok(cmd, timeout=None):
    """Stub for scanner._run: returns the canned trivy JSON."""
    return _TRIVY_OUT, b"", 0


async def _collect(gen):
    return [ev async for ev in gen]


def test_trivy_image_input_scans_tarball():
    """Tarball input must use `trivy image --input <path>`."""
    seen_cmd = {}
    async def _capturing_run(cmd, timeout=None):
        seen_cmd["cmd"] = cmd
        return _TRIVY_OUT, b"", 0

    # Create a real tarball stub on disk so the existence check passes.
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tf.write(b"\x1f\x8b\x08\x00" + b"\x00" * 256)
        tar_path = tf.name

    try:
        with patch.object(scanner, "_run", _capturing_run):
            events = asyncio.run(_collect(
                scanner.stream_trivy_for_image_input(
                    {"kind": "tarball", "path": tar_path, "name": "image.tar"},
                    "image.tar",
                )
            ))

        # The right CLI shape was used.
        assert "--input" in seen_cmd["cmd"]
        assert tar_path in seen_cmd["cmd"]

        # CVE event came through.
        issues = [e for e in events if e.get("type") == "issue"]
        assert len(issues) == 1
        assert issues[0]["level"] == "critical"
        assert issues[0]["code"]  == "CVE-2024-99999"

        # Done event reports count.
        done = next(e for e in events if e.get("type") == "done")
        assert done["count"] == 1
    finally:
        os.unlink(tar_path)


def test_trivy_image_input_scans_ref():
    """Registry-ref input must use `trivy image <ref>` (no --input flag)."""
    seen_cmd = {}
    async def _capturing_run(cmd, timeout=None):
        seen_cmd["cmd"] = cmd
        return b'{"Results": []}', b"", 0

    with patch.object(scanner, "_run", _capturing_run):
        events = asyncio.run(_collect(
            scanner.stream_trivy_for_image_input(
                {"kind": "ref", "ref": "docker.io/library/nginx:1.27",
                 "name": "docker.io/library/nginx:1.27"},
                "docker.io/library/nginx:1.27",
            )
        ))

    # --input must NOT appear for ref mode; the ref is the last positional arg.
    assert "--input" not in seen_cmd["cmd"]
    assert "docker.io/library/nginx:1.27" in seen_cmd["cmd"]

    done = next(e for e in events if e.get("type") == "done")
    assert done["count"] == 0


def test_trivy_image_input_missing_tarball_aborts_cleanly():
    """A non-existent tarball path should produce a done event with count=0."""
    with patch.object(scanner, "_run", _fake_run_ok):
        events = asyncio.run(_collect(
            scanner.stream_trivy_for_image_input(
                {"kind": "tarball", "path": "/nonexistent/foo.tar", "name": "foo.tar"},
                "foo.tar",
            )
        ))
    done = next(e for e in events if e.get("type") == "done")
    assert done["count"] == 0
    assert "aborted" in done["message"].lower()


def test_trivy_image_input_unknown_kind_aborts():
    with patch.object(scanner, "_run", _fake_run_ok):
        events = asyncio.run(_collect(
            scanner.stream_trivy_for_image_input(
                {"kind": "weird"}, "x",
            )
        ))
    done = next(e for e in events if e.get("type") == "done")
    assert done["count"] == 0
