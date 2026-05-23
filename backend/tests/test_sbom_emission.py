"""
Test for SBOM emission in stream_trivy_for_image_input.

After the CVE scan, Trivy is invoked a second time with --format
cyclonedx. The SBOM JSON is embedded inline in an SBOM event so the
frontend can offer it as a download.
"""
import asyncio
import json
import os
import tempfile
from unittest.mock import patch

from services import scanner


_TRIVY_VULN_OUT = json.dumps({
    "Results": [{
        "Vulnerabilities": [{
            "VulnerabilityID":  "CVE-2024-TEST",
            "PkgName":          "openssl",
            "Severity":         "HIGH",
            "Title":            "test cve",
        }]
    }]
}).encode()

_CYCLONEDX_OUT = json.dumps({
    "bomFormat":   "CycloneDX",
    "specVersion": "1.5",
    "components": [
        {"name": "openssl", "version": "3.0.2", "purl": "pkg:deb/ubuntu/openssl@3.0.2"},
        {"name": "curl",    "version": "7.81.0", "purl": "pkg:deb/ubuntu/curl@7.81.0"},
        {"name": "libssl3", "version": "3.0.2", "purl": "pkg:deb/ubuntu/libssl3@3.0.2"},
    ],
}).encode()


async def _collect(gen):
    return [ev async for ev in gen]


def _make_alternating_run():
    """First call returns CVE output, second call returns SBOM output."""
    calls = {"i": 0}
    captured = []
    async def _run(cmd, timeout=None):
        captured.append(list(cmd))
        i = calls["i"]
        calls["i"] += 1
        return (_TRIVY_VULN_OUT, b"", 0) if i == 0 else (_CYCLONEDX_OUT, b"", 0)
    return _run, captured


def test_sbom_event_emitted_for_tarball():
    """A tarball scan should produce an SBOM event with components count + content."""
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tf.write(b"\x1f\x8b\x08\x00" + b"\x00" * 256)
        tar = tf.name

    fake_run, captured = _make_alternating_run()
    try:
        with patch.object(scanner, "_run", fake_run):
            events = asyncio.run(_collect(
                scanner.stream_trivy_for_image_input(
                    {"kind": "tarball", "path": tar, "name": "img.tar"}, "img.tar",
                )
            ))
    finally:
        os.unlink(tar)

    # Two trivy invocations: first JSON for CVEs, second cyclonedx for SBOM.
    assert len(captured) == 2
    assert "--format" in captured[0] and "json"       in captured[0]
    assert "--format" in captured[1] and "cyclonedx"  in captured[1]

    sbom_result = next((e for e in events
                        if e["tool"] == "sbom" and e["type"] == "result"), None)
    assert sbom_result is not None
    assert sbom_result["components_count"] == 3
    assert sbom_result["format"] == "cyclonedx"
    # Content is the raw SBOM JSON — the frontend Blob-downloads it.
    parsed = json.loads(sbom_result["content"])
    assert parsed["bomFormat"] == "CycloneDX"
    assert len(parsed["components"]) == 3


def test_sbom_event_emitted_for_ref():
    fake_run, captured = _make_alternating_run()
    with patch.object(scanner, "_run", fake_run):
        events = asyncio.run(_collect(
            scanner.stream_trivy_for_image_input(
                {"kind": "ref", "ref": "docker.io/library/alpine:3.20",
                 "name": "alpine:3.20"}, "alpine:3.20",
            )
        ))

    # Second invocation should target the ref (no --input flag).
    sbom_cmd = captured[1]
    assert "--input" not in sbom_cmd
    assert "docker.io/library/alpine:3.20" in sbom_cmd

    sbom_result = next(e for e in events
                       if e["tool"] == "sbom" and e["type"] == "result")
    assert sbom_result["components_count"] == 3


def test_sbom_failure_emits_failed_done_not_result():
    """If the SBOM trivy run fails, no `result` event but a done with failure."""
    calls = {"i": 0}
    async def _run(cmd, timeout=None):
        i = calls["i"]; calls["i"] += 1
        if i == 0:
            return _TRIVY_VULN_OUT, b"", 0
        return b"", b"trivy: registry pull blocked", 1   # SBOM run fails

    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
        tf.write(b"\x1f\x8b\x08\x00" + b"\x00" * 256)
        tar = tf.name

    try:
        with patch.object(scanner, "_run", _run):
            events = asyncio.run(_collect(
                scanner.stream_trivy_for_image_input(
                    {"kind": "tarball", "path": tar, "name": "img.tar"}, "img.tar",
                )
            ))
    finally:
        os.unlink(tar)

    sbom_results = [e for e in events if e["tool"] == "sbom" and e["type"] == "result"]
    assert sbom_results == [], "No SBOM result event when generation fails"
    sbom_done = next(e for e in events if e["tool"] == "sbom" and e["type"] == "done")
    assert "failed" in sbom_done["message"].lower()
