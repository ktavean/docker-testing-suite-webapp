"""Verify the report renders Dive metrics in combined-scan mode."""
from routers.report import _render_dockerfile_report, _render_image_report, ReportRequest


def test_combined_report_includes_dive_block():
    scan = ReportRequest(
        id="abc123", job_kind="combined",
        filename="Dockerfile + image.tar.gz",
        verdict="WARNING",
        total_findings=5,
        hadolint_issues=2, trivy_issues=1, package_issues=1, cis_issues=1,
        files=[{"name": "Dockerfile", "kind": "dockerfile",
                "content": "FROM ubuntu:24.04"}],
        image_input={"name": "image.tar.gz", "kind": "tarball"},
        summary={
            "categories": {"best_practices": {"label": "Best Practices",
                                              "verdict": "WARNING", "count": 5}},
            "image_summary": {
                "size_bytes":  150 * 1024 * 1024,
                "wasted_bytes": 25 * 1024 * 1024,
                "efficiency":   0.83,
                "layer_count":  9,
                "top_waste_files": [
                    {"path": "/var/cache/apt", "size": 18*1024*1024, "count": 1},
                    {"path": "/tmp/build",     "size":  7*1024*1024, "count": 1},
                ],
            },
        },
        events=[{"tool": "dive", "type": "issue", "file": "image.tar.gz",
                 "level": "warning", "message": "wasted_pct=16.6%"}],
    )
    out = _render_dockerfile_report(scan)
    print(out[:3000])
    print("..." + ("-" * 60))

    # Assertions
    assert "POST-BUILD IMAGE ANALYSIS (Dive)" in out
    assert "150.0 MB" in out
    assert "Layer count:   9" in out
    assert "Efficiency:    83.0%"  in out
    assert "Wasted bytes:  25.0 MB" in out
    assert "/var/cache/apt" in out
    # The image input also gets its proper kind tag instead of "?"
    assert "Type: tarball" in out
    # COMBINED SCAN REPORT title
    assert "COMBINED SCAN REPORT" in out
    # Image input line in header
    assert "Image input:   image.tar.gz" in out
    print("✓ all combined-report assertions pass")


if __name__ == "__main__":
    test_combined_report_includes_dive_block()
