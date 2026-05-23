"""
Tests for scoring (services.scoring).

Covers:
  - compute_score (Dockerfile-mode): verdict tiers, severity gating policy
  - compute_image_score: dive-only path, dive+trivy path, no-trivy SKIPPED case
  - non-gating CVE category: critical CVE demotes the overall to WARNING
"""
from services.scoring import compute_score, compute_image_score


# ── compute_score (Dockerfile mode) ────────────────────────────────

def _summary_event(**counters):
    return {"tool": "all", "type": "summary", **counters}


def test_compute_score_all_pass():
    events = [_summary_event(hadolint=0, trivy=0, package=0, cis=0)]
    out = compute_score(events)
    assert out["verdict"] in ("APPROVED", "WARNING")  # not POLICY_REJECTED
    assert out["total_findings"] == 0


def test_compute_score_critical_cis_rejects():
    """A finding of CIS-5.4 (critical) should push the verdict to POLICY_REJECTED."""
    events = [
        {"tool": "cis", "type": "issue", "level": "critical", "code": "CIS-4.11",
         "message": "running as root"},
        _summary_event(cis=1, hadolint=0, trivy=0, package=0),
    ]
    out = compute_score(events)
    assert out["verdict"] == "POLICY_REJECTED"
    assert out["total_findings"] > 0


def test_compute_score_critical_cve_demoted_to_warning():
    """Critical CVEs are non-gating — they should NOT POLICY_REJECT."""
    events = [
        {"tool": "trivy-image", "type": "issue", "level": "critical",
         "code": "CVE-2024-9999", "message": "base image vuln"},
        _summary_event(trivy=1),
    ]
    out = compute_score(events)
    assert out["verdict"] != "POLICY_REJECTED", \
        "CVE category should be non-gating per _NON_GATING_CATEGORIES policy"


# ── compute_image_score (image mode) ────────────────────────────────

def _dive_done(size_mb, eff, wasted_mb, layers=5):
    return {"tool": "dive", "type": "done", "summary": {
        "size_bytes":   size_mb * 1024 * 1024,
        "wasted_bytes": wasted_mb * 1024 * 1024,
        "efficiency":   eff,
        "layer_count":  layers,
        "top_waste_files": [],
    }}


def test_image_score_dive_only_no_trivy():
    """When trivy-image didn't run, cve_findings should be SKIPPED."""
    events = [_dive_done(100, 0.99, 0)]
    out = compute_image_score(events)
    assert out["verdict"] == "APPROVED"
    cats = out["categories"]
    assert cats["cve_findings"]["verdict"] == "SKIPPED"
    assert "did not run" in cats["cve_findings"]["metric"]


def test_image_score_dive_plus_trivy_with_cves():
    """Trivy CVEs surface in the cve_findings category."""
    events = [
        _dive_done(100, 0.97, 5),
        {"tool": "trivy-image", "type": "issue", "level": "critical", "code": "CVE-1"},
        {"tool": "trivy-image", "type": "issue", "level": "high",     "code": "CVE-2"},
        {"tool": "trivy-image", "type": "done", "count": 2},
    ]
    out = compute_image_score(events)
    cats = out["categories"]
    assert cats["cve_findings"]["verdict"] == "WARNING"
    assert "1 critical" in cats["cve_findings"]["metric"]
    assert "1 high"     in cats["cve_findings"]["metric"]


def test_image_score_dive_plus_trivy_clean():
    events = [
        _dive_done(50, 1.0, 0),
        {"tool": "trivy-image", "type": "done", "count": 0},
    ]
    out = compute_image_score(events)
    assert out["verdict"] == "APPROVED"
    assert out["categories"]["cve_findings"]["verdict"] == "PASS"


def test_image_score_huge_image_warns():
    """Dive size verdict drives the overall when no CVEs present."""
    events = [_dive_done(2048, 0.99, 1)]   # 2 GB
    out = compute_image_score(events)
    assert out["categories"]["image_size"]["verdict"] == "WARNING"
    assert out["verdict"] == "WARNING"
