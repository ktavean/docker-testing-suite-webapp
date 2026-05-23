"""
Category-based scoring. Two scorers:

  compute_score        — Dockerfile/Compose pipeline, six categories
  compute_image_score  — Image (Dive) pipeline, three categories

Both produce the same overall verdict (APPROVED / WARNING / POLICY_REJECTED)
plus a per-category breakdown. The overall verdict is the worst category.
"""

# ── Dockerfile / Compose mode ──

# (id, label, description). Order is the order they appear in the UI.
_CATEGORIES = [
    ("secrets",            "Secrets",              "Hardcoded credentials in Dockerfile/Compose"),
    ("critical_misconfig", "Critical Misconfig",   "Privileged containers, socket mounts, escape vectors"),
    ("cve_base_image",     "CVEs — Base Image",    "Known CVEs in the FROM image"),
    ("cve_packages",       "CVEs — Packages",      "Known CVEs in installed packages"),
    ("best_practices",     "Best Practices",       "Hadolint findings, CIS recommendations"),
    ("code_quality",       "Code Quality",         "Style and informational issues"),
]

# Tools that always map to one category regardless of severity.
_DIRECT_TOOL_CATEGORY = {
    "trivy-secret": "secrets",
    "trivy-image":  "cve_base_image",
    "package":      "cve_packages",
    "osv":          "cve_packages",
    "nvd":          "cve_packages",
}

# CIS rules that get bumped to "critical_misconfig" even when their
# severity isn't literally "critical" — these are the actual escape
# vectors (privileged:true, docker socket mount, curl|bash, etc.).
_CRITICAL_CIS_RULES = ("CIS-4.11", "CIS-5.4", "CIS-5.5", "CIS-5.32")

# Severities that bump a category to WARNING. CRITICAL is handled
# separately because it always wins.
_WARNING_LEVELS = frozenset({"high", "medium", "warning", "error"})

# Categories that may surface findings — including CRITICAL ones — but
# must NOT by themselves force POLICY_REJECTED. A critical CVE in the
# base image or a distro package is real, and still shows as CRITICAL in
# that category's own breakdown, but it doesn't *gate* the build:
#   - it's frequently not the Dockerfile author's fault (the base
#     maintainer hasn't shipped a patch yet),
#   - the fixed base may not even exist at scan time,
#   - gating on it makes the verdict flip day to day as the CVE feed
#     updates, with no change to the Dockerfile.
# The gate is reserved for what the author controls and what signals
# intent or negligence: hardcoded secrets and escape-vector
# misconfiguration. To let a category gate again, remove it from here.
_NON_GATING_CATEGORIES = frozenset({"cve_base_image", "cve_packages"})


def _categorize(event: dict) -> str | None:
    """Map one issue event to a scoring category. None means 'skip'."""
    if event.get("type") != "issue":
        return None

    tool  = event.get("tool", "")
    level = (event.get("level") or "").lower()
    code  = event.get("code", "") or ""

    if tool in _DIRECT_TOOL_CATEGORY:
        return _DIRECT_TOOL_CATEGORY[tool]

    if tool in ("cis", "compose-advisor"):
        if level == "critical" or any(r in code for r in _CRITICAL_CIS_RULES):
            return "critical_misconfig"
        return "best_practices"

    if tool == "trivy":
        return "critical_misconfig" if level == "critical" else "best_practices"

    if tool == "hadolint":
        return "best_practices" if level in ("error", "warning") else "code_quality"

    # Unknown tool — best guess from severity.
    if level == "critical":         return "critical_misconfig"
    if level in ("info", "style"):  return "code_quality"
    return "best_practices"


def _verdict_from_levels(levels) -> str:
    """A category's verdict, derived from the severities recorded against it."""
    sevs = {s.lower() for s in levels}
    if not sevs:               return "PASS"
    if "critical" in sevs:     return "CRITICAL"
    if sevs & _WARNING_LEVELS: return "WARNING"
    return "INFO"


def compute_score(events: list[dict]) -> dict:
    tally: dict[str, dict] = {cat_id: {"count": 0, "severities": {}}
                              for cat_id, _, _ in _CATEGORIES}
    total = 0

    for ev in events:
        cat = _categorize(ev)
        if cat is None:
            continue
        level = (ev.get("level") or "info").lower()
        # The CIS escape-vector rules (curl|bash, privileged, socket
        # mount, dangerous caps) gate the build. _categorize already
        # routes them to critical_misconfig, but the advisors don't all
        # stamp them with a "critical" level — e.g. cis_advisor emits
        # CIS-4.11 as "high". Force the severity here so the category
        # verdict actually reflects "this is an escape vector", which is
        # what _CRITICAL_CIS_RULES is meant to guarantee.
        code = ev.get("code", "") or ""
        if ev.get("tool") in ("cis", "compose-advisor") and \
           any(r in code for r in _CRITICAL_CIS_RULES):
            level = "critical"
        tally[cat]["count"] += 1
        tally[cat]["severities"][level] = tally[cat]["severities"].get(level, 0) + 1
        total += 1

    categories_out = {
        cat_id: {
            "label":       label,
            "description": desc,
            "count":       tally[cat_id]["count"],
            "severities":  tally[cat_id]["severities"],
            "verdict":     _verdict_from_levels(tally[cat_id]["severities"]),
        }
        for cat_id, label, desc in _CATEGORIES
    }

    # Overall verdict — worst-of per category, with one exception:
    # CVE categories warn but never gate (see _NON_GATING_CATEGORIES).
    # A category's own verdict in the breakdown stays honest; this only
    # affects what can push the *overall* result to POLICY_REJECTED.
    gating_verdicts = set()
    for cat_id, c in categories_out.items():
        v = c["verdict"]
        if v == "CRITICAL" and cat_id in _NON_GATING_CATEGORIES:
            v = "WARNING"   # critical CVE → warns, doesn't reject
        gating_verdicts.add(v)
    if   "CRITICAL" in gating_verdicts: overall = "POLICY_REJECTED"
    elif "WARNING"  in gating_verdicts: overall = "WARNING"
    else:                               overall = "APPROVED"

    return {"verdict": overall, "total_findings": total, "categories": categories_out}


# ── Image (Dive) mode ──

_IMAGE_CATEGORIES = [
    ("image_size",       "Image Size",       "Total uncompressed image size"),
    ("layer_efficiency", "Layer Efficiency", "How well layers reuse data (1.0 = no duplication)"),
    ("wasted_space",     "Wasted Space",     "Bytes duplicated or replaced across layers"),
    ("cve_findings",     "CVEs (built image)", "High/critical CVEs reported by Trivy"),
]

# Keep in sync with dive_scanner._classify so live-console colours match the verdict.
_SIZE_WARN_BYTES   = 1024 * 1024 * 1024
_SIZE_INFO_BYTES   = 500  * 1024 * 1024
_EFFICIENCY_WARN   = 0.95
_EFFICIENCY_CRIT   = 0.85
_WASTED_WARN_BYTES = 50  * 1024 * 1024
_WASTED_CRIT_BYTES = 200 * 1024 * 1024

# CVE thresholds — same idea as the Dockerfile-mode scoring but applied
# to post-build findings. Critical CVEs are de-gated (they demote to
# WARNING) to be consistent with how _NON_GATING_CATEGORIES treats them
# elsewhere; the operator should see them and decide.
_CVE_WARN_COUNT = 1     # any high/critical CVE triggers WARNING


def _image_verdict_size(b: int) -> str:
    if b > _SIZE_WARN_BYTES: return "WARNING"
    if b > _SIZE_INFO_BYTES: return "INFO"
    return "PASS"


def _image_verdict_efficiency(e: float) -> str:
    if e < _EFFICIENCY_CRIT: return "CRITICAL"
    if e < _EFFICIENCY_WARN: return "WARNING"
    return "PASS"


def _image_verdict_wasted(b: int) -> str:
    if b > _WASTED_CRIT_BYTES: return "CRITICAL"
    if b > _WASTED_WARN_BYTES: return "WARNING"
    if b > 0:                  return "INFO"
    return "PASS"


def compute_image_score(events: list[dict]) -> dict:
    """
    Read the dive 'done' event's summary + trivy-image issues and turn
    them into the same shape as compute_score so the frontend rendering
    contract is consistent for both dockerfile and image modes.
    """
    summary = next(
        (ev["summary"] for ev in events
         if ev.get("tool") == "dive" and ev.get("type") == "done" and ev.get("summary")),
        {},
    )

    size_bytes   = int(summary.get("size_bytes", 0)   or 0)
    wasted_bytes = int(summary.get("wasted_bytes", 0) or 0)
    efficiency   = float(summary.get("efficiency", 1.0) or 1.0)
    layer_count  = int(summary.get("layer_count", 0)  or 0)
    top_waste    = summary.get("top_waste_files", []) or []

    # Count trivy-image issues. The 'level' field on issues is the
    # lowercased Trivy severity (critical/high/medium/low).
    cve_issues = [ev for ev in events
                  if ev.get("tool") == "trivy-image" and ev.get("type") == "issue"]
    cve_critical = sum(1 for ev in cve_issues if ev.get("level") == "critical")
    cve_high     = sum(1 for ev in cve_issues if ev.get("level") == "high")
    cve_total    = len(cve_issues)

    # Did trivy actually run? If no 'done' event from trivy-image, treat
    # the category as N/A rather than PASS so the UI can distinguish
    # "no CVEs" from "scanner did not run".
    trivy_done = any(ev.get("tool") == "trivy-image" and ev.get("type") == "done"
                     for ev in events)

    if not trivy_done:
        cve_verdict = "SKIPPED"
        cve_metric  = "trivy-image did not run"
    elif cve_critical > 0:
        cve_verdict = "WARNING"   # critical CVEs surface but don't gate (consistent with dockerfile mode)
        cve_metric  = f"{cve_critical} critical, {cve_high} high"
    elif cve_high >= _CVE_WARN_COUNT:
        cve_verdict = "WARNING"
        cve_metric  = f"{cve_high} high"
    else:
        cve_verdict = "PASS"
        cve_metric  = "0 critical, 0 high"

    verdicts = {
        "image_size":       _image_verdict_size(size_bytes),
        "layer_efficiency": _image_verdict_efficiency(efficiency),
        "wasted_space":     _image_verdict_wasted(wasted_bytes),
        "cve_findings":     cve_verdict,
    }
    metrics = {
        "image_size":       f"{size_bytes / 1024 / 1024:.1f} MB across {layer_count} layer(s)",
        "layer_efficiency": f"{efficiency * 100:.1f}%",
        "wasted_space":     f"{wasted_bytes / 1024 / 1024:.1f} MB wasted",
        "cve_findings":     cve_metric,
    }

    categories_out = {
        cat_id: {
            "label":       label,
            "description": desc,
            "verdict":     verdicts[cat_id],
            "metric":      metrics[cat_id],
        }
        for cat_id, label, desc in _IMAGE_CATEGORIES
    }

    seen = set(verdicts.values())
    if   "CRITICAL" in seen: overall = "POLICY_REJECTED"
    elif "WARNING"  in seen: overall = "WARNING"
    else:                    overall = "APPROVED"

    # `total_findings` = number of non-PASS categories + CVE count for visibility.
    non_pass_categories = sum(1 for v in verdicts.values() if v not in ("PASS", "SKIPPED"))
    total = non_pass_categories + cve_total

    return {
        "verdict":        overall,
        "total_findings": total,
        "image_summary": {
            "size_bytes":      size_bytes,
            "wasted_bytes":    wasted_bytes,
            "efficiency":      efficiency,
            "layer_count":     layer_count,
            "top_waste_files": top_waste,
            "cve_total":       cve_total,
            "cve_critical":    cve_critical,
            "cve_high":        cve_high,
        },
        "categories": categories_out,
    }
