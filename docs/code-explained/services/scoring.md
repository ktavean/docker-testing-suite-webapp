# `services/scoring.py`

This module turns raw scanner events into a verdict the user can act on.
Two parallel scorers — `compute_score` for Dockerfile/Compose runs (six
categories) and `compute_image_score` for Dive image runs (three
categories) — share the same output shape so the frontend can render
both with one component contract. Each event is mapped to a category by
`_categorize` (tool → category, with severity-based overrides for
`trivy`, `hadolint`, and CIS criticals). Per category we record a count
and a severity histogram, then derive a per-category verdict (PASS /
INFO / WARNING / CRITICAL). The overall verdict is the worst per-category
verdict — the same rollup principle CVSS Environmental scoring uses,
adapted to a finite four-tier ladder. Image scoring works differently
under the hood: instead of bucketing issue events, it reads the single
`summary` payload Dive emits and runs threshold checks against three
metrics, but it produces the same shaped output.

## Algorithm — worst-case severity aggregation

The pattern is the same one CVSS uses for environmental scores and that
most policy engines (OPA, Trivy's own exit-code logic, etc.) implement
under the hood: rank severities on an ordered ladder, take the max.

```python
def _verdict_from_levels(levels) -> str:
    """A category's verdict, derived from the severities recorded against it."""
    sevs = {s.lower() for s in levels}
    if not sevs:               return "PASS"
    if "critical" in sevs:     return "CRITICAL"
    if sevs & _WARNING_LEVELS: return "WARNING"
    return "INFO"
```

Then for the overall verdict — worst-of per category, with one
exception: CVE categories warn but never gate (see below).

```python
gating_verdicts = set()
for cat_id, c in categories_out.items():
    v = c["verdict"]
    if v == "CRITICAL" and cat_id in _NON_GATING_CATEGORIES:
        v = "WARNING"   # critical CVE → warns, doesn't reject
    gating_verdicts.add(v)
if   "CRITICAL" in gating_verdicts: overall = "POLICY_REJECTED"
elif "WARNING"  in gating_verdicts: overall = "WARNING"
else:                               overall = "APPROVED"
```

**Why max-of rather than weighted-sum.** Two real options exist for
combining findings into a single number: take the max, or compute some
weighted sum (number of issues × severity weight). We chose max-of because:

1. **Security findings don't average out.** Twenty stylistic issues
   don't add up to a critical secret leak. A weighted sum would let
   low-severity noise drag a clean-but-leaky image into a "WARNING"
   rather than the deserved "POLICY_REJECTED".
2. **It's how humans reason about security.** "One critical = block"
   matches how security review actually works. A weighted total of 47
   doesn't translate into action.
3. **The four-tier ladder is bounded and predictable.** Users develop
   intuition: APPROVED means clean, WARNING means review, POLICY_REJECTED
   means block. With a weighted score they'd need a rubric.

**The category layer adds nuance.** Pure max-of would collapse all
findings into one verdict, losing useful structure. By bucketing first
into six categories (secrets, critical misconfig, base-image CVEs,
package CVEs, best practices, code quality) we can show the user *where*
their problems live. The overall verdict is then max-of-category-verdicts,
not max-of-all-findings, which gives the same protective behaviour while
keeping the per-category breakdown for the UI.

**CIS rule promotion.** The `_CRITICAL_CIS_RULES` set (CIS-4.11, 5.4,
5.5, 5.32) covers the actual container-escape vectors — privileged
containers, docker socket mount, capability grants, piping curl into
shell. Promotion happens in two places, because the advisors are
inconsistent about severity: `_categorize` routes these rules into the
`critical_misconfig` category, and the `compute_score` tally loop also
*forces their severity to "critical"*. The second step matters — the
CIS advisor stamps `CIS-4.11` as `"high"`, so without the override the
`critical_misconfig` category verdict would only reach `WARNING` and a
`curl | bash` would silently fail to gate. With the override, a
host-socket mount or a curl-pipe-bash can never be downgraded.

**What gates and what doesn't.** POLICY_REJECTED is reserved for things
the Dockerfile author controls and that signal intent or negligence:
hardcoded secrets and escape-vector misconfiguration. The CVE
categories (`cve_base_image`, `cve_packages`), listed in
`_NON_GATING_CATEGORIES`, deliberately *cannot* gate — a critical CVE
still shows as `CRITICAL` in its own category breakdown, but it's
demoted to `WARNING` for the overall verdict. The reasoning: a critical
CVE in the base image is real, but it's frequently not the author's
fault (the base maintainer hasn't shipped a patch), the fixed base may
not exist at scan time, and gating on it makes the verdict flip day to
day as the CVE feed updates with no change to the Dockerfile. Surfacing
loudly without blocking is the honest behaviour. To make a category
gate again, remove it from `_NON_GATING_CATEGORIES`.
