# `services/dive_scanner.py`

The image-analysis side of the project. Unlike the Dockerfile pipeline,
this module never builds anything — it only analyzes images the user
already has. Input arrives in one of two shapes: a `kind="tarball"` from
a `podman save` upload, or a `kind="ref"` pointing at a public registry.
For ref mode, `_resolve_tarball` shells out to `skopeo copy` to pull the
image as a docker-archive tarball without needing a daemon. Either way
we end up with one `.tar` on disk that `dive --ci --json` reads. The
resulting JSON is parsed with version-tolerant fallbacks (Dive's schema
has drifted between releases — `sizeBytes` vs `inefficientBytes`,
`efficiencyScore` vs `efficiency`, `fileReference` vs `inefficientFiles`,
and the per-file path under `file` vs `path`/`Path`, handled by the
`_ref_path` helper), and the three key metrics are classified by
threshold and emitted as the standard scanner event shape. There's no
scoring inside this module
— that's `scoring.compute_image_score`'s job — but the same threshold
constants live in both files (with a sync-comment) so the live console
colour and the final verdict can't disagree.

## Algorithm — threshold-based classification

Three independent metrics, each compared against two cut-offs, yields a
4-tier severity. This is a deliberately small decision tree — the
alternative (a continuous score) would obscure what's actually being
measured.

```python
def _classify(metric: str, value) -> str:
    """Map a metric value to a severity level for the live console."""
    if metric == "size":
        return "warning" if value > SIZE_WARN_BYTES else "info"
    if metric == "efficiency":
        if value < EFFICIENCY_CRIT: return "critical"
        if value < EFFICIENCY_WARN: return "warning"
        return "info"
    if metric == "wasted":
        if value > WASTED_CRIT_BYTES: return "critical"
        if value > WASTED_WARN_BYTES: return "warning"
        return "info"
    return "info"
```

**The thresholds — where they come from.**

| Metric | Threshold | Source / rationale |
|---|---|---|
| `image_size` warning at 1 GB | Anything over a gigabyte is unusual for a production image; most slim/alpine bases sit under 200 MB, and a 1 GB image almost always indicates leftover build tooling or unminified content. |
| `image_size` info at 500 MB | Not a problem by itself, but worth surfacing — most well-built images stay below this. |
| `layer_efficiency` critical at 0.85 | Below 85% means more than 15% of bytes are wasted (duplicated/replaced). Almost always caused by `RUN apt-get install ... && rm -rf /var/lib/apt/lists/*` in *separate* RUN steps — the cleanup creates a new layer that hides but doesn't remove the bytes. |
| `layer_efficiency` warning at 0.95 | 5–15% inefficiency: improvable but not broken. Common in real-world images that haven't been hand-tuned. |
| `wasted_space` critical at 200 MB | Absolute size matters too — a small image with low efficiency might only be wasting a few KB. 200 MB is the rough point at which the waste itself dominates download/storage costs. |
| `wasted_space` warning at 50 MB | Worth flagging; many images can be trivially fixed below this. |

**Why threshold classification rather than a numeric score.** Dive
itself emits a single "efficiency score" between 0 and 1, but users find
"94.3%" hard to interpret without context. By translating it to a
4-tier verdict (PASS / INFO / WARNING / CRITICAL) we give them a clear
action: green = ship it, yellow = look at the top wasted files, red = fix
the build. This is the same reason CIS Benchmark, OWASP risk ratings,
and most other security tools settle on coarse ladders rather than
continuous scores: tiers make decisions, numbers invite arguments.

**Cross-file invariant.** The thresholds appear *twice* — here for the
live console colours, and in `scoring.py` for the final verdict. They
must stay in sync, which is enforced socially by comments in both files
("keep in sync with…"). If you change one, change the other.
