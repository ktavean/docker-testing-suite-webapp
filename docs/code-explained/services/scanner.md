# `services/scanner.py`

This is the largest backend module — it wraps every external scanner
(Hadolint, Trivy config / secret / image) as an async generator, adds an
in-house regex+entropy secret backstop, and stitches them into per-file
and multi-file pipelines that the worker consumes. Each `stream_*` function
yields events in a consistent `{tool, type, file, ...}` shape so the worker
and frontend never have to special-case any one scanner. The orchestrators
`scan_one_file` and `run_all_scanners_multi` define the order, the per-tool
toggling, and the rollup of per-file counts into the four UI buckets
(hadolint / trivy / package / cis). The module also owns `classify_file`
(filename → kind), the `_run` subprocess helper used everywhere, and the
sneaky Trivy workaround: Trivy 0.70 ignores extensionless files, so we
symlink `Dockerfile` to `Dockerfile.dockerfile` just for the duration of
the scan and clean up after.

## Algorithm 1 — Shannon entropy for secret detection

The in-house secret scanner catches things Trivy misses. Some leaks have
recognisable formats (AWS keys, GitHub PATs), which the regex pass handles.
But some real secrets sit in variables with innocuous names (`ENV CONFIG=...`)
and aren't matched by any keyword rule. For those, we measure how *random*
the value looks.

```python
def _shannon_entropy(s: str) -> float:
    """Shannon entropy in bits/char. See _ENTROPY_THRESHOLD for the cutoff."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
```

**What it measures.** Shannon entropy quantifies the average information
content per character — high when characters are uniformly distributed,
low when one or two dominate. Formally for a string `s`:

> H(s) = − Σ p(x) · log₂ p(x)

where `p(x)` is the empirical frequency of character `x` in `s`. The unit
is bits per character: a string of all identical characters has H = 0;
a uniformly random base64 string approaches log₂(64) = 6.

**Why it works as a secret detector.** Real-world data clusters into
predictable entropy bands:

| Kind of string | Typical H (bits/char) |
|---|---|
| English words | ~3.0 |
| Version strings, file paths | ~2.5 |
| Hex hashes | ~4.0 |
| Random base64 / URL-safe tokens | ~4.5–5.5 |
| Random uniform 7-bit ASCII | ~6.5 |

Setting `_ENTROPY_THRESHOLD = 4.5` is a deliberate trade-off: it catches
random-looking tokens (the shape API keys, JWTs without the dotted
structure, generated passwords all have) while not flagging English words
or version numbers. This is the same cutoff `gitleaks` and several other
open-source secret scanners use, so we get to inherit their tuning work.

**Filters that bring false positives down.** Some genuinely high-entropy
strings aren't secrets — Docker image digests, git SHAs, file paths, URLs.
`_ENTROPY_EXCLUDE` matches those shapes and short-circuits the check
before it ever flags them. We also require a minimum length of 20
characters: anything shorter is too small to be a meaningful credential
and any noise would dominate.

## Algorithm 2 — Two-pass deduplication

A single line in a Dockerfile can trip multiple secret rules. For example,
`ENV AWS_SECRET_ACCESS_KEY=AKIA...` matches the *specific* `aws-access-key-id`
pattern AND the *generic* `dockerfile-secret-env` pattern (because the var
name contains `SECRET`). We don't want to report both.

```python
# Dedup pass 1: suppress generic matches when a specific rule already
# fired on the same line.
specific_lines = {f["line"] for f in raw if not f["is_generic"]}
deduped = [f for f in raw
           if not (f["is_generic"] and f["line"] in specific_lines)]

# Dedup pass 2: collapse duplicate (line, rule) tuples. A single regex
# can match twice on one line if it spans both halves of a key=value.
seen, unique = set(), []
for f in deduped:
    key = (f["line"], f["rule_id"])
    if key in seen:
        continue
    seen.add(key)
    unique.append(f)
```

**Pass 1 — generic suppression.** Each match is tagged `is_generic`
(true for the catch-all ENV/ARG-with-sensitive-name patterns and the
entropy heuristic). If any *non-generic* match fired on a line, every
generic match on that line is dropped. This means the user sees the
informative finding ("AWS Access Key ID detected") and not the redundant
"hardcoded secret in ENV with sensitive name".

**Pass 2 — exact deduplication.** Some patterns can match twice on the
same line (e.g., a regex that finds both `KEY=value` and just `value`).
A `(line, rule_id)` set collapses those without affecting findings from
*different* rules on the same line, which we deliberately want to keep
because they may reveal different leak types.
