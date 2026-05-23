# `services/remediation.py`

The auto-fixer for Dockerfiles. Each "fixer" is a function with the
signature `(content) → (new_content, [applied_messages])` and they're
all listed in `FIXERS` along with a confidence tier (HIGH / MEDIUM / LOW).
`preview_fixes` runs every fixer in dry-run mode and returns a list of
proposed changes with unified diffs; the frontend lets the user
tick/untick, then `apply_fixes` runs the selected subset for real. AST
parsing is done via `dockerfile-parse` (instructions + line ranges) and
`bashlex` (shell command tokens inside RUN), so we don't need brittle
regex over Dockerfile structure — only the secret-warnings fixer uses
regex, and only because the patterns are inherently regex-shaped. Two
non-obvious mechanics worth flagging: the unified-diff generation via
`difflib`, and the offset bookkeeping required when inserting new lines
into the source.

## Algorithm 1 — Myers diff (via `difflib.unified_diff`)

Generating the diff that the UI shows in the preview pane:

```python
def _diff(original: str, fixed: str, filename: str) -> str:
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True),
        fixed.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    ))
```

`difflib.unified_diff` is Python's stdlib implementation of the **Myers
diff algorithm** (Eugene Myers, 1986: "An O(ND) Difference Algorithm and
Its Variations"). It computes the shortest edit script — the minimum
sequence of insertions and deletions that transforms one sequence into
another — and renders it in the unified format that `git diff`, `patch`,
and most diff tools speak.

We picked `difflib` over rolling our own or pulling in `python-patch`
because:

1. **It's stdlib.** No extra dependency for a feature that's mostly UI
   polish.
2. **The output format is the lingua franca.** Users recognise unified
   diffs from git; the frontend just renders `+` lines green and `-`
   lines red without parsing anything sophisticated.
3. **Whole-file diff is fine at our scale.** Dockerfiles are small (sub-1KB
   typically). The O(ND) complexity isn't a problem at this size.

## Algorithm 2 — Offset-aware bottom-up line insertion

When a fixer needs to insert lines into the source (e.g. `fix_apt_get_cleanup`
adding a cleanup line at the end of a multi-line RUN, or `fix_secret_warnings`
prepending a WARNING comment above each leak), naively doing it
top-to-bottom breaks because every insertion shifts the line numbers of
everything below it.

```python
applied: List[str] = []
# Walk bottom-up so inserts don't shift later indices.
out = list(lines)
for ln_no in sorted(flagged.keys(), reverse=True):
    prev = out[ln_no - 1] if ln_no > 0 else ""
    if "WARNING (DHH):" in prev:
        continue   # already annotated, don't double-up
    labels = " / ".join(sorted(flagged[ln_no]))
    warning = [
        f"# WARNING (DHH): {labels} detected — ...\n",
        "# See: https://docs.docker.com/build/building/secrets/\n",
    ]
    out = out[:ln_no] + warning + out[ln_no:]
```

**The technique.** Two standard patterns:

- **Bottom-up iteration** (used by `fix_secret_warnings`): visit lines
  in *reverse* order. Inserts above a higher line index don't affect
  lower indices we've already processed. Simple, correct, no
  bookkeeping required.

- **Offset accumulator** (used by `fix_apt_get_cleanup`, `fix_latest_tag`):
  iterate top-down but maintain an `offset` counter. Each insertion
  increments it, and we translate every original line index through
  `actual = original + offset`. This is needed when we want to process
  instructions in source order (because the *content* of one might
  influence the next).

Both approaches solve the same underlying problem — *"indices into a
mutable list become stale as you mutate"* — and which one to use comes
down to whether iteration order matters. We mix both styles in this
file because they suit different fixers.

**Why not rebuild the whole file via the AST?** `dockerfile-parse`
exposes structure but not enough to fully reconstruct the source
verbatim (formatting, comments, etc. would be lost). Line-level edits
preserve everything the user wrote and only touch what we changed.
