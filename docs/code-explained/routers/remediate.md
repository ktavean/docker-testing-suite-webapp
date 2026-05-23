# `routers/remediate.py`

The HTTP layer for the auto-fixer. Two endpoints, both stateless:
`POST /api/remediate/preview` computes proposed fixes for a Dockerfile
without modifying anything, and `POST /api/remediate/apply` runs the
user-selected subset and returns the patched content. "Stateless" here
means literally — the backend doesn't remember anything between
requests, doesn't look up scan records on disk, doesn't even know what
scan a remediate call came from. The user's browser sends the full
file content in the request body, which it has on hand because the
scan record stored in localStorage includes the original Dockerfile
text. This is the same architectural inversion as the rest of the
backend: history lives in the browser, and the server is a pure
function of its inputs. The router does its own request validation
(file kind, content present), splits the incoming list into
remediate-able Dockerfiles vs everything-else, and delegates the
actual fixing work to `services.remediation`. The response shape lets
the frontend show per-file fix proposals with confidence tiers and
unified diffs.

## No notable algorithm

Despite touching the auto-fixer, this file is pure HTTP plumbing — the
algorithmic content (Myers diff, offset-aware editing, bashlex pipe
detection) all lives in `services/remediation.py`. The router's job is
just to:

1. Parse and validate the request body via Pydantic models.
2. Split files into the ones we can remediate (`kind == "dockerfile"`
   with non-empty content) and the ones we can't (Compose, images, or
   files with content stripped out).
3. For each remediate-able file, call `preview_fixes()` or
   `apply_fixes()` from the service layer.
4. Stitch results into a response shape the frontend can render.

The one mildly non-obvious helper is `_split`, which separates the
input list:

```python
def _split(files: list[ScanFile]) -> tuple[list[ScanFile], list[dict]]:
    """Partition files into (remediate-able, skipped-with-reason)."""
    remediable, skipped = [], []
    for f in files:
        if f.kind != "dockerfile":
            skipped.append({"file": f.name, "reason": f"unsupported kind: {f.kind}"})
        elif not f.content:
            skipped.append({"file": f.name, "reason": "no content"})
        else:
            remediable.append(f)
    return remediable, skipped
```

Returning the `skipped` list alongside the actual fixes lets the
frontend show "we didn't try to fix `docker-compose.yml` because we
only auto-fix Dockerfiles" without hiding the file from the UI. This
matters because a multi-file scan can include both a Dockerfile and a
compose file — the user might want fixes for the Dockerfile but be
surprised if the compose file silently disappeared from the remediate
panel.

The response body returned by `/preview` and `/apply` keeps the
`files` and `skipped` partition explicit, so the frontend's rendering
code is one map over each. No state is held between requests, no scan
ID is referenced, no database is touched — by design.
