# Documentation

Two sub-folders:

## `diagrams/`

Five SVG diagrams covering architecture and key flows. See
`diagrams/README.md` for details.

## `code-explained/`

One `.md` file per `.py` file in the backend, mirroring the source
structure. Each file:

- explains the module's purpose in ≥100 words,
- names and explains any notable algorithm with the relevant code snippet,
- and documents the design decisions behind it.

| File | Notable algorithm |
|---|---|
| `main.md` | — |
| `worker.md` | Producer-consumer with bounded concurrency · uniform termination via `_drain` |
| `routers/jobs.md` | SSE streaming via async generator + per-job `asyncio.Queue` |
| `routers/image_jobs.md` | Magic-byte file type detection · OCI reference grammar |
| `routers/remediate.md` | — |
| `routers/report.md` | — |
| `services/scoring.md` | Worst-case severity rollup (CVSS-style max-of) |
| `services/scanner.md` | **Shannon entropy** for secret detection · two-pass deduplication |
| `services/jobstate.md` | — |
| `services/dive_scanner.md` | Threshold-based classification (4-tier decision tree) |
| `services/limiter.md` | Sliding window log rate limiter |
| `services/package_scanner.md` | Health-check fallback (lightweight circuit breaker) |
| `services/pkg_parser.md` | Bash AST traversal (visitor pattern) · tilde substitution preprocessing |
| `services/cis_advisor.md` | Two-level AST traversal (dockerfile-parse + bashlex) |
| `services/compose_advisor.md` | YAML walk + list-dispatched rule application |
| `services/remediation.md` | **Myers diff** via `difflib.unified_diff` · offset-aware bottom-up line insertion |
| `services/osv_scanner.md` | `asyncio.to_thread` for blocking-IO bridging |
| `services/nvd_scanner.md` | CPE lookup with keyword-search fallback |
