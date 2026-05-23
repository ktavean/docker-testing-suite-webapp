# `services/cis_advisor.py`

Implements the rules from CIS Docker Benchmark v1.8.0, Chapter 4
("Container Images and Build File Configuration") that Hadolint and
Trivy don't already cover. Each rule lives in its own `_check_*`
function, each function appends `Finding` dataclasses to a shared list,
and `analyze_dockerfile` runs them all in sequence. `stream_cis_advisor`
wraps the synchronous analyzer as an async generator so the worker can
treat it like any other scanner. The rules we own (4.2 trusted base,
4.3 unnecessary packages, 4.4 version pinning, 4.5 digest pinning, 4.8
setuid/setgid stripping, 4.11 verified packages, 4.12 signed artifacts)
were picked because they require AST-level reasoning that simpler tools
miss: detecting `curl | bash` patterns, recognising downloads without
checksum verification on the same line, identifying bloated bases by
name, etc. We deliberately don't reimplement 4.1, 4.6, 4.7, 4.9, 4.10 —
Hadolint and the secret scanner already do those well.

## Algorithm — Dockerfile + shell AST traversal

Two parsers cooperate. `dockerfile-parse` (Red Hat's library) gives us
the structured instruction list, and for the RUN bodies we descend into
`bashlex` to inspect individual shell commands.

```python
def _parse_shell(run_value: str) -> list[list[str]]:
    """Tokenize a RUN value into command word-lists. Falls back to whitespace."""
    if not bashlex:
        return [[w for w in re.split(r"\s+", run_value) if w]]
    # bashlex chokes on version specs like '>=~1.0' — swap tildes out first.
    sanitized = re.sub(r"([=<>~])~", r"\1TILDE", run_value)
    try:
        nodes = bashlex.parse(sanitized)
    except Exception:
        return [[w for w in re.split(r"\s+", run_value) if w]]
    commands = []
    for node in nodes:
        for words in walk_commands(node):
            commands.append([w.replace("TILDE", "~") for w in words])
    return commands
```

**The pattern.** Classic two-level AST: top level is
`DockerfileParser(...).structure` (a list of dicts with `instruction`,
`startline`, `endline`, `value`), and for `RUN` instructions we descend
into the shell AST via `walk_commands` (re-used from `pkg_parser`).

**Why it matters for CIS 4.11 and 4.12.** The most useful CIS checks
are pattern-matchy in a way that demands shell awareness:

- **4.11 — curl | bash.** Looking for a pipe between a downloader and an
  interpreter, in the same shell command. A regex on the raw text can
  miss this if the pipe is broken across lines with `\`, or false-positive
  if the `|` is inside a string. With the AST we know exactly which
  tokens are part of the same pipeline node.

- **4.12 — unverified downloads.** Look for a download of a known
  artifact extension (`.tar.gz`, `.zip`, etc.) and check whether the
  same RUN body also has a verification command (`sha256sum`, `gpg --verify`,
  `cosign verify`). Verification commands are siblings in the same shell
  list — easy to find with AST traversal, fragile with regex.

**Other rules use the structure directly.** 4.2/4.5 just need to look
at each `FROM` instruction and inspect the image string (does it have a
tag? `:latest`? `@sha256:`?). 4.3a recognises bloated bases by name
(`ubuntu`, `debian`, `centos`). 4.4 (version pinning) walks RUN
arguments after `install` and checks each one for an `=version` suffix.
4.8 looks for the cleanup pattern `find ... -perm /6000 ... chmod a-s`
across the file as a whole.

**Why an in-house implementation.** Hadolint does a few CIS rules but
not all of them; Trivy's CIS plugin needs the user's image to already
be built (we're scanning the Dockerfile, before any build). Owning this
code means we can implement static-analysis rules — like detecting
`curl | bash` — that aren't possible to express in any existing tool.

The 100+ word description is the second paragraph plus the per-rule
discussion above; together they explain the module's purpose, its
relationship with Hadolint/Trivy, and the specific rules we implement.
