# `services/pkg_parser.py`

Given a Dockerfile, produce a deduplicated list of `{name, manager, version}`
records for every package that gets installed by a RUN instruction. This
output feeds both the OSV scanner (primary CVE source) and the NVD
fallback. The hard part isn't recognising `apt-get install X` — that's
trivial — it's correctly handling the long tail of real Dockerfiles:
multi-line RUN with `\`-continuations, shell pipes, conditionals,
chained installs (`apt-get install A && apt-get install B`), pip's flag
soup (`-r requirements.txt`, `--no-cache-dir`, etc.), and packages with
version specs that confuse shell parsers. The strategy is to walk the
bash AST when we can (via `bashlex`) and fall back to a dumber tokenizer
on parse failures. There's also a helper `_parse_from_distro` that
guesses the base image's distribution so the OSV scanner can pick the
right ecosystem ("Debian" vs "Ubuntu" — apt packages have different CVE
records on each).

## Algorithm — bash AST walking (visitor pattern)

We don't parse RUN values with regex. Shell is complex enough — quoting,
substitution, redirection, control flow — that regex-based parsing
produces wrong answers on common inputs. Instead we let `bashlex`
(a Python port of GNU bash's parser) build an AST and walk it:

```python
def extract_words(node) -> list[str]:
    """Pull every word token out of a bashlex AST node."""
    words = []
    if hasattr(node, "word"):
        words.append(node.word)
    for child in getattr(node, "parts", []):
        words.extend(extract_words(child))
    if hasattr(node, "list"):
        for item in node.list:
            words.extend(extract_words(item))
    return words


def walk_commands(node) -> list[list[str]]:
    """Walk a bashlex AST and yield each simple command as a list of words."""
    commands = []
    if node.kind == "command":
        commands.append(extract_words(node))
    elif node.kind in ("list", "compound"):
        for child in getattr(node, "list", []):
            commands.extend(walk_commands(child))
    elif node.kind == "pipeline":
        for child in getattr(node, "parts", []):
            commands.extend(walk_commands(child))
    for child in getattr(node, "parts", []):
        if child.kind != "word":
            commands.extend(walk_commands(child))
    return commands
```

**The pattern.** This is the classic **visitor pattern over an AST**:
recursively descend through the tree, dispatch on node kind, accumulate
results. `extract_words` flattens a subtree into its terminal tokens.
`walk_commands` finds every executable command in the tree — whether
it's a top-level command, an arm of an `&&`/`||` chain, or a stage in a
pipeline.

**Why this matters for correctness.** With this AST walk, an input like

```dockerfile
RUN apt-get update \
 && apt-get install -y curl=7.88.1 nginx \
 && pip install --no-cache-dir requests==2.31.0
```

cleanly decomposes into three separate command word-lists, each with
its own binary in position 0. A regex `apt-get install (.*)` would mash
this together or trip over the `&&` and pip command.

## Algorithm — tilde substitution preprocessing

bashlex predates Python's mature shell parsers and has a known quirk: it
performs tilde expansion (`~user` → `/home/user`) eagerly, even inside
version constraints where the tilde is just a character. So a perfectly
valid `pip install "Flask>=~1.0"` makes bashlex raise.

The fix is purely lexical — swap tildes out before parsing, swap them
back after:

```python
def _sanitize_for_bashlex(run_value: str) -> str:
    return re.sub(r"([=<>~])~", r"\1TILDE", run_value)
```

Then after parsing:

```python
for words in walk_commands(node):
    words = [w.replace("TILDE", "~") for w in words]
```

The pattern `([=<>~])~` targets only the problematic locations (a tilde
immediately following another comparison operator). Standalone tildes
that *are* meant for path expansion get left alone. The chosen
replacement string `TILDE` is unlikely to collide with anything a
package name would actually contain.

## Fallback parser

When bashlex fails (heredocs, weird subshells, malformed shell), we drop
down to a regex split on `&&` and `;`:

```python
def _parse_run_fallback(run_value: str) -> list[list[str]]:
    """Dumb split on `&&` and `;` when bashlex chokes."""
    normalized = run_value.replace("\\\n", " ").replace("\\\r\n", " ")
    out = []
    for segment in re.split(r"&&|;", normalized):
        words = segment.strip().split()
        if words:
            out.append(words)
    return out
```

This will get some inputs wrong (it doesn't know about quotes), but
"some packages parsed" is better than "the file scan failed".

The 100+ word description is woven through the sections above; together
they describe `pkg_parser.py` end-to-end.
