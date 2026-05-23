# `routers/image_jobs.py`

Submission endpoint for image-analysis jobs. Where `routers/jobs.py`
handles Dockerfile/Compose source scans, this router accepts the two
input shapes Dive can analyze: a tarball produced by `podman save` (or
`docker save`), or a public registry reference (e.g.
`nginx:1.27-alpine`, `ghcr.io/x@sha256:...`) that we'll pull via
skopeo. Exactly one of the two must be supplied, enforced by an XOR
check. For tarballs we also validate by extension, byte length, and
magic-byte sniff before we even consider it a valid image archive,
which catches accidental uploads of random files that happen to be
named `.tar`. For refs we just enforce length and a relaxed OCI
reference grammar — anything that gets past those is handed to skopeo,
which will surface a real error if the reference doesn't resolve. The
streaming + cancel endpoints in `routers/jobs.py` are reused — image
jobs go through the same SSE machinery as source scans.

## Algorithm — magic-byte file type detection

When a user uploads a file with a `.tar` extension, the extension
itself tells us nothing. Anyone can rename `evil.exe` to `evil.tar`.
The real signal is in the bytes themselves:

```python
def _is_valid_tar(data: bytes) -> bool:
    """Confirm the upload is actually a tar or gzipped tar (not just .tar)."""
    # gzip magic — the .tar.gz / .tgz case.
    if data[:2] == b"\x1f\x8b":
        return True
    # POSIX ustar tar header. The "ustar" magic lives at offset 257 in the
    # first 512-byte block; <263 bytes can't possibly be a valid tar.
    return len(data) >= 263 and data[257:262] == b"ustar"
```

**The pattern.** Magic-byte (or "file signature") detection is the
classic way to identify file types regardless of name. Every well-defined
binary format starts with — or contains at a known offset — a unique
byte sequence:

- **gzip:** First two bytes are always `0x1F 0x8B`. This is the
  format you get from any `*.tar.gz` or `*.tgz`.
- **POSIX ustar tar:** The string `"ustar"` appears at offset 257
  inside the first 512-byte block. (This is part of the tar header's
  `magic` field, defined in POSIX.1-1988.) Older "v7" tar doesn't
  have this magic, but `podman save` and `docker save` both produce
  ustar.

**Why these checks specifically.** The threat model is purely
"defensive validation against accidental misuse" — this isn't a single
multi-user web app; it's a local tool for one user. The real reason to
check is that handing a malformed file to skopeo / dive produces
incomprehensible error messages, while rejecting it up front gives the
user a clear message. The validation also bounds the wasted work: a
500 MB JPEG-renamed-to-tar would still get fully uploaded into memory
before we could check anything, so we *also* enforce `MAX_TARBALL_BYTES =
500 MB` before the magic check runs.

> **Deployment note.** `MAX_TARBALL_BYTES` is only the *app-level* cap.
> nginx sits in front and enforces its own `client_max_body_size`, which
> must be set higher than `MAX_TARBALL_BYTES` (currently `520m`, leaving
> headroom for multipart framing overhead) — otherwise nginx returns a
> `413` and the request never reaches this code. If you change
> `MAX_TARBALL_BYTES`, change `client_max_body_size` in `nginx.conf` too.

## Algorithm — relaxed OCI reference grammar

The other input mode validates by regex:

```python
_REF_RE = re.compile(
    r"^[a-z0-9]+([._-][a-z0-9]+)*"
    r"(/[a-z0-9]+([._-][a-z0-9]+)*)*"
    r"(:[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127})?"
    r"(@sha256:[a-f0-9]{64})?$"
)
```

This is a relaxed (but still strict enough) implementation of the OCI
distribution-spec reference grammar. It allows:

- A path of name components separated by `/`, each lowercase alphanumeric
  with optional `.`, `_`, or `-` separators (e.g. `library/nginx`,
  `ghcr.io/my-org/my-app`).
- An optional tag (the `:foo-1.2` part), up to 128 chars, starting with
  a letter/digit/underscore and allowing dots/hyphens.
- An optional digest (`@sha256:` followed by exactly 64 hex characters).

We're deliberately a little stricter than the official spec — we reject
uppercase in the path component (the spec allows it via punycode for
internationalised domain names, but in practice no real image uses that).
The XOR check at the entry point ensures the user supplies exactly one
of `file` or `image_ref`, so we never have to disambiguate.
