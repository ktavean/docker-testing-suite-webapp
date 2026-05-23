"""
Tests for the /remediate router dispatch.

The router accepts mixed inputs (dockerfile + compose + non-remediable
kinds) and must:
  - send dockerfiles through the dockerfile engine
  - send compose YAMLs through the compose engine
  - put image-mode / unknown inputs in `skipped`
  - return a `fixed_dockerfile` legacy key alongside `fixed_content`
"""
from routers.remediate import (
    _engine, _partition, _skipped_payload,
    ScanFile,
)


DOCKERFILE = "FROM alpine:3.20\nUSER root\nCMD [\"sh\"]\n"
COMPOSE    = "services:\n  api:\n    image: nginx\n    privileged: true\n"


def test_engine_for_dockerfile():
    fns = _engine("dockerfile")
    assert fns is not None
    preview, apply, all_ids = fns
    assert callable(preview) and callable(apply)
    assert isinstance(all_ids, list) and len(all_ids) > 0


def test_engine_for_compose():
    fns = _engine("compose")
    assert fns is not None
    preview, apply, all_ids = fns
    assert callable(preview) and callable(apply)
    assert isinstance(all_ids, list) and len(all_ids) > 0


def test_engine_for_image_or_unknown_returns_none():
    assert _engine("image") is None
    assert _engine("tarball") is None
    assert _engine("garbage") is None


def test_partition_splits_correctly():
    files = [
        ScanFile(name="Dockerfile",        kind="dockerfile", content=DOCKERFILE),
        ScanFile(name="docker-compose.yml", kind="compose",    content=COMPOSE),
        ScanFile(name="image.tar.gz",       kind="image",      content=None),     # image-mode upload
        ScanFile(name="weird.txt",          kind="unknown",    content="..."),
    ]
    remediable, skipped = _partition(files)
    assert {f.name for f in remediable} == {"Dockerfile", "docker-compose.yml"}
    assert {f.name for f in skipped}    == {"image.tar.gz", "weird.txt"}


def test_skipped_payload_reasons():
    sk = [
        ScanFile(name="image.tar.gz", kind="image", content=None),
        ScanFile(name="weird.txt",    kind="unknown", content="..."),
    ]
    payload = _skipped_payload(sk, with_reason=True)
    by_name = {p["file"]: p for p in payload}
    assert "image-mode" in by_name["image.tar.gz"]["reason"]
    assert "not supported" in by_name["weird.txt"]["reason"]
