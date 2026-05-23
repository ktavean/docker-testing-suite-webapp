"""
Tests for the docker-compose remediation engine
(services.compose_remediation.preview_fixes / apply_fixes).

Covers:
  - preview returns fix proposals with the documented shape
  - HIGH-tier apply mutates a bad compose file
  - HIGH-tier apply on a clean compose file is idempotent
  - Specific fixers do what they claim:
        privileged removal · host-namespace removal ·
        no-new-privileges injection · cap_add ALL → cap_drop ALL
"""
import pytest
from services.compose_remediation import preview_fixes, apply_fixes, FIXERS


BAD_COMPOSE = """\
services:
  api:
    image: my-org/api:latest
    privileged: true
    network_mode: host
    pid: host
    cap_add:
      - ALL
    user: root
    ports:
      - "8080:8080"
  database:
    image: postgres
    privileged: true
"""

CLEAN_COMPOSE = """\
services:
  api:
    image: my-org/api:1.0.0
    user: "10001:10001"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=64M,mode=1777
    deploy:
      resources:
        limits:
          memory: 512M
          cpus: '1.0'
"""


def test_preview_well_shaped():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    assert isinstance(proposals, list)
    assert len(proposals) > 0
    for p in proposals:
        assert "fix_id" in p and "rule" in p and "diff" in p
        assert p["confidence"] in ("HIGH", "MEDIUM", "LOW")


def test_apply_high_tier_mutates():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    high_ids  = [p["fix_id"] for p in proposals if p["confidence"] == "HIGH"]
    assert high_ids, "Bad compose should have HIGH proposals"
    patched, applied = apply_fixes(BAD_COMPOSE, high_ids)
    assert patched != BAD_COMPOSE
    assert len(applied) > 0


def test_high_tier_removes_privileged():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    high_ids  = [p["fix_id"] for p in proposals if p["confidence"] == "HIGH"]
    patched, _ = apply_fixes(BAD_COMPOSE, high_ids)
    assert "privileged: true" not in patched


def test_high_tier_removes_host_ns():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    high_ids  = [p["fix_id"] for p in proposals if p["confidence"] == "HIGH"]
    patched, _ = apply_fixes(BAD_COMPOSE, high_ids)
    assert "network_mode: host" not in patched
    assert "pid: host"          not in patched


def test_high_tier_injects_no_new_privileges():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    high_ids  = [p["fix_id"] for p in proposals if p["confidence"] == "HIGH"]
    patched, _ = apply_fixes(BAD_COMPOSE, high_ids)
    assert "no-new-privileges:true" in patched


def test_high_tier_replaces_cap_add_all():
    proposals = preview_fixes(BAD_COMPOSE, "docker-compose.yml")
    high_ids  = [p["fix_id"] for p in proposals if p["confidence"] == "HIGH"]
    patched, _ = apply_fixes(BAD_COMPOSE, high_ids)
    # cap_add: ALL is gone, cap_drop: ALL was added in its place.
    assert "cap_add" not in patched
    assert "cap_drop" in patched


def test_clean_compose_no_high_proposals():
    proposals = preview_fixes(CLEAN_COMPOSE, "docker-compose.yml")
    high = [p for p in proposals if p["confidence"] == "HIGH"]
    assert high == []


def test_fixers_registry_contract():
    assert len(FIXERS) >= 7   # 4 HIGH + 2 MEDIUM + 1 LOW per spec
    for f in FIXERS:
        assert "id" in f and "rule" in f and "confidence" in f
        assert callable(f["fn"])
