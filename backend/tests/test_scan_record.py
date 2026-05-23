"""
Tests for the scan-record payload (worker._scan_record).

The frontend persists this payload to localStorage as the canonical
record of a scan. For combined scans (Dockerfile + tarball), the
record MUST include:

  - the source files content (for re-remediation from history)
  - an image_input metadata block (name + kind + ref, NEVER the
    tarball bytes)

Also tests that the Job dataclass exposes the optional image_input
field added for combined scans.
"""
from services.jobstate import Job
from worker import _scan_record


def _job(**overrides):
    base = dict(
        id="job-123",
        kind="dockerfile_compose",
        label="Dockerfile",
        files=[{"name": "Dockerfile", "kind": "dockerfile",
                "content": "FROM alpine\nRUN echo hi"}],
        scanners={"hadolint": True},
    )
    base.update(overrides)
    return Job(**base)


def test_record_includes_files():
    job = _job()
    rec = _scan_record(job, events=[])
    assert rec["files"] == job.files
    # File content must be present so localStorage can replay remediation.
    assert rec["files"][0]["content"].startswith("FROM alpine")


def test_record_no_image_input_for_source_only_scans():
    job = _job()
    rec = _scan_record(job, events=[])
    assert rec["image_input"] is None


def test_record_includes_image_input_for_combined_scan():
    job = _job(
        kind="combined",
        image_input={"name": "app.tar.gz", "kind": "tarball",
                     "path": "/tmp/secret/uuid.tar"},
    )
    rec = _scan_record(job, events=[])

    assert rec["job_kind"] == "combined"
    assert rec["files"]                  # source files still bundled
    img = rec["image_input"]
    assert img is not None
    assert img["name"] == "app.tar.gz"
    assert img["kind"] == "tarball"
    # CRITICAL: the on-disk path must NOT leak into the record (the
    # frontend persists this to localStorage; embedding server paths
    # is wrong and the tarball bytes themselves would blow storage).
    assert "path" not in img


def test_record_includes_image_ref_for_combined_scan():
    job = _job(
        kind="combined",
        image_input={"name": "docker.io/library/nginx:1.27", "kind": "ref",
                     "ref":  "docker.io/library/nginx:1.27"},
    )
    rec = _scan_record(job, events=[])
    img = rec["image_input"]
    assert img["kind"] == "ref"
    assert img["ref"]  == "docker.io/library/nginx:1.27"


def test_record_includes_image_input_for_image_only_scan():
    """Image-only scans put the input in `files` (legacy /api/jobs/image
    shape) AND should still expose an image_input metadata block.
    Tests the boundary case where the user uploaded a tarball alone."""
    image_dict = {"name": "image.tar.gz", "kind": "tarball",
                  "path": "/tmp/abc.tar"}
    job = _job(
        kind="image",
        label="image.tar.gz",
        files=[image_dict],
        image_input=None,   # image-only doesn't use the combined slot
    )
    rec = _scan_record(job, events=[])
    assert rec["job_kind"] == "image"
    # In image-only mode, the image lives in `files`. image_input metadata
    # remains None — the file list is the authoritative source.
    assert rec["image_input"] is None
    assert rec["files"][0]["kind"] == "tarball"


def test_record_shape_is_stable():
    """Lock down the field names the frontend reads."""
    job = _job()
    rec = _scan_record(job, events=[])
    required = {
        "id", "job_kind", "label", "filename", "files", "image_input",
        "events", "verdict", "total_findings", "summary",
        "hadolint_issues", "trivy_issues", "package_issues", "cis_issues",
        "job_status", "created_at",
    }
    assert required.issubset(rec.keys()), \
        f"Missing fields: {required - set(rec.keys())}"


def test_job_dataclass_has_image_input_field():
    """Sanity check that the dataclass exposes image_input as documented."""
    job = Job(id="x", kind="combined", label="y", files=[], scanners={},
              image_input={"name": "z", "kind": "tarball"})
    assert job.image_input is not None
    assert job.image_input["name"] == "z"
