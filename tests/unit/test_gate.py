"""Unit tests for the fixture verification gate.

The gate refuses eval runs whose fixture is unverified. It must fail on all
four conditions from docs/ChainAnalysisSpec.md §12.2:

    1. Manifest missing.
    2. Manifest hash does not match the fixture bytes on disk.
    3. Recorded status is not PASS.
    4. Verification is older than FIXTURE_VERIFICATION_MAX_AGE_DAYS.

The mutate-byte test is the important one — it exercises the property that
edit-then-run is not reachable regardless of what order the operator uses.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evals.gate import FixtureGateError, enforce_fixture_gate
from evals.verify_fixture import compute_fixture_hash, manifest_path_for


@pytest.fixture
def fixture_path(tmp_path: Path) -> Path:
    """A minimal fixture file — content is opaque to the gate."""
    path = tmp_path / "test_fixture.json"
    path.write_text(json.dumps({"profiles": []}))
    return path


def _write_manifest(
    fixture_path: Path,
    status: str = "PASS",
    verified_at: datetime | None = None,
    override_hash: str | None = None,
) -> None:
    """Write a manifest that would pass the gate unless a field is overridden."""
    if verified_at is None:
        verified_at = datetime.now(timezone.utc)
    manifest = {
        "fixture_path": str(fixture_path),
        "fixture_sha256": override_hash or compute_fixture_hash(fixture_path),
        "verified_at": verified_at.isoformat(),
        "status": status,
        "entries_checked": 1,
        "nvd_snapshot": {},
        "problems": [],
    }
    manifest_path_for(fixture_path).write_text(json.dumps(manifest, indent=2))


# --- Condition 1: manifest missing -----------------------------------------


def test_gate_refuses_when_manifest_missing(fixture_path: Path):
    with pytest.raises(FixtureGateError, match="never been checked against NVD"):
        enforce_fixture_gate(fixture_path)


def test_gate_refuses_when_fixture_missing(tmp_path: Path):
    with pytest.raises(FixtureGateError, match="not found"):
        enforce_fixture_gate(tmp_path / "does_not_exist.json")


# --- Condition 2: hash mismatch (the critical invariant) -------------------


def test_gate_refuses_when_fixture_bytes_change_after_verification(fixture_path: Path):
    """The verify-then-edit-then-run path must be unreachable.

    Verify the fixture, mutate one byte, then attempt to run. The gate must
    refuse — otherwise editing a labeled CVSS after verification would let an
    eval run against silently modified ground truth.
    """
    _write_manifest(fixture_path)
    # Manifest is now valid; a run would succeed.
    enforce_fixture_gate(fixture_path)  # baseline sanity check

    # Mutate one byte of the fixture.
    original_bytes = fixture_path.read_bytes()
    tampered = bytearray(original_bytes)
    tampered[-1] = tampered[-1] ^ 0x01  # flip one bit of the last byte
    fixture_path.write_bytes(bytes(tampered))

    with pytest.raises(FixtureGateError, match="has been modified since it was verified"):
        enforce_fixture_gate(fixture_path)


def test_gate_refuses_when_recorded_hash_is_wrong(fixture_path: Path):
    """Belt-and-braces variant: manifest hash outright doesn't match."""
    wrong_hash = hashlib.sha256(b"different content entirely").hexdigest()
    _write_manifest(fixture_path, override_hash=wrong_hash)

    with pytest.raises(FixtureGateError, match="has been modified"):
        enforce_fixture_gate(fixture_path)


# --- Condition 3: status not PASS ------------------------------------------


def test_gate_refuses_on_recorded_fail(fixture_path: Path):
    _write_manifest(fixture_path, status="FAIL")
    with pytest.raises(FixtureGateError, match="returned FAIL"):
        enforce_fixture_gate(fixture_path)


def test_gate_refuses_on_recorded_drift(fixture_path: Path):
    _write_manifest(fixture_path, status="DRIFT")
    with pytest.raises(FixtureGateError, match="returned DRIFT"):
        enforce_fixture_gate(fixture_path)


# --- Condition 4: verification stale ---------------------------------------


def test_gate_refuses_when_verification_is_older_than_max_age(fixture_path: Path, monkeypatch):
    monkeypatch.setenv("FIXTURE_VERIFICATION_MAX_AGE_DAYS", "7")
    _write_manifest(fixture_path, verified_at=datetime.now(timezone.utc) - timedelta(days=30))

    with pytest.raises(FixtureGateError, match="days old, exceeding"):
        enforce_fixture_gate(fixture_path)


def test_gate_accepts_verification_within_max_age(fixture_path: Path, monkeypatch):
    monkeypatch.setenv("FIXTURE_VERIFICATION_MAX_AGE_DAYS", "30")
    _write_manifest(fixture_path, verified_at=datetime.now(timezone.utc) - timedelta(days=5))
    manifest = enforce_fixture_gate(fixture_path)
    assert manifest["status"] == "PASS"


def test_gate_refuses_when_manifest_missing_timestamp(fixture_path: Path):
    manifest_path = manifest_path_for(fixture_path)
    manifest_path.write_text(json.dumps({
        "fixture_sha256": compute_fixture_hash(fixture_path),
        "status": "PASS",
        # verified_at omitted
    }))
    with pytest.raises(FixtureGateError, match="no verification timestamp"):
        enforce_fixture_gate(fixture_path)


# --- Corrupt manifest -------------------------------------------------------


def test_gate_refuses_corrupt_manifest(fixture_path: Path):
    manifest_path_for(fixture_path).write_text("{ not valid json")
    with pytest.raises(FixtureGateError, match="corrupt"):
        enforce_fixture_gate(fixture_path)
