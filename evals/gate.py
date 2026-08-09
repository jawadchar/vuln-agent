"""Hard gate blocking eval runs against unverified fixtures.

Every eval runner must call `enforce_fixture_gate` before loading a fixture. The
gate refuses when the answer key cannot be trusted, which prevents the failure
mode where an eval produces a clean-looking score computed against wrong labels.

Four conditions are checked, in order:

    1. A verification manifest exists for the fixture.
    2. The manifest's recorded hash matches the fixture on disk right now.
    3. The recorded status is PASS (not FAIL, not DRIFT).
    4. Verification is no older than FIXTURE_VERIFICATION_MAX_AGE_DAYS.

Condition 2 is the important one. Because the manifest binds to a sha256 of the
fixture bytes, any edit invalidates verification automatically. Verify, edit,
then run is not reachable.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evals.verify_fixture import compute_fixture_hash, manifest_path_for

logger = logging.getLogger(__name__)

DEFAULT_MAX_AGE_DAYS = 30


class FixtureGateError(RuntimeError):
    """Raised when a fixture is not verified and an eval attempted to run."""


def _max_age_days() -> int:
    """Read the configured verification max age."""
    raw = os.getenv("FIXTURE_VERIFICATION_MAX_AGE_DAYS")
    if raw is None:
        return DEFAULT_MAX_AGE_DAYS
    try:
        return int(raw)
    except ValueError:
        logger.warning(
            "FIXTURE_VERIFICATION_MAX_AGE_DAYS is not an integer; using default",
            extra={"value": raw},
        )
        return DEFAULT_MAX_AGE_DAYS


def enforce_fixture_gate(fixture_path: Path) -> dict:
    """Block execution unless the fixture holds a current, passing verification.

    Args:
        fixture_path: Path to the fixture the eval intends to load.

    Returns:
        The parsed manifest, for callers that want to record which verification
        an eval run was executed under.

    Raises:
        FixtureGateError: On any gate condition failure. The message states the
            specific condition and the command that resolves it.
    """
    if not fixture_path.exists():
        raise FixtureGateError(f"Fixture not found: {fixture_path}")

    manifest_path = manifest_path_for(fixture_path)

    if not manifest_path.exists():
        raise FixtureGateError(
            f"No verification manifest for {fixture_path.name}. The fixture has "
            f"never been checked against NVD and cannot be trusted as ground "
            f"truth.\n"
            f"Run: python -m evals.verify_fixture --fixture {fixture_path}"
        )

    try:
        manifest = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as exc:
        raise FixtureGateError(
            f"Verification manifest is corrupt: {manifest_path}\n"
            f"Run: python -m evals.verify_fixture --fixture {fixture_path}"
        ) from exc

    current_hash = compute_fixture_hash(fixture_path)
    recorded_hash = manifest.get("fixture_sha256")

    if current_hash != recorded_hash:
        raise FixtureGateError(
            f"{fixture_path.name} has been modified since it was verified.\n"
            f"  verified: {recorded_hash}\n"
            f"  current:  {current_hash}\n"
            f"Edited entries have not been checked against NVD.\n"
            f"Run: python -m evals.verify_fixture --fixture {fixture_path}"
        )

    status = manifest.get("status")
    if status != "PASS":
        problems = manifest.get("problems", [])
        detail = "\n".join(
            f"  [{p.get('status')}] {p.get('profile_id')} {p.get('cve_id')}: "
            + "; ".join(p.get("messages", []))
            for p in problems[:5]
        )
        suffix = (
            f"\n  ... and {len(problems) - 5} more" if len(problems) > 5 else ""
        )
        hint = (
            "Review the revisions, then re-run with --rebaseline."
            if status == "DRIFT"
            else "Correct the fixture entries, then re-verify."
        )
        raise FixtureGateError(
            f"Last verification of {fixture_path.name} returned {status}.\n"
            f"{detail}{suffix}\n{hint}"
        )

    verified_at_raw = manifest.get("verified_at")
    if not verified_at_raw:
        raise FixtureGateError(
            f"Manifest for {fixture_path.name} has no verification timestamp.\n"
            f"Run: python -m evals.verify_fixture --fixture {fixture_path}"
        )

    verified_at = datetime.fromisoformat(verified_at_raw)
    if verified_at.tzinfo is None:
        verified_at = verified_at.replace(tzinfo=timezone.utc)

    age = datetime.now(timezone.utc) - verified_at
    max_age = timedelta(days=_max_age_days())

    if age > max_age:
        raise FixtureGateError(
            f"Verification of {fixture_path.name} is {age.days} days old, "
            f"exceeding the {max_age.days} day maximum. NVD revises scores after "
            f"publication, so the answer key may have drifted.\n"
            f"Run: python -m evals.verify_fixture --fixture {fixture_path}"
        )

    logger.info(
        "Fixture gate passed",
        extra={
            "fixture": fixture_path.name,
            "verified_at": verified_at_raw,
            "age_days": age.days,
        },
    )
    return manifest
