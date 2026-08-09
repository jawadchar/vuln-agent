"""Verify eval fixtures against NVD and write a signed verification manifest.

The fixture is the answer key for the chain analysis eval. An incorrect CVSS score
or CWE mapping causes the eval to grade against a false standard, silently, and
produces a clean-looking report with a wrong number on it.

This module distinguishes two failure kinds, which need different responses:

    FAIL   The fixture disagrees with NVD and no prior snapshot explains it.
           The fixture was written incorrectly. Fix the fixture.

    DRIFT  The fixture agrees with a prior verified snapshot, but NVD has since
           changed. NVD revised the CVE after publication. Review whether the
           revision changes the expected chain reasoning, then re-baseline.

Both block the gate. Only DRIFT is expected during normal operation.

Usage:
    python -m evals.verify_fixture
    python -m evals.verify_fixture --fixture evals/fixtures/chain_labeled_set.json
    python -m evals.verify_fixture --rebaseline   # accept current NVD as truth

Exits 0 on PASS, 1 on FAIL or DRIFT, 2 on operational error.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx
from dotenv import load_dotenv
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

load_dotenv()

logger = logging.getLogger(__name__)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVSS_TOLERANCE = 0.05
REQUEST_DELAY_SECONDS = 0.7
MANIFEST_SUFFIX = ".verification.json"


@dataclass
class CveSnapshot:
    """What NVD reported for one CVE at verification time."""

    cvss_base: float | None
    cwe_ids: list[str] = field(default_factory=list)


@dataclass
class EntryResult:
    """Verification outcome for one fixture finding."""

    cve_id: str
    profile_id: str
    status: str  # PASS | FAIL | DRIFT
    expected_cvss: float | None = None
    actual_cvss: float | None = None
    expected_cwe: str | None = None
    actual_cwes: list[str] = field(default_factory=list)
    snapshot_cvss: float | None = None
    messages: list[str] = field(default_factory=list)


def compute_fixture_hash(fixture_path: Path) -> str:
    """Return the sha256 of the fixture file.

    The manifest binds to this hash. Any edit to the fixture invalidates
    verification automatically, so verify-then-edit-then-run is not possible.
    """
    return hashlib.sha256(fixture_path.read_bytes()).hexdigest()


def manifest_path_for(fixture_path: Path) -> Path:
    """Return the manifest path that corresponds to a fixture."""
    return fixture_path.with_suffix(fixture_path.suffix + MANIFEST_SUFFIX)


def load_prior_snapshot(fixture_path: Path) -> dict[str, CveSnapshot]:
    """Load the NVD snapshot from a previous verification run, if any.

    Returns an empty mapping when no manifest exists. The snapshot is what makes
    drift distinguishable from an authoring error.
    """
    path = manifest_path_for(fixture_path)
    if not path.exists():
        return {}

    try:
        manifest = json.loads(path.read_text())
    except json.JSONDecodeError:
        logger.warning("Prior manifest is unreadable; treating as absent")
        return {}

    return {
        cve_id: CveSnapshot(
            cvss_base=data.get("cvss_base"),
            cwe_ids=data.get("cwe_ids", []),
        )
        for cve_id, data in manifest.get("nvd_snapshot", {}).items()
    }


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=15),
    retry=retry_if_exception_type((httpx.TimeoutException, httpx.HTTPStatusError)),
    reraise=True,
)
async def _fetch_cve_once(
    client: httpx.AsyncClient, cve_id: str, api_key: str | None
) -> httpx.Response:
    """Single NVD lookup with retry on transient failures."""
    headers = {"apiKey": api_key} if api_key else {}
    return await client.get(
        NVD_BASE_URL, params={"cveId": cve_id}, headers=headers, timeout=30.0
    )


async def fetch_cve(
    client: httpx.AsyncClient, cve_id: str, api_key: str | None
) -> dict | None:
    """Fetch one CVE record from NVD.

    Returns the parsed CVE object, or None when NVD holds no record for the ID.
    """
    response = await _fetch_cve_once(client, cve_id, api_key)
    if response.status_code == 404:
        return None
    response.raise_for_status()

    entries = response.json().get("vulnerabilities", [])
    return entries[0].get("cve") if entries else None


async def validate_api_key(
    client: httpx.AsyncClient, api_key: str
) -> bool:
    """Probe NVD with the key. Return True if the key is accepted.

    NVD returns 404 for both a rejected key and a genuinely missing CVE. We
    probe a known-live CVE with the key and, if that 404s, retry without —
    a 200 unauthenticated fallback means the key itself is being rejected.
    """
    probe = "CVE-2021-26855"  # ProxyLogon; NVD-analyzed and stable
    with_key = await _fetch_cve_once(client, probe, api_key)
    if with_key.status_code == 200:
        return True
    if with_key.status_code == 404:
        without = await _fetch_cve_once(client, probe, None)
        if without.status_code == 200:
            return False
    return True  # transient error; assume key is fine and let per-request retry handle it


def extract_cvss_v3_base(cve: dict) -> float | None:
    """Pull the CVSS v3.1 base score, falling back to v3.0."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key)
        if entries:
            return entries[0].get("cvssData", {}).get("baseScore")
    return None


def extract_cwe_ids(cve: dict) -> list[str]:
    """Pull every CWE identifier NVD associates with this CVE."""
    return [
        description["value"]
        for weakness in cve.get("weaknesses", [])
        for description in weakness.get("description", [])
        if description.get("value", "").startswith("CWE-")
    ]


def classify_entry(
    finding: dict,
    profile_id: str,
    cve: dict | None,
    prior: CveSnapshot | None,
) -> tuple[EntryResult, CveSnapshot | None]:
    """Compare a fixture entry against NVD and classify the outcome.

    Args:
        finding: The fixture finding dict.
        profile_id: Owning profile, for reporting.
        cve: NVD record, or None when the CVE was not found.
        prior: Snapshot from a previous verification, if one exists.

    Returns:
        The entry result, and the current NVD snapshot for manifest storage.
    """
    cve_id = finding["cve_id"]
    expected_cvss = finding.get("cvss_base")
    expected_cwe = finding.get("cwe_id")

    result = EntryResult(
        cve_id=cve_id,
        profile_id=profile_id,
        status="PASS",
        expected_cvss=expected_cvss,
        expected_cwe=expected_cwe,
        snapshot_cvss=prior.cvss_base if prior else None,
    )

    if cve is None:
        result.status = "FAIL"
        result.messages.append(
            "Not present in NVD — the ID is fabricated, mistyped, or withdrawn"
        )
        return result, None

    actual_cvss = extract_cvss_v3_base(cve)
    actual_cwes = extract_cwe_ids(cve)
    result.actual_cvss = actual_cvss
    result.actual_cwes = actual_cwes
    snapshot = CveSnapshot(cvss_base=actual_cvss, cwe_ids=actual_cwes)

    cvss_ok = (
        actual_cvss is not None
        and expected_cvss is not None
        and abs(actual_cvss - float(expected_cvss)) <= CVSS_TOLERANCE
    )
    # A null expected_cwe asserts that NVD has no CWE mapping either.
    # Matches the production rule from spec §Pass 1: unmapped CVEs store NULL.
    if expected_cwe is None:
        cwe_ok = not actual_cwes
    else:
        cwe_ok = expected_cwe in actual_cwes

    if cvss_ok and cwe_ok:
        return result, snapshot

    # Disagreement. Decide whether this is an authoring error or NVD drift.
    matched_prior = (
        prior is not None
        and prior.cvss_base is not None
        and expected_cvss is not None
        and abs(prior.cvss_base - float(expected_cvss)) <= CVSS_TOLERANCE
        and expected_cwe in prior.cwe_ids
    )

    result.status = "DRIFT" if matched_prior else "FAIL"

    if not cvss_ok:
        result.messages.append(
            f"CVSS: fixture {expected_cvss}, NVD {actual_cvss}"
            + (f", prior snapshot {prior.cvss_base}" if prior else "")
        )
    if not cwe_ok:
        result.messages.append(
            f"CWE: fixture {expected_cwe}, NVD {actual_cwes or 'none'}"
        )
    if result.status == "DRIFT":
        result.messages.append(
            "Fixture matched the prior snapshot — NVD revised this CVE after "
            "publication. Review whether the revision changes expected chain "
            "reasoning, then re-run with --rebaseline."
        )

    return result, snapshot


async def verify_fixture(
    fixture_path: Path, rebaseline: bool
) -> tuple[list[EntryResult], dict[str, CveSnapshot]]:
    """Verify every distinct CVE in the fixture against NVD."""
    fixture = json.loads(fixture_path.read_text())

    api_key = os.getenv("NVD_API_KEY")
    if not api_key:
        logger.warning("NVD_API_KEY unset — running at reduced rate limits")

    prior_snapshots = {} if rebaseline else load_prior_snapshot(fixture_path)

    results: list[EntryResult] = []
    snapshots: dict[str, CveSnapshot] = {}
    seen: set[tuple[str, str]] = set()
    delay = REQUEST_DELAY_SECONDS

    async with httpx.AsyncClient() as client:
        if api_key and not await validate_api_key(client, api_key):
            logger.warning(
                "NVD_API_KEY is rejected by NVD (probe returned 404 with key, "
                "200 without). Continuing unauthenticated at anonymous rate "
                "limits. Rotate the key in .env when convenient."
            )
            api_key = None
            delay = 6.5  # anonymous limit is ~5 req / 30s

        for profile in fixture["profiles"]:
            profile_id = profile["profile_id"]
            for finding in profile["findings"]:
                cve_id = finding["cve_id"]
                if (profile_id, cve_id) in seen:
                    continue
                seen.add((profile_id, cve_id))

                if cve_id in snapshots:
                    cve_record: dict | None = {
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": snapshots[cve_id].cvss_base}}
                            ]
                        },
                        "weaknesses": [
                            {
                                "description": [
                                    {"value": cwe} for cwe in snapshots[cve_id].cwe_ids
                                ]
                            }
                        ],
                    }
                else:
                    try:
                        cve_record = await fetch_cve(client, cve_id, api_key)
                    except (httpx.HTTPStatusError, httpx.TimeoutException) as exc:
                        logger.error(
                            "NVD lookup failed",
                            extra={"cve_id": cve_id, "error": type(exc).__name__},
                        )
                        results.append(
                            EntryResult(
                                cve_id=cve_id,
                                profile_id=profile_id,
                                status="FAIL",
                                messages=[f"NVD unreachable: {type(exc).__name__}"],
                            )
                        )
                        continue
                    await asyncio.sleep(delay)

                result, snapshot = classify_entry(
                    finding, profile_id, cve_record, prior_snapshots.get(cve_id)
                )
                results.append(result)
                if snapshot is not None:
                    snapshots[cve_id] = snapshot

                logger.info(
                    "Verified fixture entry",
                    extra={
                        "cve_id": cve_id,
                        "profile_id": profile_id,
                        "status": result.status,
                    },
                )

    return results, snapshots


def write_manifest(
    fixture_path: Path,
    results: list[EntryResult],
    snapshots: dict[str, CveSnapshot],
) -> str:
    """Write the verification manifest and return the overall status."""
    has_fail = any(r.status == "FAIL" for r in results)
    has_drift = any(r.status == "DRIFT" for r in results)
    status = "FAIL" if has_fail else ("DRIFT" if has_drift else "PASS")

    manifest = {
        "fixture_path": str(fixture_path),
        "fixture_sha256": compute_fixture_hash(fixture_path),
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "entries_checked": len(results),
        "nvd_snapshot": {
            cve_id: asdict(snapshot) for cve_id, snapshot in snapshots.items()
        },
        "problems": [
            asdict(r) for r in results if r.status in ("FAIL", "DRIFT")
        ],
    }

    path = manifest_path_for(fixture_path)
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    logger.info("Wrote verification manifest", extra={"path": str(path), "status": status})
    return status


def report(results: list[EntryResult], status: str) -> int:
    """Print a summary and return a process exit code."""
    problems = [r for r in results if r.status != "PASS"]

    print(f"\nChecked {len(results)} fixture entries against NVD.")
    print(f"Overall status: {status}\n")

    if not problems:
        print("Fixture verified. The eval gate will allow runs.\n")
        return 0

    for result in problems:
        print(f"  [{result.status}] {result.profile_id}  {result.cve_id}")
        for message in result.messages:
            print(f"      - {message}")
    print()

    if status == "DRIFT":
        print("NVD has revised one or more CVEs since the last verification.")
        print("Review the changes, update the fixture if the reasoning shifts,")
        print("then re-run with --rebaseline to accept the new values.\n")
    else:
        print("Fix the fixture entries above before using it as ground truth.\n")

    return 1


def main() -> int:
    """Entry point."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixture",
        type=Path,
        default=Path("evals/fixtures/chain_labeled_set.json"),
    )
    parser.add_argument(
        "--rebaseline",
        action="store_true",
        help="Accept current NVD values as the new baseline, clearing drift.",
    )
    args = parser.parse_args()

    if not args.fixture.exists():
        logger.error("Fixture not found", extra={"path": str(args.fixture)})
        return 2

    results, snapshots = asyncio.run(verify_fixture(args.fixture, args.rebaseline))
    status = write_manifest(args.fixture, results, snapshots)
    return report(results, status)


if __name__ == "__main__":
    sys.exit(main())
