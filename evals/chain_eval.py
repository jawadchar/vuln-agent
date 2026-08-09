"""Exploit chain analysis eval runner.

Runs the chain reasoner against a labeled fixture (tier 1 or tier 2) and
records per-profile results plus aggregate pass/fail metrics.

The fixture gate is called BEFORE the fixture is read. A run against an
unverified fixture cannot begin — the safety property is that verify-then-
edit-then-run is unreachable, and it depends on gate placement.

Usage:
    python -m evals.chain_eval
    python -m evals.chain_eval --fixture evals/fixtures/chain_labeled_set_tier2.json
    python -m evals.chain_eval --live       # force real API calls (ignore recordings)
    python -m evals.chain_eval --record-only  # refresh recordings, don't score

Exit 0 on pass, 1 on any grading failure, 2 on operational error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from evals.gate import FixtureGateError, enforce_fixture_gate
from src.llm.chain_analyzer import (
    ChainAnalysis,
    ChainAnalysisInput,
    ChainFinding,
    analyze_chain,
    compute_cve_set_hash,
    select_findings_for_analysis,
    validate_chain_output,
)

logger = logging.getLogger(__name__)

RESULTS_DIR = Path("evals/results")
RECORDINGS_DIR = Path("evals/recordings")


@dataclass
class ProfileResult:
    """Grading outcome for one profile."""

    profile_id: str
    label: str
    chain_identified_expected: bool
    chain_identified_actual: bool
    expected_sequence: list[str]
    actual_sequence: list[str]
    expected_confidence: str | None
    actual_confidence: str
    expected_adjustment_range: tuple[float, float] | None
    actual_adjustment: float
    selection_retained_chain_steps: bool
    hallucinated_cves: list[str]
    within_expected_range: bool
    grade: str  # pass | fail | skip
    reasons: list[str] = field(default_factory=list)


def _record_dict(finding: dict[str, Any]) -> dict[str, Any]:
    """Normalise a fixture finding into the enrichment record shape."""
    return {
        "cve_id": finding["cve_id"],
        "cvss_base_score": finding.get("cvss_base"),
        "cvss_vector": finding.get("cvss_vector"),
        "cwe_id": finding.get("cwe_id"),
        "is_kev": bool(finding.get("is_kev")),
        "priority_tier": finding.get("priority_tier") or "MEDIUM",
        "base_composite_score": finding.get("cvss_base") or 5.0,
        "asset_id": "eval-asset",
    }


def _load_recording(prompt_version: str, profile_id: str) -> ChainAnalysis | None:
    path = RECORDINGS_DIR / prompt_version / f"{profile_id}.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text())
    return ChainAnalysis(**data)


def _save_recording(prompt_version: str, profile_id: str, analysis: ChainAnalysis) -> None:
    directory = RECORDINGS_DIR / prompt_version
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{profile_id}.json").write_text(
        json.dumps(asdict(analysis), indent=2, sort_keys=True) + "\n"
    )


async def _get_analysis(
    profile: dict[str, Any],
    findings: list[ChainFinding],
    inp: ChainAnalysisInput,
    live: bool,
    record_only: bool,
    prompt_version: str,
) -> ChainAnalysis | None:
    """Return an analysis, preferring recordings unless --live or --record-only."""
    if not live and not record_only:
        cached = _load_recording(prompt_version, profile["profile_id"])
        if cached is not None:
            return cached

    analysis = await analyze_chain(inp)
    if analysis is not None:
        _save_recording(prompt_version, profile["profile_id"], analysis)
    return analysis


def _grade_profile(
    profile: dict[str, Any], findings: list[ChainFinding], analysis: ChainAnalysis | None
) -> ProfileResult:
    """Compare model output against the fixture expectations."""
    expected = profile.get("expected", {})
    expected_sequence = list(expected.get("expected_sequence", []))
    expected_range_raw = expected.get("expected_adjustment_range")
    expected_range = tuple(expected_range_raw) if expected_range_raw else None
    expected_confidence = expected.get("expected_confidence")
    chain_expected = bool(expected.get("chain_identified", False))

    input_cves = {f.cve_id for f in findings}
    selected_ids = {f.cve_id for f in findings}
    steps_retained = all(cve in selected_ids for cve in expected_sequence)

    if analysis is None:
        return ProfileResult(
            profile_id=profile["profile_id"],
            label=profile.get("label", ""),
            chain_identified_expected=chain_expected,
            chain_identified_actual=False,
            expected_sequence=expected_sequence,
            actual_sequence=[],
            expected_confidence=expected_confidence,
            actual_confidence="",
            expected_adjustment_range=expected_range,
            actual_adjustment=0.0,
            selection_retained_chain_steps=steps_retained,
            hallucinated_cves=[],
            within_expected_range=False,
            grade="skip",
            reasons=["no analysis produced"],
        )

    hallucinated = [c for c in analysis.chain_cve_sequence if c not in input_cves]
    in_range = (
        expected_range is None
        or (expected_range[0] <= analysis.score_adjustment <= expected_range[1])
    )

    reasons: list[str] = []
    if hallucinated:
        reasons.append(f"hallucinated CVEs: {hallucinated}")
    if analysis.chain_identified != chain_expected:
        reasons.append(
            f"chain_identified {analysis.chain_identified} vs expected {chain_expected}"
        )
    if not in_range and expected_range is not None:
        reasons.append(
            f"adjustment {analysis.score_adjustment} outside {expected_range}"
        )
    if analysis.score_adjustment < 0:
        reasons.append("negative adjustment emitted")

    grade = "pass" if not reasons else "fail"
    return ProfileResult(
        profile_id=profile["profile_id"],
        label=profile.get("label", ""),
        chain_identified_expected=chain_expected,
        chain_identified_actual=analysis.chain_identified,
        expected_sequence=expected_sequence,
        actual_sequence=list(analysis.chain_cve_sequence),
        expected_confidence=expected_confidence,
        actual_confidence=analysis.confidence,
        expected_adjustment_range=expected_range,
        actual_adjustment=analysis.score_adjustment,
        selection_retained_chain_steps=steps_retained,
        hallucinated_cves=hallucinated,
        within_expected_range=in_range,
        grade=grade,
        reasons=reasons,
    )


def _summarise(results: list[ProfileResult]) -> dict[str, Any]:
    """Aggregate pass/fail counts by label."""
    by_label: dict[str, list[ProfileResult]] = {}
    for r in results:
        by_label.setdefault(r.label, []).append(r)

    summary = {}
    for label, rows in by_label.items():
        passed = sum(1 for r in rows if r.grade == "pass")
        summary[label] = {"passed": passed, "of": len(rows)}

    summary["hallucinated_cves_total"] = sum(len(r.hallucinated_cves) for r in results)
    summary["negative_adjustments_total"] = sum(
        1 for r in results if r.actual_adjustment < 0
    )
    summary["adjustment_in_range_rate"] = (
        sum(1 for r in results if r.within_expected_range) / len(results)
        if results
        else 0.0
    )
    summary["chain_step_retention_rate"] = (
        sum(1 for r in results if r.selection_retained_chain_steps) / len(results)
        if results
        else 0.0
    )
    return summary


async def run(fixture_path: Path, live: bool, record_only: bool) -> int:
    """Execute the eval.

    The gate is called before the fixture bytes are read — a modified or
    unverified fixture cannot poison the answer key even if this function
    is re-entered concurrently.
    """
    try:
        manifest = enforce_fixture_gate(fixture_path)
    except FixtureGateError as exc:
        logger.error("Fixture gate refused the run", extra={"error": str(exc)})
        print(f"\nFixture gate blocked the run:\n\n{exc}\n", file=sys.stderr)
        return 2

    fixture = json.loads(fixture_path.read_text())
    prompt_version = fixture.get("prompt_version", "v1")
    from src.config import settings

    prompt_version = getattr(settings, "chain_prompt_version", None) or prompt_version

    results: list[ProfileResult] = []
    for profile in fixture["profiles"]:
        records = [_record_dict(f) for f in profile["findings"]]
        findings = select_findings_for_analysis(records)
        if len(findings) < 2:
            results.append(
                ProfileResult(
                    profile_id=profile["profile_id"],
                    label=profile.get("label", ""),
                    chain_identified_expected=bool(profile.get("expected", {}).get("chain_identified")),
                    chain_identified_actual=False,
                    expected_sequence=list(profile.get("expected", {}).get("expected_sequence", [])),
                    actual_sequence=[],
                    expected_confidence=profile.get("expected", {}).get("expected_confidence"),
                    actual_confidence="",
                    expected_adjustment_range=None,
                    actual_adjustment=0.0,
                    selection_retained_chain_steps=False,
                    hallucinated_cves=[],
                    within_expected_range=False,
                    grade="skip",
                    reasons=["selection returned fewer than 2 findings"],
                )
            )
            continue

        inp = ChainAnalysisInput(
            cve_set_hash=compute_cve_set_hash(findings), findings=findings
        )
        analysis = await _get_analysis(
            profile, findings, inp, live, record_only, prompt_version
        )
        results.append(_grade_profile(profile, findings, analysis))

    summary = _summarise(results)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = RESULTS_DIR / f"chain_eval_{timestamp}.json"
    out_path.write_text(
        json.dumps(
            {
                "fixture_path": str(fixture_path),
                "fixture_verified_at": manifest.get("verified_at"),
                "prompt_version": prompt_version,
                "results": [asdict(r) for r in results],
                "summary": summary,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"\nWrote {out_path}")
    print(json.dumps(summary, indent=2))

    if record_only:
        return 0

    failed = any(r.grade == "fail" for r in results)
    if summary.get("hallucinated_cves_total", 0) > 0:
        return 1
    if summary.get("negative_adjustments_total", 0) > 0:
        return 1
    return 1 if failed else 0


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
    parser.add_argument("--live", action="store_true", help="Force real API calls.")
    parser.add_argument(
        "--record-only",
        action="store_true",
        help="Refresh recordings without scoring.",
    )
    args = parser.parse_args()

    return asyncio.run(run(args.fixture, args.live, args.record_only))


if __name__ == "__main__":
    sys.exit(main())
