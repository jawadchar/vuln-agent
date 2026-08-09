"""Unit tests for the exploit chain analysis layer.

Covers the acceptance criteria from docs/ChainAnalysisSpec.md §14:
  * select_findings_for_analysis — CWE diversity, KEV always included, cap
  * compute_cve_set_hash — stable across ordering and across assets
  * should_analyze_asset — 2-finding boundary
  * validate_chain_output — every §6 rule independently
  * negative adjustment clamped and logged at ERROR
  * hallucinated CVE rejects entire analysis
  * apply_chain_adjustment touches only findings in the sequence
  * base_composite_score verified immutable after the chain layer runs
"""

from __future__ import annotations

import logging

import pytest

from src.llm.chain_analyzer import (
    ChainAnalysis,
    ChainFinding,
    apply_chain_adjustment,
    compute_cve_set_hash,
    render_chain_prompt,
    select_findings_for_analysis,
    should_analyze_asset,
    validate_chain_output,
)


# --- Fixtures ---------------------------------------------------------------


def _record(
    cve: str,
    cvss: float = 7.0,
    cwe: str | None = "CWE-79",
    kev: bool = False,
    priority: str = "MEDIUM",
    base: float | None = 5.0,
) -> dict:
    return {
        "cve_id": cve,
        "cvss_base_score": cvss,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_id": cwe,
        "is_kev": kev,
        "priority_tier": priority,
        "base_composite_score": base,
        "asset_id": "asset-1",
    }


# --- should_analyze_asset ---------------------------------------------------


def test_should_analyze_two_medium_findings():
    assert should_analyze_asset([_record("CVE-1"), _record("CVE-2")]) is True


def test_should_not_analyze_single_finding():
    assert should_analyze_asset([_record("CVE-1")]) is False


def test_should_not_analyze_only_low():
    records = [_record("CVE-1", priority="LOW"), _record("CVE-2", priority="LOW")]
    assert should_analyze_asset(records) is False


def test_should_analyze_one_high_one_medium():
    records = [_record("CVE-1", priority="HIGH"), _record("CVE-2", priority="MEDIUM")]
    assert should_analyze_asset(records) is True


# --- select_findings_for_analysis ------------------------------------------


def test_selection_always_includes_kev():
    records = [_record(f"CVE-{i}", cvss=1.0, cwe="CWE-79", kev=(i == 0)) for i in range(5)]
    selected = select_findings_for_analysis(records)
    assert "CVE-0" in {f.cve_id for f in selected}


def test_selection_deduplicates_across_kev_and_cwe():
    records = [_record("CVE-1", cwe="CWE-79", kev=True)]
    selected = select_findings_for_analysis(records)
    assert len(selected) == 1


def test_selection_respects_cap(monkeypatch):
    from src.config import settings

    monkeypatch.setattr(settings, "chain_max_findings_per_prompt", 5)
    records = [_record(f"CVE-{i}", cwe=f"CWE-{i}") for i in range(20)]
    selected = select_findings_for_analysis(records)
    assert len(selected) == 5


def test_selection_round_robins_across_cwe_groups():
    # Two CWE groups. Round-robin should pull one from each before either exhausts.
    records = [_record(f"CVE-A{i}", cwe="CWE-79", cvss=9 - i) for i in range(3)]
    records += [_record(f"CVE-B{i}", cwe="CWE-89", cvss=9 - i) for i in range(3)]
    selected = select_findings_for_analysis(records)
    cve_ids = [f.cve_id for f in selected]
    # Both groups should be represented within the first two picks.
    assert any(c.startswith("CVE-A") for c in cve_ids[:2])
    assert any(c.startswith("CVE-B") for c in cve_ids[:2])


def test_selection_excludes_records_without_cve():
    records = [
        _record("CVE-1"),
        {"cve_id": None, "cvss_base_score": 8.0, "cwe_id": "CWE-79", "is_kev": False},
    ]
    selected = select_findings_for_analysis(records)
    assert [f.cve_id for f in selected] == ["CVE-1"]


def test_selection_excludes_no_cwe_from_diversity_but_keeps_kev():
    # No CWE + no KEV = excluded. No CWE + KEV = included via KEV path.
    records = [
        _record("CVE-1", cwe=None, kev=False),
        _record("CVE-2", cwe=None, kev=True),
    ]
    selected = select_findings_for_analysis(records)
    ids = {f.cve_id for f in selected}
    assert "CVE-1" not in ids
    assert "CVE-2" in ids


# --- compute_cve_set_hash ---------------------------------------------------


def test_hash_stable_across_ordering():
    a = [ChainFinding("CVE-1", None, None, None, False), ChainFinding("CVE-2", None, None, None, False)]
    b = list(reversed(a))
    assert compute_cve_set_hash(a) == compute_cve_set_hash(b)


def test_hash_stable_across_duplicates():
    a = [ChainFinding("CVE-1", None, None, None, False), ChainFinding("CVE-2", None, None, None, False)]
    b = a + [ChainFinding("CVE-1", None, None, None, False)]
    assert compute_cve_set_hash(a) == compute_cve_set_hash(b)


def test_hash_differs_between_different_sets():
    a = [ChainFinding("CVE-1", None, None, None, False)]
    b = [ChainFinding("CVE-2", None, None, None, False)]
    assert compute_cve_set_hash(a) != compute_cve_set_hash(b)


# --- validate_chain_output -------------------------------------------------


def _valid_output(**overrides):
    base = {
        "chain_identified": True,
        "chain_narrative": "test narrative",
        "chain_cve_sequence": ["CVE-1", "CVE-2"],
        "capability_progression": ["initial access", "code execution"],
        "confidence": "HIGH",
        "score_adjustment": 1.5,
        "potential_tier": "HIGH",
    }
    base.update(overrides)
    return base


def test_valid_output_passes_all_rules():
    analysis, rejections = validate_chain_output(_valid_output(), {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 1.5
    assert analysis.chain_identified is True
    assert rejections == []


def test_hallucinated_cve_rejects_entire_analysis():
    raw = _valid_output(chain_cve_sequence=["CVE-1", "CVE-999"])
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.chain_identified is False
    assert analysis.chain_cve_sequence == []
    assert analysis.score_adjustment == 0.0
    assert any("hallucinated" in r for r in rejections)


def test_single_cve_forces_adjustment_to_zero():
    raw = _valid_output(chain_cve_sequence=["CVE-1"], capability_progression=["initial access"])
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 0.0
    assert any("< 2 distinct CVEs" in r for r in rejections)


def test_duplicate_cves_do_not_satisfy_two_cve_minimum():
    raw = _valid_output(
        chain_cve_sequence=["CVE-1", "CVE-1"],
        capability_progression=["step1", "step2"],
    )
    analysis, rejections = validate_chain_output(raw, {"CVE-1"})
    assert analysis.score_adjustment == 0.0


def test_confidence_low_forces_adjustment_to_zero():
    raw = _valid_output(confidence="LOW")
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 0.0
    assert analysis.chain_narrative == "test narrative"  # narrative retained
    assert any("LOW forces score_adjustment" in r for r in rejections)


def test_adjustment_above_ceiling_clamped(monkeypatch):
    from src.config import settings

    monkeypatch.setattr(settings, "chain_max_adjustment", 2.0)
    raw = _valid_output(score_adjustment=5.0)
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 2.0
    assert any("clamped" in r for r in rejections)


def test_negative_adjustment_clamped_and_logged_at_error(caplog):
    caplog.set_level(logging.ERROR, logger="src.llm.chain_analyzer")
    raw = _valid_output(score_adjustment=-1.0)
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 0.0
    assert any("negative" in r for r in rejections)
    assert any("negative score_adjustment attempted" in rec.message for rec in caplog.records)


def test_progression_length_mismatch_forces_zero():
    raw = _valid_output(
        chain_cve_sequence=["CVE-1", "CVE-2"],
        capability_progression=["only one step"],
    )
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 0.0


def test_non_numeric_adjustment_coerced_to_zero():
    raw = _valid_output(score_adjustment="lots")
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 0.0


def test_invalid_confidence_coerced_to_low():
    raw = _valid_output(confidence="MAYBE")
    analysis, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.confidence == "LOW"
    assert analysis.score_adjustment == 0.0  # LOW then forces to 0


def test_chain_max_adjustment_read_at_call_time(monkeypatch):
    """Authority limit is applied by validate — not baked into the prompt."""
    from src.config import settings

    raw = _valid_output(score_adjustment=1.5)

    monkeypatch.setattr(settings, "chain_max_adjustment", 2.0)
    analysis, _ = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert analysis.score_adjustment == 1.5

    monkeypatch.setattr(settings, "chain_max_adjustment", 0.5)
    tightened, rejections = validate_chain_output(raw, {"CVE-1", "CVE-2"})
    assert tightened.score_adjustment == 0.5
    assert any("clamped" in r for r in rejections)


# --- apply_chain_adjustment ------------------------------------------------


def _analysis(sequence, adjustment=1.5, potential="HIGH"):
    return ChainAnalysis(
        cve_set_hash="hash",
        cve_set=sorted(sequence + ["CVE-noise"]),
        chain_identified=True,
        chain_narrative="narrative",
        chain_cve_sequence=sequence,
        capability_progression=["step"] * len(sequence),
        confidence="HIGH",
        score_adjustment=adjustment,
        potential_tier=potential,
        validation_rejections=[],
        model="claude-haiku-4-5",
        prompt_version="v1",
        input_tokens=100,
        output_tokens=50,
        latency_ms=200,
    )


def test_apply_chain_adjustment_scoped_to_sequence():
    """A chain identified in one part of a host must NOT inflate unrelated
    findings on the same asset — the core scoping property from spec §5.
    """
    records = [
        _record("CVE-1", base=5.0, priority="MEDIUM"),
        _record("CVE-2", base=6.0, priority="MEDIUM"),
        _record("CVE-noise", base=4.0, priority="MEDIUM"),
    ]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=1.5)
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")

    in_chain = {r["cve_id"]: r for r in records if r["cve_id"] in {"CVE-1", "CVE-2"}}
    noise = next(r for r in records if r["cve_id"] == "CVE-noise")

    assert in_chain["CVE-1"]["chain_adjustment"] == 1.5
    assert in_chain["CVE-1"]["chain_adjusted_score"] == 6.5
    assert in_chain["CVE-2"]["chain_adjustment"] == 1.5
    assert in_chain["CVE-2"]["chain_adjusted_score"] == 7.5
    assert noise["chain_adjustment"] == 0.0
    assert noise["chain_adjusted_score"] == 4.0


def test_apply_chain_adjustment_never_writes_back_to_base():
    """base_composite_score is the immutable anchor — asserted directly."""
    records = [_record("CVE-1", base=5.0), _record("CVE-2", base=6.0)]
    originals = [r["base_composite_score"] for r in records]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=2.0)
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")

    for r, original in zip(records, originals):
        assert r["base_composite_score"] == original


def test_apply_chain_adjustment_capped_at_ten():
    records = [_record("CVE-1", base=9.5), _record("CVE-2", base=8.9)]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=2.0)
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")
    assert records[0]["chain_adjusted_score"] == 10.0
    assert records[1]["chain_adjusted_score"] == 10.0


def test_apply_chain_adjustment_upgrades_priority_tier():
    """Adjusted score crossing a tier threshold updates priority_tier."""
    records = [_record("CVE-1", base=6.0, priority="MEDIUM"), _record("CVE-2", base=6.0, priority="MEDIUM")]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=1.5, potential="HIGH")
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")
    for r in records:
        assert r["priority_tier"] == "HIGH"


def test_apply_chain_adjustment_flags_human_review_when_potential_exceeds():
    records = [_record("CVE-1", base=6.0), _record("CVE-2", base=6.0)]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=1.0, potential="CRITICAL")
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")
    for r in records:
        assert r.get("needs_human_review") is True


def test_apply_zero_adjustment_leaves_base_intact():
    records = [_record("CVE-1", base=5.0), _record("CVE-2", base=6.0)]
    analysis = _analysis(["CVE-1", "CVE-2"], adjustment=0.0)
    apply_chain_adjustment(records, analysis, analysis_id="analysis-uuid")
    for r in records:
        assert r["chain_adjustment"] == 0.0
        assert r["chain_adjusted_score"] == r["base_composite_score"]


# --- render_chain_prompt ---------------------------------------------------


def test_prompt_contains_no_hostnames_or_plugin_output():
    """Property from spec §2.2: only CVE, CVSS vector, CWE reach the model."""
    inp = type("Inp", (), {})()
    inp.cve_set_hash = "abc"
    inp.findings = [
        ChainFinding("CVE-1", "CVSS:3.1/AV:N/AC:L", 9.0, "CWE-79", True),
        ChainFinding("CVE-2", "CVSS:3.1/AV:L", 6.0, "CWE-89", False),
    ]
    system, user = render_chain_prompt(inp)

    banned = [
        "hostname", "asset_hostname", "asset_ip", "plugin_output",
        "banner", "web01", "10.0.", "192.168.",
    ]
    combined = (system + user).lower()
    for token in banned:
        assert token not in combined, f"host-derived token leaked into prompt: {token!r}"


def test_prompt_lists_every_input_cve():
    inp = type("Inp", (), {})()
    inp.cve_set_hash = "abc"
    inp.findings = [
        ChainFinding("CVE-2021-44228", "vector", 10.0, "CWE-917", True),
        ChainFinding("CVE-2021-34527", "vector", 8.8, None, True),
    ]
    _, user = render_chain_prompt(inp)
    assert "CVE-2021-44228" in user
    assert "CVE-2021-34527" in user
