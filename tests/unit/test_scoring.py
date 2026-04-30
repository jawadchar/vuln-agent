"""Unit tests for the composite risk scoring engine."""
import pytest

from src.pipeline.scoring import calculate_score


def test_basic_score_no_kev():
    score, tier = calculate_score(cvss_base=7.5, epss_score=0.0, is_kev=False, asset_criticality=3)
    # 7.5*0.30 + 0 + 0 + 1.0 = 3.25 → LOW
    assert score == pytest.approx(3.25)
    assert tier == "LOW"


def test_score_with_kev_bonus():
    score, tier = calculate_score(cvss_base=5.0, epss_score=0.0, is_kev=True, asset_criticality=3)
    # 5.0*0.30 + 0 + 3.0 + 1.0 = 5.5 → MEDIUM, but KEV override → HIGH
    assert score == pytest.approx(5.5)
    assert tier == "HIGH"


def test_tier1_cvss7_escalates_to_critical():
    score, tier = calculate_score(cvss_base=7.0, epss_score=0.0, is_kev=False, asset_criticality=1)
    # 7.0*0.30 + 0 + 0 + 3.0 = 5.1 → MEDIUM, but Tier1+CVSS≥7 → CRITICAL
    assert tier == "CRITICAL"


def test_score_capped_at_10():
    score, tier = calculate_score(cvss_base=10.0, epss_score=1.0, is_kev=True, asset_criticality=1)
    assert score == pytest.approx(10.0)
    assert tier == "CRITICAL"


def test_epss_tier_upgrade():
    # EPSS ≥ 0.70 upgrades tier
    score, tier = calculate_score(cvss_base=5.0, epss_score=0.80, is_kev=False, asset_criticality=3)
    # 5.0*0.30 + 0.80*10*0.25 + 0 + 1.0 = 1.5 + 2.0 + 1.0 = 4.5 → MEDIUM → EPSS upgrade → HIGH
    assert tier == "HIGH"


def test_default_tier2_when_none():
    score, tier = calculate_score(cvss_base=4.0, epss_score=0.0, is_kev=False, asset_criticality=None)
    # None → Tier 2 weight=2.0 → 4.0*0.30 + 2.0 = 3.2 → LOW
    assert score == pytest.approx(3.2)


def test_low_kev_escalates_to_high():
    score, tier = calculate_score(cvss_base=1.0, epss_score=0.0, is_kev=True, asset_criticality=4)
    # 1.0*0.30 + 3.0 + 0.5 = 3.8 → LOW, KEV override → HIGH
    assert tier == "HIGH"


def test_no_cvss_score():
    score, tier = calculate_score(cvss_base=None, epss_score=0.0, is_kev=False, asset_criticality=2)
    # 0 + 0 + 0 + 2.0 = 2.0 → LOW
    assert score == pytest.approx(2.0)
    assert tier == "LOW"
