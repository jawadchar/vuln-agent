"""Composite risk scoring engine.

Formula (from CLAUDE.md — do not change without updating that file and tests):
    composite_score = (cvss_base * 0.30)
                    + (epss_score * 10 * 0.25)
                    + kev_bonus        # +3.0 if in CISA KEV
                    + asset_weight     # Tier1=3.0, Tier2=2.0, Tier3=1.0, Tier4=0.5

Score is capped at 10.0.
Thresholds: CRITICAL ≥9.0 / HIGH 7.0–8.9 / MEDIUM 4.0–6.9 / LOW <4.0
"""
import logging
from typing import Any

logger = logging.getLogger(__name__)

_TIER_WEIGHTS: dict[int, float] = {1: 3.0, 2: 2.0, 3: 1.0, 4: 0.5}
_KEV_BONUS = 3.0
_SCORE_CAP = 10.0

_TIER_THRESHOLDS = [
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.0, "LOW"),
]


def calculate_score(
    cvss_base: float | None,
    epss_score: float | None,
    is_kev: bool,
    asset_criticality: int | None,
) -> tuple[float, str]:
    """Compute composite score and priority tier.

    Returns (composite_score, priority_tier).
    """
    cvss = float(cvss_base) if cvss_base is not None else 0.0
    epss = float(epss_score) if epss_score is not None else 0.0
    tier = asset_criticality if asset_criticality in _TIER_WEIGHTS else 2  # default Tier 2
    kev_bonus = _KEV_BONUS if is_kev else 0.0

    score = (cvss * 0.30) + (epss * 10 * 0.25) + kev_bonus + _TIER_WEIGHTS[tier]
    score = min(score, _SCORE_CAP)

    priority = _priority_from_score(score)
    priority = _apply_overrides(priority, cvss, is_kev, asset_criticality, epss)

    return round(score, 2), priority


def _priority_from_score(score: float) -> str:
    for threshold, tier in _TIER_THRESHOLDS:
        if score >= threshold:
            return tier
    return "LOW"


def _apply_overrides(
    priority: str,
    cvss: float,
    is_kev: bool,
    asset_criticality: int | None,
    epss: float,
) -> str:
    """Hard override rules applied after base scoring."""
    # KEV → minimum HIGH
    if is_kev and priority in ("LOW", "MEDIUM"):
        logger.info("KEV override: escalating to HIGH")
        priority = "HIGH"

    # Tier 1 + CVSS ≥ 7 → CRITICAL
    if asset_criticality == 1 and cvss >= 7.0 and priority != "CRITICAL":
        logger.info("Tier1 + CVSS≥7 override: escalating to CRITICAL")
        priority = "CRITICAL"

    # EPSS ≥ 0.70 → +1 tier (Phase 2 — stubbed here for forward compatibility)
    if epss >= 0.70:
        priority = _upgrade_tier(priority)

    return priority


_TIER_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _upgrade_tier(priority: str) -> str:
    idx = _TIER_ORDER.index(priority)
    return _TIER_ORDER[min(idx + 1, len(_TIER_ORDER) - 1)]
