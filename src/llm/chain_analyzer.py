"""Exploit chain analysis — bounded, escalate-only score adjustment.

This module reasons over the *set* of findings on one asset to identify
plausible exploit chains and apply a bounded upward score adjustment.

Design invariants (see docs/ChainAnalysisSpec.md):

1. `base_composite_score` is deterministic and immutable. This layer writes
   only to `chain_adjustment` and `chain_adjusted_score`.
2. No host-derived text ever reaches the prompt. Inputs are CVE IDs, CVSS
   vectors, and CWE identifiers only — all originating from NVD, not the
   scanned machine.
3. Every authority limit is enforced in `validate_chain_output`, not in
   the prompt. Reducing `chain_max_adjustment` at runtime tightens
   authority without a prompt change or cache invalidation.
4. Any `score_adjustment > 0` requires ≥ 2 CVE IDs in the sequence. Every
   named CVE must appear in the input set — a hallucinated ID rejects the
   entire analysis (`0.0` adjustment, structured rejection recorded).
5. The failure mode is bounded: no negative-range field exists, so an
   attacker who plants findings on a host can only *raise* attention to it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.config import settings
from src.db.models import ChainAnalysis as ChainAnalysisRow

logger = logging.getLogger(__name__)


_SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_TIER_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
_TIER_THRESHOLDS = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"))
_VALID_CONFIDENCE = ("LOW", "MEDIUM", "HIGH")

# In-process aggregate counters — reset per pipeline run by the orchestrator.
_run_stats: dict[str, int] = defaultdict(int)


@dataclass(frozen=True)
class ChainFinding:
    """One finding as presented to the chain reasoner. No host-derived text."""

    cve_id: str
    cvss_vector: str | None
    cvss_base: float | None
    cwe_id: str | None
    is_kev: bool


@dataclass(frozen=True)
class ChainAnalysisInput:
    """Findings for one asset, hashed by their CVE set."""

    cve_set_hash: str
    findings: list[ChainFinding]


@dataclass(frozen=True)
class ChainAnalysis:
    """Validated chain reasoning output. Every field is written to DB."""

    cve_set_hash: str
    cve_set: list[str]
    chain_identified: bool
    chain_narrative: str | None
    chain_cve_sequence: list[str]
    capability_progression: list[str]
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    score_adjustment: float
    potential_tier: str | None
    validation_rejections: list[str]
    model: str
    prompt_version: str
    input_tokens: int
    output_tokens: int
    latency_ms: int


def priority_from_score(score: float) -> str:
    """Return the tier a score maps to under the deterministic thresholds."""
    for threshold, tier in _TIER_THRESHOLDS:
        if score >= threshold:
            return tier
    return "LOW"


def _finding_priority(record: dict[str, Any]) -> str:
    """Read priority_tier off a finding dict, defaulting to LOW."""
    return record.get("priority_tier") or "LOW"


def _record_cwe(record: dict[str, Any]) -> str | None:
    """CWE identifier or None. Findings without a CWE are excluded from
    diversity grouping rather than defaulting to a placeholder class.
    """
    return record.get("cwe_id")


def should_analyze_asset(records: Iterable[dict[str, Any]]) -> bool:
    """True when the asset carries ≥ CHAIN_MIN_FINDINGS at CHAIN_MIN_SEVERITY+.

    A single finding cannot chain; the asset gate rejects it before the
    selection stage runs. Reads settings at call time so tests can override.
    """
    threshold = _SEVERITY_ORDER.get(settings.chain_min_severity.upper(), 2)
    qualifying = sum(
        1 for r in records if _SEVERITY_ORDER.get(_finding_priority(r).upper(), 0) >= threshold
    )
    return qualifying >= settings.chain_min_findings


def select_findings_for_analysis(records: list[dict[str, Any]]) -> list[ChainFinding]:
    """Apply the §4.2 selection algorithm.

    1. Every finding with a CVE ID is a candidate.
    2. KEV-flagged findings are always retained regardless of grouping.
    3. Remaining findings are grouped by CWE; within each group, top 3 by CVSS.
    4. Round-robin across CWE groups until CHAIN_MAX_FINDINGS_PER_PROMPT reached.

    Pure and deterministic. Findings with no CWE are eligible via the KEV path
    but do not participate in diversity grouping.
    """
    candidates = [r for r in records if r.get("cve_id")]
    cap = settings.chain_max_findings_per_prompt

    selected: dict[str, ChainFinding] = {}

    for r in candidates:
        if r.get("is_kev"):
            cve_id = r["cve_id"]
            selected.setdefault(cve_id, _to_finding(r))

    # CWE groups exclude anything already picked via KEV and anything without a CWE.
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in candidates:
        cve_id = r["cve_id"]
        if cve_id in selected:
            continue
        cwe = _record_cwe(r)
        if cwe is None:
            continue
        groups[cwe].append(r)

    # Sort each group by CVSS descending, keep top 3, then dedupe by CVE.
    trimmed: dict[str, list[dict[str, Any]]] = {}
    for cwe, group in groups.items():
        by_cve: dict[str, dict[str, Any]] = {}
        for r in sorted(group, key=lambda x: x.get("cvss_base_score") or 0, reverse=True):
            by_cve.setdefault(r["cve_id"], r)
        trimmed[cwe] = list(by_cve.values())[:3]

    # Round-robin over CWE groups until cap reached.
    cursors = {cwe: 0 for cwe in trimmed}
    while len(selected) < cap and any(cursors[cwe] < len(trimmed[cwe]) for cwe in trimmed):
        for cwe in trimmed:
            if len(selected) >= cap:
                break
            idx = cursors[cwe]
            if idx >= len(trimmed[cwe]):
                continue
            r = trimmed[cwe][idx]
            cursors[cwe] = idx + 1
            cve_id = r["cve_id"]
            if cve_id not in selected:
                selected[cve_id] = _to_finding(r)

    return list(selected.values())


def _to_finding(record: dict[str, Any]) -> ChainFinding:
    cvss = record.get("cvss_base_score")
    return ChainFinding(
        cve_id=record["cve_id"],
        cvss_vector=record.get("cvss_vector"),
        cvss_base=float(cvss) if cvss is not None else None,
        cwe_id=record.get("cwe_id"),
        is_kev=bool(record.get("is_kev")),
    )


def compute_cve_set_hash(findings: Iterable[ChainFinding]) -> str:
    """sha256 over the sorted, deduplicated CVE ID set.

    Two assets with identical CVE sets share one cache entry — the key is the
    CVE set, not the asset. Order-independent so scan-order noise cannot
    invalidate the cache.
    """
    cves = sorted({f.cve_id for f in findings})
    payload = "\n".join(cves).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_analysis_input(records: list[dict[str, Any]]) -> ChainAnalysisInput | None:
    """Run the asset gate and selection, returning None when the asset
    should not be analysed.
    """
    if not should_analyze_asset(records):
        return None
    findings = select_findings_for_analysis(records)
    if len(findings) < 2:
        # Selection reduced the set below the two-CVE minimum for chain reasoning.
        return None
    return ChainAnalysisInput(
        cve_set_hash=compute_cve_set_hash(findings), findings=findings
    )


async def get_cached_analysis(
    session: AsyncSession, cve_set_hash: str, prompt_version: str
) -> ChainAnalysis | None:
    """Return the cached analysis for this CVE set + prompt version, if any."""
    row = (
        await session.execute(
            select(ChainAnalysisRow).where(
                ChainAnalysisRow.cve_set_hash == cve_set_hash,
                ChainAnalysisRow.prompt_version == prompt_version,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    return ChainAnalysis(
        cve_set_hash=row.cve_set_hash,
        cve_set=list(row.cve_set or []),
        chain_identified=bool(row.chain_identified),
        chain_narrative=row.chain_narrative,
        chain_cve_sequence=list(row.chain_cve_sequence or []),
        capability_progression=list(row.capability_progression or []),
        confidence=row.confidence or "LOW",
        score_adjustment=float(row.score_adjustment or 0.0),
        potential_tier=row.potential_tier,
        validation_rejections=list(row.validation_rejections or []),
        model=row.model,
        prompt_version=row.prompt_version,
        input_tokens=int(row.input_tokens or 0),
        output_tokens=int(row.output_tokens or 0),
        latency_ms=int(row.latency_ms or 0),
    )


def render_chain_prompt(inp: ChainAnalysisInput) -> tuple[str, str]:
    """Return (system_prompt, user_prompt). Pure — snapshot-testable.

    The system prompt establishes the reasoning task and confidence
    calibration; the user prompt is a compact structured block of findings.
    No host-derived text appears in either.
    """
    system_prompt = (
        "You analyse a set of vulnerabilities detected on one host to decide "
        "whether they form a practical exploit chain. A chain requires each "
        "step to grant capability the attacker did not previously have — "
        "co-location is not a chain, and multiple RCEs in the same service "
        "are one capability, not three steps.\n\n"
        "You must cite specific CVE IDs from the provided set. Do not "
        "reference CVE IDs that are not in the input. If no plausible chain "
        "exists, say so — most hosts do not have one. You are not assigning "
        "severity to individual findings.\n\n"
        "Confidence calibration:\n"
        "  HIGH   — each step is a documented capability of that specific CVE\n"
        "  MEDIUM — reasonable inference from CWE class or capability shape\n"
        "  LOW    — speculative; a LOW confidence chain will not adjust scores\n\n"
        "Output strict JSON matching this schema:\n"
        "{\n"
        '  "chain_identified": bool,\n'
        '  "chain_narrative": string | null,\n'
        '  "chain_cve_sequence": [CVE ID, ...],   // empty when chain_identified is false\n'
        '  "capability_progression": [string, ...],  // one entry per chain step\n'
        '  "confidence": "LOW" | "MEDIUM" | "HIGH",\n'
        '  "score_adjustment": number,  // 0.0 to 2.0\n'
        '  "potential_tier": "MEDIUM" | "HIGH" | "CRITICAL" | null\n'
        "}\n"
    )

    findings_block = json.dumps(
        [
            {
                "cve_id": f.cve_id,
                "cvss_base": f.cvss_base,
                "cvss_vector": f.cvss_vector,
                "cwe_id": f.cwe_id,
                "is_kev": f.is_kev,
            }
            for f in inp.findings
        ],
        indent=2,
        sort_keys=True,
    )

    user_prompt = (
        "Findings co-located on one host:\n"
        f"{findings_block}\n\n"
        "Return the JSON object described in the system prompt. No prose "
        "outside the JSON."
    )

    return system_prompt, user_prompt


def _clamp_adjustment(raw: Any, rejections: list[str]) -> float:
    """Clamp score_adjustment to [0.0, CHAIN_MAX_ADJUSTMENT]. Log ERROR on
    negative attempts since those signal schema or prompt drift.
    """
    try:
        value = float(raw)
    except (TypeError, ValueError):
        rejections.append("score_adjustment not a number — coerced to 0.0")
        logger.warning("chain: non-numeric score_adjustment", extra={"raw": raw})
        return 0.0

    if value < 0.0:
        rejections.append(f"negative score_adjustment {value} — clamped to 0.0")
        logger.error(
            "chain: negative score_adjustment attempted — "
            "prompt or schema drift; investigate",
            extra={"attempted": value},
        )
        return 0.0

    ceiling = settings.chain_max_adjustment
    if value > ceiling:
        rejections.append(f"score_adjustment {value} above ceiling — clamped to {ceiling}")
        logger.warning(
            "chain: score_adjustment clamped to ceiling",
            extra={"attempted": value, "ceiling": ceiling},
        )
        return ceiling

    return value


def validate_chain_output(
    raw: dict[str, Any], input_cves: set[str]
) -> tuple[ChainAnalysis, list[str]]:
    """Enforce every §6 discipline rule. All authority limits live here.

    Returns the validated analysis and the list of rejection reasons. When a
    rule invalidates the entire result — e.g. a hallucinated CVE — the
    returned analysis carries `chain_identified=False` and adjustment `0.0`,
    with the reason recorded.

    Rules enforced:
      * Any `score_adjustment > 0` requires ≥ 2 CVE IDs in the sequence.
      * Every CVE in the sequence must appear in the input set (hallucination
        rejects the entire analysis).
      * `confidence == LOW` forces `score_adjustment = 0.0`.
      * `score_adjustment` clamped to `[0.0, CHAIN_MAX_ADJUSTMENT]`, negative
        attempts logged at ERROR.
      * `capability_progression` must have one entry per chain step.
    """
    rejections: list[str] = []

    chain_identified = bool(raw.get("chain_identified", False))
    narrative = raw.get("chain_narrative") if isinstance(raw.get("chain_narrative"), str) else None
    sequence_raw = raw.get("chain_cve_sequence") or []
    if not isinstance(sequence_raw, list):
        rejections.append("chain_cve_sequence not a list")
        sequence_raw = []
    sequence = [str(c) for c in sequence_raw]

    progression_raw = raw.get("capability_progression") or []
    if not isinstance(progression_raw, list):
        rejections.append("capability_progression not a list")
        progression_raw = []
    progression = [str(c) for c in progression_raw]

    confidence_raw = str(raw.get("confidence", "LOW")).upper()
    confidence = confidence_raw if confidence_raw in _VALID_CONFIDENCE else "LOW"
    if confidence_raw not in _VALID_CONFIDENCE:
        rejections.append(f"invalid confidence {confidence_raw!r} — coerced to LOW")

    score_adjustment = _clamp_adjustment(raw.get("score_adjustment", 0.0), rejections)

    potential_tier_raw = raw.get("potential_tier")
    potential_tier: str | None = (
        str(potential_tier_raw).upper()
        if potential_tier_raw and str(potential_tier_raw).upper() in _TIER_ORDER
        else None
    )

    # Rule: hallucinated CVE invalidates entire analysis.
    hallucinated = [c for c in sequence if c not in input_cves]
    if hallucinated:
        rejections.append(
            f"hallucinated CVE(s) in sequence: {sorted(set(hallucinated))}"
        )
        logger.error(
            "chain: hallucinated CVE — rejecting entire analysis",
            extra={"hallucinated": sorted(set(hallucinated))},
        )
        chain_identified = False
        sequence = []
        progression = []
        score_adjustment = 0.0

    # Rule: adjustment > 0 requires ≥ 2 distinct CVE IDs in the sequence.
    if score_adjustment > 0 and len(set(sequence)) < 2:
        rejections.append(
            "score_adjustment > 0 with < 2 distinct CVEs in sequence — forced to 0.0"
        )
        score_adjustment = 0.0

    # Rule: capability_progression must have one entry per chain step.
    if chain_identified and sequence and len(progression) != len(sequence):
        rejections.append(
            f"capability_progression length {len(progression)} != "
            f"chain sequence length {len(sequence)} — forced to 0.0"
        )
        score_adjustment = 0.0

    # Rule: LOW confidence forces adjustment to 0.0 (narrative retained).
    if confidence == "LOW" and score_adjustment > 0:
        rejections.append("confidence LOW forces score_adjustment to 0.0")
        score_adjustment = 0.0

    analysis = ChainAnalysis(
        cve_set_hash="",  # populated by caller who owns the hash
        cve_set=sorted(input_cves),
        chain_identified=chain_identified and bool(sequence),
        chain_narrative=narrative,
        chain_cve_sequence=sequence,
        capability_progression=progression,
        confidence=confidence,
        score_adjustment=score_adjustment,
        potential_tier=potential_tier,
        validation_rejections=rejections,
        model="",  # populated by caller
        prompt_version=settings.chain_prompt_version,
        input_tokens=0,
        output_tokens=0,
        latency_ms=0,
    )
    return analysis, rejections


async def analyze_chain(inp: ChainAnalysisInput) -> ChainAnalysis | None:
    """Call the model, validate, return. Never raises. Returns None on failure.

    Retries the model call up to 3 times with exponential backoff. Any
    unrecoverable failure returns None; the caller must treat the asset as
    unanalysed (chain_adjusted_score == base_composite_score).
    """
    if not settings.anthropic_api_key:
        logger.warning(
            "chain: ANTHROPIC_API_KEY unset — skipping analysis",
            extra={"cve_set_hash": inp.cve_set_hash},
        )
        return None

    system_prompt, user_prompt = render_chain_prompt(inp)
    input_cves = {f.cve_id for f in inp.findings}

    # Anthropic SDK is imported lazily so the module is importable without
    # the SDK installed (useful for tests that never hit the model).
    from anthropic import AsyncAnthropic, APIError, APIConnectionError, RateLimitError

    client = AsyncAnthropic(api_key=settings.anthropic_api_key)

    backoff = 2.0
    for attempt in range(3):
        started = time.monotonic()
        try:
            response = await client.messages.create(
                model=settings.chain_model,
                max_tokens=2000,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except (RateLimitError, APIConnectionError, APIError) as exc:
            wait = backoff * (2**attempt)
            logger.warning(
                "chain: model call failed, retrying",
                extra={"attempt": attempt + 1, "error": type(exc).__name__, "wait": wait},
            )
            if attempt == 2:
                logger.error(
                    "chain: model call failed after retries",
                    extra={"cve_set_hash": inp.cve_set_hash, "error": type(exc).__name__},
                )
                return None
            await asyncio.sleep(wait)
            continue

        latency_ms = int((time.monotonic() - started) * 1000)
        text = "".join(block.text for block in response.content if getattr(block, "text", None))

        try:
            raw = _extract_json(text)
        except ValueError as exc:
            logger.error(
                "chain: model returned unparseable JSON",
                extra={"cve_set_hash": inp.cve_set_hash, "error": str(exc)},
            )
            return None

        analysis, _ = validate_chain_output(raw, input_cves)
        finalised = ChainAnalysis(
            cve_set_hash=inp.cve_set_hash,
            cve_set=sorted(input_cves),
            chain_identified=analysis.chain_identified,
            chain_narrative=analysis.chain_narrative,
            chain_cve_sequence=analysis.chain_cve_sequence,
            capability_progression=analysis.capability_progression,
            confidence=analysis.confidence,
            score_adjustment=analysis.score_adjustment,
            potential_tier=analysis.potential_tier,
            validation_rejections=analysis.validation_rejections,
            model=settings.chain_model,
            prompt_version=settings.chain_prompt_version,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            latency_ms=latency_ms,
        )
        return finalised

    return None


def _extract_json(text: str) -> dict[str, Any]:
    """Extract a JSON object from a model response. Tolerates fenced blocks.

    Raises ValueError if no valid JSON object is present.
    """
    stripped = text.strip()
    if stripped.startswith("```"):
        # ```json … ``` or ``` … ```
        lines = stripped.splitlines()
        stripped = "\n".join(lines[1:-1]) if len(lines) >= 2 else ""
        stripped = stripped.strip()

    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start >= 0 and end > start:
            return json.loads(stripped[start : end + 1])
        raise ValueError("no JSON object found in model response")


async def persist_analysis(session: AsyncSession, analysis: ChainAnalysis) -> str:
    """Insert or fetch the row for this (cve_set_hash, prompt_version).

    Returns the row's UUID as a string. Idempotent — a second call with the
    same key returns the existing id.
    """
    existing = (
        await session.execute(
            select(ChainAnalysisRow).where(
                ChainAnalysisRow.cve_set_hash == analysis.cve_set_hash,
                ChainAnalysisRow.prompt_version == analysis.prompt_version,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return str(existing.id)

    row = ChainAnalysisRow(
        cve_set_hash=analysis.cve_set_hash,
        cve_set=analysis.cve_set,
        chain_identified=analysis.chain_identified,
        chain_narrative=analysis.chain_narrative,
        chain_cve_sequence=analysis.chain_cve_sequence,
        capability_progression=analysis.capability_progression,
        confidence=analysis.confidence,
        score_adjustment=analysis.score_adjustment,
        potential_tier=analysis.potential_tier,
        validation_rejections=analysis.validation_rejections,
        model=analysis.model,
        prompt_version=analysis.prompt_version,
        input_tokens=analysis.input_tokens,
        output_tokens=analysis.output_tokens,
        latency_ms=analysis.latency_ms,
    )
    session.add(row)
    await session.flush()
    return str(row.id)


def apply_chain_adjustment(
    records: list[dict[str, Any]], analysis: ChainAnalysis, analysis_id: str
) -> list[dict[str, Any]]:
    """Write chain_adjustment and chain_adjusted_score to participating findings.

    Findings whose CVE is NOT in `chain_cve_sequence` receive adjustment 0.0
    and chain_adjusted_score == base_composite_score. This is the property
    tested by `test_apply_chain_adjustment_scoped_to_sequence` — a chain
    identified in one part of a host must not inflate unrelated findings.

    `base_composite_score` is never touched. The caller may re-check this
    invariant with the immutability test.
    """
    in_chain = set(analysis.chain_cve_sequence)
    adjustment = analysis.score_adjustment
    potential = analysis.potential_tier

    for record in records:
        base = record.get("base_composite_score")
        if base is None:
            continue
        base_f = float(base)

        if record.get("cve_id") in in_chain and adjustment > 0:
            adjusted = min(base_f + adjustment, 10.0)
            record["chain_adjustment"] = adjustment
            record["chain_adjusted_score"] = adjusted
            record["chain_analysis_id"] = analysis_id
            record["chain_potential_tier"] = potential

            # Re-derive priority tier from the adjusted score so routing
            # picks up the escalation. base_composite_score is not touched.
            new_tier = priority_from_score(adjusted)
            current_tier = record.get("priority_tier") or "LOW"
            if _TIER_ORDER.index(new_tier) > _TIER_ORDER.index(current_tier):
                record["priority_tier"] = new_tier

            if potential and _TIER_ORDER.index(potential) > _TIER_ORDER.index(
                record["priority_tier"]
            ):
                record["needs_human_review"] = True
        else:
            record["chain_adjustment"] = 0.0
            record["chain_adjusted_score"] = base_f
            if record.get("cve_id") in in_chain:
                # Named in the chain but analysis returned adjustment 0.0 —
                # still record the linkage for auditability.
                record["chain_analysis_id"] = analysis_id
                record["chain_potential_tier"] = potential

    return records


async def analyze_asset(
    session: AsyncSession, records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Orchestrate the chain layer for one asset.

    Gate → selection → cache lookup → model call → validate → persist → apply.
    Returns the records with chain fields populated. Records for assets that
    are gated out or fail analysis have chain_adjusted_score == base_score,
    matching Phase 1 routing behaviour.

    Never raises. The pipeline must remain complete when this layer fails.
    """
    if not settings.chain_analysis_enabled:
        _run_stats["disabled"] += 1
        return records

    inp = build_analysis_input(records)
    if inp is None:
        _run_stats["gated_out"] += 1
        return records

    analysis = await get_cached_analysis(session, inp.cve_set_hash, settings.chain_prompt_version)
    cache_hit = analysis is not None
    if cache_hit:
        _run_stats["cache_hits"] += 1
    else:
        analysis = await analyze_chain(inp)
        if analysis is None:
            _run_stats["analysis_failed"] += 1
            return records
        await persist_analysis(session, analysis)
        _run_stats["analysed"] += 1

    if analysis.chain_identified:
        _run_stats["chains_identified"] += 1

    analysis_id = await persist_analysis(session, analysis)
    apply_chain_adjustment(records, analysis, analysis_id)

    logger.info(
        "chain_analysis",
        extra={
            "event": "chain_analysis",
            "cve_set_hash": inp.cve_set_hash,
            "cache_hit": cache_hit,
            "findings_analyzed": len(inp.findings),
            "chain_identified": analysis.chain_identified,
            "chain_length": len(analysis.chain_cve_sequence),
            "confidence": analysis.confidence,
            "score_adjustment": analysis.score_adjustment,
            "potential_tier": analysis.potential_tier,
            "validation_rejections": analysis.validation_rejections,
            "model": analysis.model,
            "input_tokens": analysis.input_tokens,
            "output_tokens": analysis.output_tokens,
            "latency_ms": analysis.latency_ms,
        },
    )
    return records


def get_run_stats() -> dict[str, int]:
    """Return the in-process aggregate counters and the current rate.

    A sustained chain-identification rate above 30% is a prompt regression
    signal — the eval harness gate should catch this before deploy, but a
    per-run report also flags it visibly at the end of live runs.
    """
    analysed = _run_stats.get("analysed", 0) + _run_stats.get("cache_hits", 0)
    identified = _run_stats.get("chains_identified", 0)
    rate = (identified / analysed) if analysed else 0.0
    return {
        "assets_analysed": analysed,
        "assets_gated_out": _run_stats.get("gated_out", 0),
        "cache_hits": _run_stats.get("cache_hits", 0),
        "analysis_failed": _run_stats.get("analysis_failed", 0),
        "chains_identified": identified,
        "identification_rate": rate,
    }


def reset_run_stats() -> None:
    """Reset the per-run counters. Call at the top of each pipeline run."""
    _run_stats.clear()


async def analyze_all_assets(
    session: AsyncSession, records: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Group records by asset, run the chain layer against each, return the
    same list with chain fields populated.

    Ordering is preserved. When the chain layer is disabled or an individual
    asset analysis fails, its records keep chain_adjusted_score == base.
    """
    if not settings.chain_analysis_enabled:
        return records

    by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_asset[r.get("asset_id", "")].append(r)

    for asset_id, asset_records in by_asset.items():
        try:
            await analyze_asset(session, asset_records)
        except Exception as exc:
            logger.error(
                "chain: unexpected error analysing asset",
                extra={"asset_id": asset_id, "error": type(exc).__name__},
            )

    return records
