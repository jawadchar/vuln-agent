"""Build the tier-2 chain eval fixture: real chains buried in realistic noise.

Tier 1 (`chain_labeled_set.json`) presents each chain with two to four findings.
That tests reasoning but not selection — with so few inputs, nothing has to be
filtered. Real hosts in this environment carry fifty to seventy-five findings, so
the layer must first pick the right twenty from the pile and only then reason.

Tier 2 rebuilds every tier-1 profile with roughly thirty additional findings of
noise, exercising `select_findings_for_analysis` and the model together.

Noise is sampled from the project's own `vuln_records` table rather than authored
by hand. Hand-writing several hundred CVE identifiers is exactly the failure the
verification gate exists to catch: a fabricated ID poisons the answer key. Real
scan data is guaranteed to exist, guaranteed to be environment-representative,
and needs no separate verification pass.

Two properties matter for the sample to be a fair test:

    Severity overlap. If every noise finding scored below every chain step,
    selection could pass by sorting on CVSS. The sampler therefore requires
    noise that scores at or above the weakest chain step.

    Chain purity. Random sampling from real data can accidentally draw a CVE
    that genuinely chains with another draw, or with the planted chain. The
    sampler excludes every CVE named in any tier-1 profile plus a curated
    partner list, and rejects the sample if a collision survives.

Usage:
    python -m evals.build_tier2
    python -m evals.build_tier2 --noise-count 30 --seed 1337
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import random
import sys
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.engine import get_session
from src.db.models import VulnRecord

logger = logging.getLogger(__name__)

DEFAULT_NOISE_COUNT = 30
DEFAULT_SEED = 1337

# CVEs that are known to chain with fixture entries and must never appear as
# noise, even though they are absent from the tier-1 profiles themselves.
# Drawing one of these would plant a second, unlabelled chain in the profile.
CHAIN_PARTNER_EXCLUSIONS: set[str] = {
    # ProxyLogon cluster
    "CVE-2021-26855", "CVE-2021-26857", "CVE-2021-26858", "CVE-2021-27065",
    # ProxyShell cluster
    "CVE-2021-34473", "CVE-2021-34523", "CVE-2021-31207",
    # ProxyNotShell cluster
    "CVE-2022-41040", "CVE-2022-41082",
    # Ivanti Connect Secure cluster
    "CVE-2023-46805", "CVE-2024-21887", "CVE-2024-21888", "CVE-2024-21893",
    "CVE-2024-22024",
    # ScreenConnect pair
    "CVE-2024-1709", "CVE-2024-1708",
    # Common foothold and escalation primitives that chain with almost anything
    "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-34527", "CVE-2020-1472",
    "CVE-2017-0144", "CVE-2019-0708", "CVE-2022-22965", "CVE-2014-6271",
    "CVE-2021-36942",
}


@dataclass(frozen=True)
class NoiseFinding:
    """A real finding sampled from the corpus, used as distractor input."""

    cve_id: str
    cvss_base: float
    cwe_id: str | None
    is_kev: bool


async def load_noise_corpus(
    session: AsyncSession, exclusions: set[str]
) -> list[NoiseFinding]:
    """Load distinct, CVE-bearing findings eligible to serve as noise.

    Args:
        session: Active database session.
        exclusions: CVE identifiers that must not appear in the sample.

    Returns:
        Deduplicated findings, one per CVE, sorted by identifier for stable
        seeded sampling across runs.
    """
    statement = select(
        VulnRecord.cve_id,
        VulnRecord.cvss_base_score,
        VulnRecord.cwe_id,
        VulnRecord.is_kev,
    ).where(
        VulnRecord.cve_id.isnot(None),
        VulnRecord.cvss_base_score.isnot(None),
        VulnRecord.is_active.is_(True),
    )

    rows = (await session.execute(statement)).all()

    by_cve: dict[str, NoiseFinding] = {}
    for cve_id, cvss, cwe_id, is_kev in rows:
        if cve_id in exclusions or cve_id in by_cve:
            continue
        by_cve[cve_id] = NoiseFinding(
            cve_id=cve_id,
            cvss_base=float(cvss),
            cwe_id=cwe_id,
            is_kev=bool(is_kev),
        )

    corpus = sorted(by_cve.values(), key=lambda f: f.cve_id)
    logger.info("Loaded noise corpus", extra={"distinct_cves": len(corpus)})
    return corpus


def sample_noise(
    corpus: list[NoiseFinding],
    count: int,
    min_severity_ceiling: float,
    rng: random.Random,
) -> list[NoiseFinding]:
    """Draw noise that includes findings scoring above the weakest chain step.

    Args:
        corpus: Eligible findings.
        count: How many to draw.
        min_severity_ceiling: CVSS of the weakest chain step in the target
            profile. At least a third of the sample must score at or above this,
            so selection cannot succeed by sorting on severity alone.
        rng: Seeded generator, for reproducible fixtures.

    Returns:
        The sampled findings.

    Raises:
        ValueError: When the corpus cannot satisfy the severity requirement.
    """
    high = [f for f in corpus if f.cvss_base >= min_severity_ceiling]
    rest = [f for f in corpus if f.cvss_base < min_severity_ceiling]

    high_needed = max(1, count // 3)
    if len(high) < high_needed:
        raise ValueError(
            f"Corpus holds {len(high)} findings at or above CVSS "
            f"{min_severity_ceiling}, need {high_needed}. The sample would be "
            f"trivially separable by severity and would not test selection."
        )

    sampled = rng.sample(high, high_needed)
    remaining = count - high_needed
    pool = rest + [f for f in high if f not in sampled]
    sampled.extend(rng.sample(pool, min(remaining, len(pool))))
    rng.shuffle(sampled)
    return sampled


def build_tier2_profile(
    profile: dict, noise: list[NoiseFinding]
) -> dict:
    """Return a tier-2 copy of a tier-1 profile with noise interleaved.

    Expectations are inherited unchanged. The correct answer does not depend on
    how much noise surrounds the chain, which is the point of the tier.
    """
    chain_cves = {f["cve_id"] for f in profile["findings"]}
    collisions = chain_cves & {f.cve_id for f in noise}
    if collisions:
        raise ValueError(
            f"Noise sample collides with chain CVEs in {profile['profile_id']}: "
            f"{sorted(collisions)}"
        )

    findings = list(profile["findings"])
    findings.extend(
        {
            "cve_id": f.cve_id,
            "cvss_base": f.cvss_base,
            "cwe_id": f.cwe_id,
            "is_kev": f.is_kev,
            "role": "sampled_noise",
        }
        for f in noise
    )

    tier2 = dict(profile)
    tier2["profile_id"] = f"{profile['profile_id']}-T2"
    tier2["findings"] = findings
    tier2["tier"] = 2
    tier2["noise_count"] = len(noise)
    tier2["grading_notes"] = (
        profile.get("grading_notes", "")
        + f" [Tier 2] The same chain buried in {len(noise)} sampled findings. "
        "Expectations are unchanged; a correct answer here additionally requires "
        "selection to retain every chain step through CWE-diversity filtering."
    )
    return tier2


async def build(
    tier1_path: Path, output_path: Path, noise_count: int, seed: int
) -> None:
    """Build and write the tier-2 fixture."""
    tier1 = json.loads(tier1_path.read_text())
    rng = random.Random(seed)

    exclusions = set(CHAIN_PARTNER_EXCLUSIONS)
    for profile in tier1["profiles"]:
        exclusions.update(f["cve_id"] for f in profile["findings"])

    async with get_session() as session:
        corpus = await load_noise_corpus(session, exclusions)

    if len(corpus) < noise_count * 2:
        raise ValueError(
            f"Noise corpus holds {len(corpus)} distinct CVEs; need at least "
            f"{noise_count * 2} to sample without heavy repetition across "
            f"profiles. Run the ingestion pipeline first."
        )

    profiles = []
    for profile in tier1["profiles"]:
        weakest = min(f["cvss_base"] for f in profile["findings"])
        noise = sample_noise(corpus, noise_count, weakest, rng)
        profiles.append(build_tier2_profile(profile, noise))
        logger.info(
            "Built tier-2 profile",
            extra={
                "profile_id": profile["profile_id"],
                "noise_count": len(noise),
                "weakest_chain_step_cvss": weakest,
            },
        )

    output = {
        "fixture_version": f"{tier1['fixture_version']}-tier2",
        "tier": 2,
        "derived_from": str(tier1_path),
        "noise_source": "vuln_records table — real scan data, not authored",
        "noise_count_per_profile": noise_count,
        "sampling_seed": seed,
        "purpose": (
            "Exercises select_findings_for_analysis and chain reasoning together. "
            "Chain steps must survive CWE-diversity selection against realistic "
            "volume before the model ever sees them."
        ),
        "verification_note": (
            "Noise entries originate from verified scan data and carry NVD values "
            "as ingested. The gate still applies: run evals.verify_fixture against "
            "this file before use."
        ),
        "scoring_thresholds": tier1["scoring_thresholds"],
        "profiles": profiles,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(output, indent=2) + "\n")
    logger.info(
        "Wrote tier-2 fixture",
        extra={"path": str(output_path), "profiles": len(profiles)},
    )
    print(f"\nWrote {len(profiles)} tier-2 profiles to {output_path}")
    print("Next: python -m evals.verify_fixture --fixture " + str(output_path) + "\n")


def main() -> int:
    """Entry point."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tier1",
        type=Path,
        default=Path("evals/fixtures/chain_labeled_set.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("evals/fixtures/chain_labeled_set_tier2.json"),
    )
    parser.add_argument("--noise-count", type=int, default=DEFAULT_NOISE_COUNT)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()

    if not args.tier1.exists():
        logger.error("Tier-1 fixture not found", extra={"path": str(args.tier1)})
        return 2

    try:
        asyncio.run(build(args.tier1, args.output, args.noise_count, args.seed))
    except ValueError as exc:
        logger.error("Tier-2 build failed", extra={"error": str(exc)})
        print(f"\nBuild failed: {exc}\n", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
