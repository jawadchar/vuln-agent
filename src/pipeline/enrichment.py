"""Enrichment pipeline — coordinates NVD, KEV, EPSS, and CMDB lookups."""
import csv
import logging
import os
from typing import Any

from src.clients.kev import KevClient
from src.clients.nvd import NvdClient
from src.config import settings
from src.pipeline.scoring import calculate_score

logger = logging.getLogger(__name__)

_nvd = NvdClient()
_kev = KevClient()

# In-process CMDB cache loaded from CSV once per run
_cmdb_cache: dict[str, dict[str, Any]] = {}


def load_cmdb() -> None:
    """Load asset CMDB from CSV into memory. Falls back gracefully if file missing."""
    global _cmdb_cache
    path = settings.cmdb_csv_path
    if not os.path.exists(path):
        logger.warning("CMDB CSV not found — defaulting all assets to Tier 2", extra={"path": path})
        return

    loaded: dict[str, dict[str, Any]] = {}
    try:
        with open(path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(filter(lambda r: not r.startswith("#"), f)):
                hostname = row.get("hostname", "").strip()
                if hostname:
                    loaded[hostname.lower()] = {
                        "criticality_tier": int(row.get("criticality_tier", 2)),
                        "owner_team": row.get("owner_team", ""),
                        "internet_facing": row.get("internet_facing", "false").lower() == "true",
                        "environment": row.get("environment", ""),
                    }
        _cmdb_cache = loaded
        logger.info("CMDB loaded", extra={"asset_count": len(_cmdb_cache)})
    except Exception as exc:
        logger.error("CMDB load failed", extra={"error": str(exc)})


def _lookup_cmdb(hostname: str | None) -> dict[str, Any]:
    """Return CMDB record for a hostname, or Tier 2 defaults if not found."""
    if hostname and hostname.lower() in _cmdb_cache:
        return _cmdb_cache[hostname.lower()]
    return {"criticality_tier": 2, "owner_team": "", "internet_facing": False, "environment": ""}


async def enrich(record: dict[str, Any]) -> dict[str, Any]:
    """Enrich a single VulnRecord dict with NVD, KEV, CMDB, and scoring data.

    Never raises — returns partial data on enrichment failures.
    """
    await _kev.ensure_loaded()

    cve_id: str | None = record.get("cve_id")

    # NVD enrichment
    if cve_id:
        try:
            nvd_data = await _nvd.get_cvss(cve_id)
            if nvd_data:
                record["cvss_base_score"] = nvd_data.get("cvss_base_score") or record.get("cvss_base_score")
                record["cvss_vector"] = nvd_data.get("cvss_vector") or record.get("cvss_vector")
                record["cwe_id"] = nvd_data.get("cwe_id") or record.get("cwe_id")
        except Exception as exc:
            logger.error("NVD enrichment error", extra={"cve_id": cve_id, "error": str(exc)})
    else:
        logger.warning("No CVE ID — skipping NVD lookup", extra={"plugin_id": record.get("tenable_plugin_id")})

    # KEV enrichment
    if cve_id:
        record["is_kev"] = _kev.is_kev(cve_id)
        due = _kev.get_due_date(cve_id)
        if due:
            record["kev_due_date"] = due
    else:
        record["is_kev"] = False

    # CMDB enrichment
    cmdb = _lookup_cmdb(record.get("asset_hostname"))
    record["asset_criticality"] = cmdb["criticality_tier"]
    record["asset_internet_facing"] = cmdb["internet_facing"]
    record["owner_team"] = cmdb["owner_team"]

    # Scoring
    score, priority = calculate_score(
        cvss_base=record.get("cvss_base_score"),
        epss_score=record.get("epss_score"),
        is_kev=record.get("is_kev", False),
        asset_criticality=record.get("asset_criticality"),
    )
    # base_composite_score is the deterministic anchor. Immutable after this
    # point — the chain layer writes to chain_adjusted_score, never back here.
    record["base_composite_score"] = score
    # Default chain_adjusted_score to the base until the chain layer runs.
    record["chain_adjusted_score"] = score
    record["priority_tier"] = priority

    logger.info(
        "Finding enriched",
        extra={
            "cve_id": cve_id,
            "score": score,
            "priority": priority,
            "is_kev": record["is_kev"],
        },
    )
    return record
