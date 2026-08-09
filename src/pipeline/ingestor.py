"""Tenable ingestion layer — fetch, normalize, upsert, and persist enrichment."""
import logging
from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from src.clients.tenable import TenableClient
from src.db.models import VulnRecord

logger = logging.getLogger(__name__)

_tenable = TenableClient()


async def ingest(session: AsyncSession) -> list[dict[str, Any]]:
    """Fetch all findings from Tenable, upsert to DB, return normalized list."""
    raw_findings = await _tenable.fetch_vulnerabilities()
    upserted = []
    now = datetime.now(timezone.utc)

    for f in raw_findings:
        try:
            stmt = (
                pg_insert(VulnRecord)
                .values(
                    tenable_plugin_id=f["tenable_plugin_id"],
                    asset_id=f["asset_id"],
                    asset_hostname=f.get("asset_hostname"),
                    asset_ip=f.get("asset_ip"),
                    cve_id=f.get("cve_id"),
                    plugin_name=f.get("plugin_name", ""),
                    cvss_base_score=f.get("cvss_base_score"),
                    cvss_vector=f.get("cvss_vector"),
                    first_seen=now,
                    last_seen=now,
                    is_active=True,
                )
                .on_conflict_do_update(
                    constraint="vuln_records_tenable_plugin_id_asset_id_key",
                    set_={
                        "last_seen": now,
                        "is_active": True,
                        "asset_hostname": f.get("asset_hostname"),
                        "asset_ip": f.get("asset_ip"),
                        "cvss_base_score": f.get("cvss_base_score"),
                        "cvss_vector": f.get("cvss_vector"),
                    },
                )
            )
            await session.execute(stmt)
            upserted.append(f)
        except Exception as exc:
            logger.error(
                "DB upsert failed",
                extra={
                    "plugin_id": f.get("tenable_plugin_id"),
                    "asset_id": f.get("asset_id"),
                    "error": str(exc),
                },
            )

    await session.commit()
    logger.info("Ingestion complete", extra={"upserted": len(upserted)})
    return upserted


async def persist_enrichment(session: AsyncSession, record: dict[str, Any]) -> None:
    """Write enrichment + scoring results back to the VulnRecord row."""
    stmt = (
        update(VulnRecord)
        .where(
            VulnRecord.tenable_plugin_id == record["tenable_plugin_id"],
            VulnRecord.asset_id == record["asset_id"],
        )
        .values(
            cvss_base_score=record.get("cvss_base_score"),
            cvss_vector=record.get("cvss_vector"),
            cwe_id=record.get("cwe_id"),
            is_kev=record.get("is_kev", False),
            kev_due_date=_parse_date(record.get("kev_due_date")),
            epss_score=record.get("epss_score"),
            epss_percentile=record.get("epss_percentile"),
            asset_criticality=record.get("asset_criticality"),
            asset_internet_facing=record.get("asset_internet_facing", False),
            base_composite_score=record.get("base_composite_score"),
            priority_tier=record.get("priority_tier"),
            chain_adjustment=record.get("chain_adjustment", 0.0),
            chain_adjusted_score=record.get("chain_adjusted_score", record.get("base_composite_score")),
            chain_analysis_id=record.get("chain_analysis_id"),
            chain_potential_tier=record.get("chain_potential_tier"),
            jira_ticket_key=record.get("jira_ticket_key"),
            jira_ticket_url=record.get("jira_ticket_url"),
            jira_status=record.get("jira_status", "NONE"),
        )
    )
    await session.execute(stmt)


def _parse_date(value: "str | date | None") -> "date | None":
    if value is None or isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None
