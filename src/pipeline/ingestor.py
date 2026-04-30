"""Tenable ingestion layer — fetch, normalize, and upsert to DB."""
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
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
                .returning(VulnRecord)
            )
            result = await session.execute(stmt)
            row = result.fetchone()
            if row:
                record_dict = {c.name: getattr(row[0], c.name) for c in VulnRecord.__table__.columns}
                upserted.append(record_dict)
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
