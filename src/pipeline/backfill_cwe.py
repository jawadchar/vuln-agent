"""Backfill vuln_records.cwe_id from NVD over distinct CVEs.

The Phase 1 NVD cache is in-process only and stored just the extracted CVSS
fields, so CWE is not local — each distinct CVE needs one NVD call. Operate
over distinct CVEs (not findings), then broadcast the CWE to every matching
row. Resumable: rows already carrying a cwe_id are skipped.

Usage:
    python -m src.pipeline.backfill_cwe

Runs to completion. Safe to interrupt and re-run.
"""

from __future__ import annotations

import asyncio
import logging

from sqlalchemy import select, update

from src.clients.nvd import NvdClient
from src.db.engine import AsyncSessionLocal
from src.db.models import VulnRecord

logger = logging.getLogger(__name__)


async def backfill() -> tuple[int, int]:
    """Populate cwe_id for every distinct CVE that does not have one yet.

    Returns:
        (cve_lookups_performed, rows_updated)
    """
    nvd = NvdClient()

    async with AsyncSessionLocal() as session:
        stmt = (
            select(VulnRecord.cve_id)
            .where(VulnRecord.cve_id.isnot(None), VulnRecord.cwe_id.is_(None))
            .distinct()
        )
        cve_ids = [row[0] for row in (await session.execute(stmt)).all()]

    logger.info("CVEs pending CWE backfill", extra={"count": len(cve_ids)})
    lookups = 0
    updated = 0

    for i, cve_id in enumerate(cve_ids, start=1):
        try:
            data = await nvd.get_cvss(cve_id)
        except Exception as exc:
            logger.error("NVD lookup failed", extra={"cve_id": cve_id, "error": str(exc)})
            continue

        lookups += 1
        cwe_id = data.get("cwe_id") if data else None
        if not cwe_id:
            # NVD has no CWE for this CVE — leave NULL per spec (excluded
            # from diversity grouping rather than defaulting to a placeholder).
            continue

        async with AsyncSessionLocal() as session:
            result = await session.execute(
                update(VulnRecord)
                .where(VulnRecord.cve_id == cve_id, VulnRecord.cwe_id.is_(None))
                .values(cwe_id=cwe_id)
            )
            await session.commit()
            updated += result.rowcount or 0

        if i % 10 == 0:
            logger.info(
                "Backfill progress",
                extra={"processed": i, "total": len(cve_ids), "updated": updated},
            )

    logger.info(
        "Backfill complete",
        extra={"cve_lookups": lookups, "rows_updated": updated},
    )
    return lookups, updated


def main() -> None:
    """Entry point."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    lookups, rows = asyncio.run(backfill())
    print(f"\nBackfill complete — {lookups} CVE lookups, {rows} rows updated.\n")


if __name__ == "__main__":
    main()
