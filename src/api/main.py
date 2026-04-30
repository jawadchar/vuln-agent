"""FastAPI application — health and status endpoints."""
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.engine import get_session
from src.db.models import EnrichmentRun

logger = logging.getLogger(__name__)

app = FastAPI(title="Vuln Triage Agent", version="0.1.0")


@app.get("/health")
async def health(session: AsyncSession = Depends(get_session)) -> dict[str, Any]:
    """Returns pipeline status, last run time, and last run findings count."""
    result = await session.execute(
        select(EnrichmentRun).order_by(desc(EnrichmentRun.run_started_at)).limit(1)
    )
    last_run = result.scalar_one_or_none()

    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "last_run": {
            "id": str(last_run.id) if last_run else None,
            "started_at": last_run.run_started_at.isoformat() if last_run else None,
            "status": last_run.status if last_run else None,
            "findings_ingested": last_run.findings_ingested if last_run else 0,
        },
    }


@app.get("/runs")
async def list_runs(session: AsyncSession = Depends(get_session)) -> list[dict[str, Any]]:
    """Returns the last 10 EnrichmentRun records."""
    result = await session.execute(
        select(EnrichmentRun).order_by(desc(EnrichmentRun.run_started_at)).limit(10)
    )
    runs = result.scalars().all()
    return [
        {
            "id": str(r.id),
            "run_started_at": r.run_started_at.isoformat() if r.run_started_at else None,
            "run_finished_at": r.run_finished_at.isoformat() if r.run_finished_at else None,
            "status": r.status,
            "findings_ingested": r.findings_ingested,
            "findings_enriched": r.findings_enriched,
            "tickets_created": r.tickets_created,
            "error_summary": r.error_summary,
        }
        for r in runs
    ]
