"""Celery pipeline task and beat schedule."""
import asyncio
import logging
from datetime import datetime, timezone

from celery.schedules import crontab

from src.config import settings
from src.worker.celery_app import app

logger = logging.getLogger(__name__)


@app.task(bind=True, max_retries=3, default_retry_delay=60)
def run_pipeline(self) -> dict:
    """Full pipeline: ingest → enrich → score → route."""
    try:
        return asyncio.run(_run_pipeline_async())
    except Exception as exc:
        logger.error("Pipeline task failed", extra={"error": str(exc)})
        raise self.retry(exc=exc)


async def _run_pipeline_async() -> dict:
    from src.db.engine import AsyncSessionLocal
    from src.db.models import EnrichmentRun
    from src.pipeline.enrichment import enrich, load_cmdb
    from src.pipeline.ingestor import ingest
    from src.pipeline.router import route

    load_cmdb()

    async with AsyncSessionLocal() as session:
        run = EnrichmentRun(status="RUNNING", run_started_at=datetime.now(timezone.utc))
        session.add(run)
        await session.commit()
        await session.refresh(run)

        try:
            findings = await ingest(session)
            run.findings_ingested = len(findings)

            enriched = []
            for f in findings:
                enriched.append(await enrich(f))
            run.findings_enriched = len(enriched)

            tickets_created = 0
            for f in enriched:
                routed = await route(f)
                if routed.get("jira_status") == "CREATED":
                    tickets_created += 1

                # Persist enrichment results back to DB
                await _update_record(session, f)

            run.tickets_created = tickets_created
            run.status = "SUCCESS"

        except Exception as exc:
            run.status = "FAILED"
            run.error_summary = str(exc)
            logger.error("Pipeline run failed", extra={"run_id": str(run.id), "error": str(exc)})
            raise
        finally:
            run.run_finished_at = datetime.now(timezone.utc)
            await session.commit()

    logger.info(
        "Pipeline complete",
        extra={
            "ingested": run.findings_ingested,
            "enriched": run.findings_enriched,
            "tickets": run.tickets_created,
        },
    )
    return {
        "findings_ingested": run.findings_ingested,
        "findings_enriched": run.findings_enriched,
        "tickets_created": run.tickets_created,
    }


async def _update_record(session, record: dict) -> None:
    """Write enrichment + scoring results back to the VulnRecord row."""
    from sqlalchemy import update
    from src.db.models import VulnRecord

    stmt = (
        update(VulnRecord)
        .where(
            VulnRecord.tenable_plugin_id == record["tenable_plugin_id"],
            VulnRecord.asset_id == record["asset_id"],
        )
        .values(
            cvss_base_score=record.get("cvss_base_score"),
            cvss_vector=record.get("cvss_vector"),
            is_kev=record.get("is_kev", False),
            kev_due_date=record.get("kev_due_date"),
            epss_score=record.get("epss_score"),
            epss_percentile=record.get("epss_percentile"),
            asset_criticality=record.get("asset_criticality"),
            asset_internet_facing=record.get("asset_internet_facing", False),
            composite_score=record.get("composite_score"),
            priority_tier=record.get("priority_tier"),
            jira_ticket_key=record.get("jira_ticket_key"),
            jira_ticket_url=record.get("jira_ticket_url"),
            jira_status=record.get("jira_status", "NONE"),
        )
    )
    await session.execute(stmt)


# Beat schedule — configurable via PIPELINE_SCHEDULE_HOURS
app.conf.beat_schedule = {
    "run-pipeline": {
        "task": "src.worker.tasks.run_pipeline",
        "schedule": settings.pipeline_schedule_hours * 3600,
    }
}
