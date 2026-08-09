"""Integration test — full pipeline run with all external HTTP mocked, real postgres.

Root-cause note: all three clients import `httpx` and share the same module object.
Patching `*.httpx.AsyncClient` in multiple patches overwrites the same attribute —
the last patch wins. Fix: patch at the client-method level, not at the HTTP transport
level, so each patch targets a distinct symbol.

Run with: pytest tests/integration/ -v
Requires: docker compose up -d postgres redis
"""
import json
import pytest
from unittest.mock import AsyncMock, patch

pytestmark = pytest.mark.integration


def _tenable_findings(n: int = 3) -> list[dict]:
    cves = ["CVE-2021-44228", "CVE-2022-26134", None]
    findings = []
    for i in range(n):
        findings.append({
            "tenable_plugin_id": f"1000{i}",
            "asset_id": f"asset-{i:04d}",
            "asset_hostname": f"az-vm-web0{i}.yourdomain.local",
            "asset_ip": f"10.0.1.{20 + i}",
            "cve_id": cves[i],
            "plugin_name": f"Test Plugin {i}",
            "cvss_base_score": 9.8 - i,
            "cvss_vector": None,
        })
    return findings


def _nvd_result(score: float = 9.8) -> dict:
    return {
        "cvss_base_score": score,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    }


@pytest.fixture(autouse=True)
def reset_enrichment_caches():
    """Clear in-process caches so tests don't bleed into each other."""
    import src.clients.kev as kev_module
    import src.clients.nvd as nvd_module

    kev_module._kev_set = set()
    kev_module._kev_due_dates = {}
    kev_module._last_downloaded = None
    nvd_module._NVD_CACHE.clear()
    yield


@pytest.mark.asyncio
async def test_full_pipeline_dry_run(tmp_path, monkeypatch):
    """Full pipeline: Tenable → NVD → KEV → score → dry-run router → DB persist."""
    from src.config import settings

    log_path = str(tmp_path / "triage_output.jsonl")
    monkeypatch.setattr(settings, "dry_run", True)
    monkeypatch.setattr(settings, "triage_output_log", log_path)

    import src.clients.kev as kev_module

    kev_module._kev_set = {"CVE-2021-44228", "CVE-2022-26134"}
    kev_module._kev_due_dates = {"CVE-2021-44228": "2021-12-24", "CVE-2022-26134": "2022-06-06"}
    from datetime import datetime, timezone
    kev_module._last_downloaded = datetime.now(timezone.utc)

    from src.db.engine import AsyncSessionLocal
    from src.db.models import EnrichmentRun, VulnRecord
    from src.pipeline.enrichment import enrich, load_cmdb
    from src.pipeline.ingestor import ingest, persist_enrichment
    from src.pipeline.router import route
    from sqlalchemy import select

    load_cmdb()

    with (
        patch("src.pipeline.ingestor._tenable.fetch_vulnerabilities",
              new=AsyncMock(return_value=_tenable_findings(3))),
        patch("src.clients.nvd.NvdClient.get_cvss",
              new=AsyncMock(return_value=_nvd_result(9.8))),
    ):
        async with AsyncSessionLocal() as session:
            run = EnrichmentRun(status="RUNNING")
            session.add(run)
            await session.commit()

            findings = await ingest(session)
            assert len(findings) == 3

            enriched = []
            for f in findings:
                enriched_f = await enrich(f)
                routed_f = await route(enriched_f)
                await persist_enrichment(session, routed_f)
                enriched.append(routed_f)
            await session.commit()

            run.status = "SUCCESS"
            run.findings_ingested = len(findings)
            run.findings_enriched = len(enriched)
            await session.commit()

    # Verify rows in DB — filter by the test asset_id prefix so an already-
    # populated DB (from a live pipeline run) does not skew the count.
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(VulnRecord).where(VulnRecord.asset_id.like("asset-%"))
        )
        rows = result.scalars().all()
        assert len(rows) == 3

        kev_row = next(r for r in rows if r.cve_id == "CVE-2021-44228")
        assert kev_row.is_kev is True
        assert kev_row.priority_tier in ("HIGH", "CRITICAL")
        assert kev_row.base_composite_score is not None
        # base_composite_score is the immutable anchor. Chain-adjusted
        # score defaults to base when no chain analysis has run.
        assert kev_row.chain_adjusted_score == kev_row.base_composite_score

    # Verify dry-run log has entries for non-LOW findings
    with open(log_path) as f:
        entries = [json.loads(line) for line in f]
    assert len(entries) >= 1
    assert all(e["dry_run"] is True for e in entries)


@pytest.mark.asyncio
async def test_pipeline_upsert_idempotent(tmp_path, monkeypatch):
    """Running ingest twice produces no duplicate rows."""
    from src.config import settings

    monkeypatch.setattr(settings, "dry_run", True)
    monkeypatch.setattr(settings, "triage_output_log", str(tmp_path / "out.jsonl"))

    from src.db.engine import AsyncSessionLocal
    from src.db.models import VulnRecord
    from src.pipeline.ingestor import ingest
    from sqlalchemy import select, func

    findings = _tenable_findings(3)

    for _ in range(2):
        with patch("src.pipeline.ingestor._tenable.fetch_vulnerabilities",
                   new=AsyncMock(return_value=findings)):
            async with AsyncSessionLocal() as session:
                await ingest(session)

    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(func.count())
            .select_from(VulnRecord)
            .where(VulnRecord.asset_id.like("asset-%"))
        )
        count = result.scalar()

    assert count == 3  # not 6 — upsert is idempotent
