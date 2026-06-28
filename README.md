# Vuln Triage Agent

An automated vulnerability triage pipeline that ingests findings from **Tenable.io**, enriches them with threat intelligence (CVSS, CISA KEV, EPSS), layers in asset criticality context, and produces prioritized, actionable output for a SOC or vulnerability management team.

Built as a learning project to demonstrate agentic pipeline design, async Python, and real-world security data integration.

---

## Problem Statement

Security teams using Tenable.io face a flood of raw vulnerability findings with no automated prioritization. Analysts spend hours manually cross-referencing CVSS scores, KEV lists, and asset context to decide what to patch first. This agent automates that entire correlation and routing workflow.

---

## Architecture

```
Tenable.io API
     │
     ▼
[Ingestion Worker]  ←── scheduled via Celery beat (hourly)
     │
     ▼
[Normalization Layer]  ←── maps raw Tenable response to VulnRecord schema
     │
     ▼
[Enrichment Pipeline]
  ├── NVD API v2         → CVSS v3.1 base score + vector
  ├── CISA KEV Feed      → is_kev flag + due_date
  ├── EPSS API           → exploit probability (0.0–1.0)
  └── Asset CMDB lookup  → criticality tier, internet_facing, owner
     │
     ▼
[Risk Scoring Engine]  ←── composite score formula (see below)
     │
     ▼
[Triage Router]
  ├── CRITICAL/HIGH → Jira ticket + Slack alert  (immediate)
  ├── MEDIUM        → Jira ticket                (SLA: 30 days)
  └── LOW/INFO      → DB log only                (unless KEV flagged)
     │
     ▼
[PostgreSQL]  ←── persistent storage, audit trail, idempotent upserts
```

---

## Tech Stack

| Layer            | Technology                                |
|------------------|-------------------------------------------|
| Language         | Python 3.12                               |
| API Framework    | FastAPI (async)                           |
| Database         | PostgreSQL 16 via SQLAlchemy async + asyncpg |
| Task Queue       | Celery + Redis                            |
| HTTP Client      | httpx (fully async, no `requests`)        |
| Data Sources     | Tenable.io API, NVD API v2, CISA KEV JSON |
| Enrichment       | EPSS API (first.org)                      |
| Ticketing Output | Jira REST API v3 (or dry-run log)         |
| Alerting         | Slack Webhooks (or dry-run log)           |
| Config/Secrets   | python-dotenv + environment variables     |
| Migrations       | Alembic                                   |
| Testing          | pytest + pytest-asyncio + pytest-httpx   |
| Containerization | Docker + docker-compose                   |

---

## Risk Scoring Formula

```
composite_score = (cvss_base × 0.30)
                + (epss_score × 10 × 0.25)    # normalized to 0–10
                + kev_bonus                    # +3.0 if in CISA KEV
                + asset_weight                 # Tier1=3.0, Tier2=2.0, Tier3=1.0, Tier4=0.5
```

Score is capped at **10.0**.

| Tier     | Score    | SLA        | Action                          |
|----------|----------|------------|---------------------------------|
| CRITICAL | ≥ 9.0    | 24–72 hrs  | Jira P1 + Slack @channel        |
| HIGH     | 7.0–8.9  | 7 days     | Jira P2 + Slack DM to owner     |
| MEDIUM   | 4.0–6.9  | 30 days    | Jira P3, no Slack               |
| LOW      | < 4.0    | 90 days    | DB log only (unless KEV)        |

**Hard override rules applied after scoring:**
1. Any CVE in the CISA KEV catalog → escalated to minimum **HIGH**
2. Tier 1 (crown jewel) asset + CVSS ≥ 7.0 → escalated to **CRITICAL**
3. EPSS ≥ 0.70 (top 30% exploit probability) → +1 tier upgrade

---

## Quick Start

### Prerequisites
- Docker + Docker Compose
- Python 3.12
- Tenable.io API credentials
- NVD API key (free at [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key))

### 1. Clone and configure

```bash
git clone https://github.com/YOUR_USERNAME/vuln-agent.git
cd vuln-agent
cp .env.example .env
# Edit .env — fill in TENABLE_ACCESS_KEY, TENABLE_SECRET_KEY, NVD_API_KEY
```

### 2. Start infrastructure

```bash
docker compose up -d postgres redis
```

### 3. Run database migrations

```bash
pip install -e ".[dev]"
alembic upgrade head
```

### 4. Populate your CMDB

Edit `data/assets.csv` with your actual asset hostnames and criticality tiers:

```
hostname,ip_address,criticality_tier,owner_team,internet_facing,environment
az-vm-web01.corp.local,10.0.1.20,1,platform,true,prod
az-vm-app01.corp.local,10.0.1.21,2,backend,false,prod
az-vm-db01.corp.local,10.0.1.22,1,data,false,prod
```

Tier 1 = crown jewel, Tier 2 = important, Tier 3 = standard, Tier 4 = dev/test.

### 5. Run the pipeline (dry-run mode)

With `DRY_RUN=true` (the default), the agent writes what *would* be Jira tickets to `logs/triage_output.jsonl` instead of calling real APIs:

```bash
python -c "
import asyncio
from src.pipeline.ingestor import ingest
from src.pipeline.enrichment import enrich, load_cmdb
from src.pipeline.router import route
from src.pipeline.ingestor import persist_enrichment
from src.db.engine import AsyncSessionLocal
from src.db.models import EnrichmentRun

async def run():
    load_cmdb()
    async with AsyncSessionLocal() as session:
        run = EnrichmentRun(status='RUNNING')
        session.add(run)
        await session.commit()
        findings = await ingest(session)
        for f in findings:
            enriched = await enrich(f)
            routed = await route(enriched)
            await persist_enrichment(session, routed)
        run.status = 'SUCCESS'
        run.findings_ingested = len(findings)
        await session.commit()
        print(f'Done — {len(findings)} findings ingested')

asyncio.run(run())
"
```

Inspect output: `cat logs/triage_output.jsonl | python -m json.tool`

### 6. Run the full stack via Docker

```bash
docker compose up
# FastAPI health endpoint: http://localhost:8000/health
# Pipeline runs automatically on schedule (hourly by default)
```

### 7. Enable real Jira + Slack

When ready to exit dry-run mode, set in `.env`:

```
DRY_RUN=false
JIRA_BASE_URL=https://yourcompany.atlassian.net
JIRA_API_TOKEN=your_token
JIRA_USER_EMAIL=you@yourcompany.com
JIRA_PROJECT_KEY=VULN
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

---

## Running Tests

```bash
# Unit tests only (no Docker needed)
pytest tests/unit/ -v

# Full suite including integration tests (requires Docker)
docker compose up -d postgres redis
alembic upgrade head
pytest tests/ -v
```

Current test status: **26/26 passing**.

---

## API Endpoints

| Method | Path       | Description                                       |
|--------|------------|---------------------------------------------------|
| GET    | `/health`  | Pipeline status, last run time, findings count    |
| GET    | `/runs`    | Last 10 enrichment run records                    |

Example:
```bash
curl http://localhost:8000/health | python -m json.tool
```

```json
{
  "status": "ok",
  "timestamp": "2026-06-27T10:00:00+00:00",
  "last_run": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "started_at": "2026-06-27T09:00:00+00:00",
    "status": "SUCCESS",
    "findings_ingested": 47
  }
}
```

---

## Project Structure

```
vuln-agent/
├── src/
│   ├── api/
│   │   └── main.py              # FastAPI app — /health, /runs
│   ├── clients/
│   │   ├── tenable.py           # Tenable.io async client + rate limiter
│   │   ├── nvd.py               # NVD API v2 client + 24h cache
│   │   ├── kev.py               # CISA KEV downloader + in-memory lookup
│   │   └── jira.py              # Jira REST v3 client + ticket builder
│   ├── pipeline/
│   │   ├── ingestor.py          # Fetch from Tenable, upsert to DB
│   │   ├── enrichment.py        # NVD + KEV + CMDB enrichment
│   │   ├── scoring.py           # Composite risk score formula
│   │   └── router.py            # Route to Jira/Slack or dry-run log
│   ├── db/
│   │   ├── engine.py            # Async SQLAlchemy session factory
│   │   └── models.py            # VulnRecord, EnrichmentRun, AssetCmdb
│   ├── worker/
│   │   ├── celery_app.py        # Celery app + beat schedule config
│   │   └── tasks.py             # Pipeline orchestrator task
│   └── config.py                # Pydantic settings from .env
├── tests/
│   ├── unit/
│   │   ├── test_scoring.py      # 8 tests — formula, overrides, caps
│   │   ├── test_kev.py          # 3 tests — lookup, miss, second CVE
│   │   ├── test_nvd.py          # 4 tests — CVSS parsing, cache, 404
│   │   ├── test_tenable.py      # 5 tests — pagination, normalize, upsert
│   │   └── test_router.py       # 4 tests — dry-run, LOW skip, dedup
│   └── integration/
│       └── test_pipeline.py     # 2 tests — full run + idempotent upsert
├── alembic/                     # DB migrations
├── data/
│   └── assets.csv               # CMDB — fill in your hostnames and tiers
├── logs/                        # triage_output.jsonl written here at runtime
├── Dockerfile                   # Multi-stage, non-root user
├── docker-compose.yml           # postgres + redis + app + worker + beat
├── pyproject.toml               # Dependencies, pytest config
└── .env.example                 # All required env vars with documentation
```

---

## Environment Variables

| Variable                | Required | Description                                    |
|-------------------------|----------|------------------------------------------------|
| `TENABLE_ACCESS_KEY`    | Yes      | Tenable.io API access key                      |
| `TENABLE_SECRET_KEY`    | Yes      | Tenable.io API secret key                      |
| `NVD_API_KEY`           | Yes      | NVD API key (free, higher rate limits)         |
| `DRY_RUN`               | No       | `true` = log to file instead of real APIs (default: `true`) |
| `TRIAGE_OUTPUT_LOG`     | No       | Path for dry-run output (default: `logs/triage_output.jsonl`) |
| `DATABASE_URL`          | Yes      | PostgreSQL async URL                           |
| `REDIS_URL`             | Yes      | Redis URL for Celery broker                    |
| `CMDB_CSV_PATH`         | No       | Path to assets CSV (default: `data/assets.csv`) |
| `PIPELINE_SCHEDULE_HOURS` | No     | How often to run ingestion (default: `1`)      |
| `JIRA_BASE_URL`         | Phase 2  | Jira instance URL                              |
| `JIRA_API_TOKEN`        | Phase 2  | Jira API token                                 |
| `JIRA_USER_EMAIL`       | Phase 2  | Jira user email                                |
| `JIRA_PROJECT_KEY`      | Phase 2  | Jira project key (e.g. `VULN`)                 |
| `SLACK_WEBHOOK_URL`     | Phase 2  | Slack incoming webhook URL                     |

---

## Roadmap

### Phase 1 — Core Pipeline (MVP) ✅
- [x] Tenable.io ingestion via Vulns Export API (bulk per-asset findings)
- [x] NVD API v2 enrichment (CVSS v3.1) with 24h in-process cache
- [x] CISA KEV enrichment with daily feed download
- [x] Composite risk scoring engine with override rules
- [x] Triage router with dry-run mode (log to JSONL)
- [x] PostgreSQL persistence with idempotent upserts
- [x] Celery worker + beat scheduler
- [x] FastAPI health endpoints
- [x] Multi-stage Dockerfile + full docker-compose stack
- [x] 26/26 tests passing (unit + integration)
- [x] Live run against real Tenable environment: **14,866 findings** — 131 HIGH (all CISA KEV), 490 MEDIUM, score range 2.00–7.94

### Phase 2 — Enrichment Depth (Planned)
- [ ] EPSS probability integration (first.org API)
- [ ] Full asset CMDB integration (ServiceNow or CSV)
- [ ] Slack alerting for CRITICAL/HIGH findings
- [ ] Jira ticket deduplication (check before creating)

### Phase 3 — Workflow & Operations (Planned)
- [ ] SLA tracking with overdue escalation
- [ ] Risk acceptance workflow (API endpoint)
- [ ] MITRE ATT&CK technique tagging per CVE
- [ ] Trend reporting (vuln count over time per team)

### Phase 4 — Advanced (Planned)
- [ ] Shodan exposure validation for internet-facing assets
- [ ] Patch availability auto-check (vendor advisory URLs from NVD)
- [ ] SOAR webhook output (Splunk SOAR / Palo Alto XSOAR)

---

## Design Decisions

| Decision | Rationale |
|---|---|
| EPSS over pure CVSS | CVSS measures severity, not exploitation likelihood. EPSS reflects real-world exploit activity — better signal for triage priority. |
| Async httpx everywhere | Tenable pagination requires many sequential API calls. Async allows concurrent enrichment without blocking. `requests` is not used anywhere. |
| Upsert on plugin_id + asset_id | Same vulnerability is re-scanned repeatedly. We update `last_seen`, not create duplicates. |
| Celery beat for scheduling | Independent worker scaling. Redis is already needed as an enrichment cache broker. |
| Default Tier 2 when CMDB unavailable | Tier 4 (lowest weight) default would under-triage critical assets during a CMDB outage. Tier 2 is a safe, conservative default. |
| KEV minimum HIGH override | CISA KEV means active exploitation in the wild. Low CVSS score is irrelevant — these must be treated as at least HIGH priority. |
| Method-level mocking in tests | All three API clients share the same `httpx` module import. Patching `AsyncClient` across multiple `with patch()` blocks overwrites the same attribute (last one wins). Method-level patching targets distinct symbols. |

---

## License

MIT
