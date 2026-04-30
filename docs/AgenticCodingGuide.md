# Agentic Coding Guide — Vuln Triage Agent
> This document tells Claude Code HOW to work on this project.
> Read this at the start of every session alongside CLAUDE.md.

---

## Session Startup Checklist
Every time Claude Code opens this project, do this first:
1. Read `CLAUDE.md` — refresh on project purpose, stack, and rules
2. Read `docs/PhasedSolutionPlan.md` — find the current active phase and first unchecked task
3. Run `docker compose ps` — verify which services are running
4. Run `pytest` — check current test state before touching anything
5. Read `git log --oneline -10` — understand recent changes
6. Begin work on the first unchecked task in the active phase

Never start coding without completing this checklist. Never skip a task in the plan.

---

## Folder Structure
```
vuln-agent/
├── CLAUDE.md
├── pyproject.toml
├── .env.example
├── .env                   ← never commit this
├── .gitignore
├── Dockerfile
├── docker-compose.yml
├── alembic.ini
├── alembic/
│   └── versions/
├── docs/
│   ├── SolutionDesign.md
│   ├── PhasedSolutionPlan.md
│   └── AgenticCodingGuide.md
├── src/
│   ├── __init__.py
│   ├── config.py          ← all env var loading, Settings class
│   ├── db/
│   │   ├── __init__.py
│   │   ├── engine.py      ← async engine + session factory
│   │   └── models.py      ← all SQLAlchemy ORM models
│   ├── clients/
│   │   ├── __init__.py
│   │   ├── tenable.py
│   │   ├── nvd.py
│   │   ├── kev.py
│   │   ├── epss.py        ← Phase 2
│   │   ├── jira.py
│   │   └── slack.py       ← Phase 2
│   ├── pipeline/
│   │   ├── __init__.py
│   │   ├── ingestor.py    ← Tenable fetch + normalize
│   │   ├── enrichment.py  ← orchestrates all enrichment clients
│   │   ├── scoring.py     ← composite score formula + overrides
│   │   └── router.py      ← triage routing, Jira + Slack dispatch
│   ├── worker/
│   │   ├── __init__.py
│   │   ├── celery_app.py  ← Celery app definition
│   │   └── tasks.py       ← pipeline task + beat schedule
│   └── api/
│       ├── __init__.py
│       └── main.py        ← FastAPI app + endpoints
└── tests/
    ├── __init__.py
    ├── conftest.py        ← shared fixtures (DB, mock HTTP)
    ├── unit/
    │   ├── test_scoring.py
    │   ├── test_kev.py
    │   ├── test_nvd.py
    │   └── test_router.py
    └── integration/
        └── test_pipeline.py
```

---

## How to Approach Each Task

### Pattern: Building a New Client (e.g. `src/clients/nvd.py`)
1. Define a `Settings`-sourced config at top (API key, base URL from `src/config.py`)
2. Create a class with `async with httpx.AsyncClient() as client:` context
3. Implement retry with exponential backoff on 429/503 responses
4. Return a typed dataclass or dict — never raw JSON
5. Write the unit test with `pytest-httpx` BEFORE marking task complete
6. Log all failures at ERROR with full context

### Pattern: Running the Full Pipeline Locally
```bash
# Start infrastructure
docker compose up -d postgres redis

# Apply migrations
alembic upgrade head

# Run pipeline once (manually, for testing)
python -m src.worker.tasks run_pipeline

# Or trigger via Celery worker
celery -A src.worker.celery_app worker --loglevel=info
celery -A src.worker.celery_app beat --loglevel=info
```

### Pattern: Adding a New DB Field
1. Add the field to the model in `src/db/models.py`
2. Generate migration: `alembic revision --autogenerate -m "add field name"`
3. Review the generated migration file — verify it looks correct
4. Apply: `alembic upgrade head`
5. Update any affected scoring/routing logic
6. Update `SolutionDesign.md` data model section if it's a significant field

### Pattern: Updating the Scoring Formula
1. Check `CLAUDE.md` — the formula is defined there as source of truth
2. Edit `src/pipeline/scoring.py`
3. Update the formula comment in `CLAUDE.md` to match
4. Run `pytest tests/unit/test_scoring.py` — all tests must pass
5. Add a new test for the specific scenario changed

---

## Commit Conventions
- One commit per logical unit of work (one client, one pipeline stage, one test suite)
- Format: `feat: add NVD client with 24h cache and backoff`
- Format: `fix: correct KEV override rule for borderline scores`
- Format: `test: add unit tests for scoring engine override rules`
- Format: `chore: update PhasedSolutionPlan Phase 1.4 complete`
- Never commit `.env` — it is gitignored

---

## Error Handling Rules (from CLAUDE.md, repeated for emphasis)
- All external HTTP calls: wrap in `try/except httpx.HTTPStatusError, httpx.RequestError`
- Log with: `logger.error("NVD enrichment failed", extra={"cve_id": cve_id, "status": e.response.status_code})`
- Continue pipeline on enrichment failures — partial data is better than no data
- If Jira is down, log ERROR and store jira_status="PENDING" on VulnRecord for retry
- Never raise unhandled exceptions inside a Celery task — it kills the worker

---

## Testing Rules
- All new code gets a test. No exceptions.
- Mock ALL external HTTP with `pytest-httpx` — never make real API calls in tests
- Fixture data lives in `tests/fixtures/` as JSON files (real sanitized API responses)
- Integration tests use a real local postgres (via docker compose) — not SQLite
- Run full test suite before marking ANY phase complete: `pytest -v`

---

## Updating the Plan
After completing each task:
1. Check the box in `docs/PhasedSolutionPlan.md`
2. If a decision was made (e.g. "used CSV for CMDB instead of ServiceNow"), log it in the Notes table
3. Commit: `chore: complete task 1.3 Tenable ingestion + tests`
4. Move to the next unchecked task

When a full phase is complete:
1. Verify all phase completion gate items are checked
2. Update "Current Status" at the top of PhasedSolutionPlan.md
3. Update "Active Phase" to the next phase

---

## Environment Setup for a New Machine
```bash
git clone <repo>
cd vuln-agent
cp .env.example .env
# Fill in .env with real credentials

pip install uv
uv sync

docker compose up -d
alembic upgrade head

pytest  # should pass with no real API calls needed
```

---

## Known Constraints & Gotchas
- Tenable API uses `accessKey`/`secretKey` header format — NOT Bearer token
- NVD API returns CVSS v3.1 under `metrics.cvssMetricV31[0].cvssData` — handle v2-only CVEs
- CISA KEV JSON uses `cveID` (capital ID) — not `cve_id`
- EPSS API returns string floats — cast to `float()` before storing
- Jira issue type name varies by project — use env var `JIRA_ISSUE_TYPE` (default: "Bug")
- Celery beat and worker must run as SEPARATE processes — they are not the same command
- asyncpg does not support SQLite — always use postgres for local dev (docker compose)
