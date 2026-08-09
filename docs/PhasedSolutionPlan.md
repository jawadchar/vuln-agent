# Phased Solution Plan — Vuln Triage Agent
> Claude Code: Update checkboxes as tasks complete. Add notes under tasks if decisions were made.
> Never mark a task complete unless tests pass and the feature is reachable end-to-end.

---

## Environment Decisions (Locked)
| Item | Decision |
|---|---|
| Tenable | Real API — live credentials |
| Jira | Dry-run — log to `logs/triage_output.jsonl` |
| Slack | Dry-run — log to same file |
| CMDB | CSV file at `data/assets.csv` |
| Default DRY_RUN | `true` — user flips to `false` when ready for real integrations |

---

## Current Status
**Active Phase:** Phase 2 — Enrichment Depth (chain analysis built; EPSS, Slack, Jira dedup remain)
**Last Updated:** 2026-08-09
**Overall Progress:** Phase 1 complete; Phase 2 chain analysis layer shipped (task 2.5 below). Advisory generation is out of scope until chain evals have run.

---

## Phase 1 — Core Pipeline (MVP)
> Goal: A working end-to-end pipeline that ingests from Tenable, enriches with NVD + KEV,
> scores findings, and creates Jira tickets. No EPSS, no Slack yet. Fully containerized.

### 1.1 — Project Scaffold
- [x] Initialize project with `pyproject.toml` (Python 3.12, all deps pinned)
- [x] Create folder structure per AgenticCodingGuide.md
- [x] Set up `.env.example` with all required variables (DRY_RUN=true as default)
- [x] Create `data/assets.csv` with headers + 5 placeholder Azure VM rows and fill-in instructions
- [x] Create `logs/` directory with `.gitkeep` (triage_output.jsonl written here at runtime)
- [x] Set up `docker-compose.yml` with postgres + redis services
- [x] Verify `docker compose up` launches DB and Redis cleanly
- [x] Set up Alembic for migrations (`alembic init`)

### 1.2 — Database Layer
- [x] Define SQLAlchemy async models: VulnRecord, EnrichmentRun, AssetCmdb
- [x] Write Alembic initial migration (creates all tables)
- [x] Verify migration runs cleanly against local postgres
- [x] Write DB session factory (async engine + session)

### 1.3 — Tenable Ingestion
- [x] Build async Tenable API client (`src/clients/tenable.py`)
- [x] Implement paginated vulnerability fetch (offset/limit=100)
- [x] Implement token bucket rate limiter (200 req/min)
- [x] Map raw Tenable response to normalized VulnRecord dict
- [x] Implement upsert logic (plugin_id + asset_id composite key)
- [x] Write unit test: pagination logic with mocked HTTP
- [x] Write unit test: upsert does not create duplicates on re-run

### 1.4 — NVD Enrichment
- [x] Build async NVD API v2 client (`src/clients/nvd.py`)
- [x] Implement 24h DB cache for NVD responses (skip call if cached)
- [x] Implement exponential backoff for 429 rate limit responses
- [x] Extract CVSS v3.1 base score + vector string from response
- [x] Handle CVEs not found in NVD (set score=None, continue)
- [x] Write unit test: CVSS parsing from NVD response fixture

### 1.5 — CISA KEV Enrichment
- [x] Build KEV downloader (`src/clients/kev.py`)
- [x] Download full KEV JSON once per day, store in memory as set
- [x] Return is_kev=True + kev_due_date for matching CVE IDs
- [x] Write unit test: KEV lookup returns correct flag and date

### 1.6 — Risk Scoring Engine (Phase 1 — CVSS + KEV only)
- [x] Implement composite score formula (CVSS×0.30 + KEV bonus + asset_tier_weight)
- [x] Implement override rules (KEV → min HIGH; Tier 1 + CVSS≥7 → CRITICAL)
- [x] Assign priority tier from composite score thresholds
- [x] Default asset_criticality to Tier 2 when CMDB lookup unavailable
- [x] Write unit tests for: KEV override, Tier 1 escalation, score capping at 10.0

### 1.7 — Triage Router
- [x] Implement routing logic based on priority tier
- [x] Build async Jira REST v3 client (`src/clients/jira.py`)
- [x] Implement duplicate ticket check (query open tickets by CVE + asset_id)
- [x] Implement ticket creation with full template from SolutionDesign.md
- [x] Store jira_ticket_key back on VulnRecord after creation
- [x] Write unit test: duplicate check prevents second ticket on same finding

### 1.8 — Celery Worker + Pipeline Orchestration
- [x] Define Celery app with Redis broker
- [x] Create pipeline task: ingest → enrich → score → route (single orchestrator)
- [x] Create EnrichmentRun record at start, update status on finish/fail
- [x] Configure Celery beat schedule (hourly, configurable via env var)
- [x] Write integration test: full pipeline run with all external calls mocked

### 1.9 — FastAPI Health Endpoint
- [x] Create FastAPI app (`src/api/main.py`)
- [x] GET /health — returns pipeline status, last run time, last run findings count
- [x] GET /runs — returns last 10 EnrichmentRun records
- [x] No auth on these endpoints (internal only, Phase 1)

### 1.10 — Containerization
- [x] Write `Dockerfile` for the main app (multi-stage, non-root user)
- [x] Add app service to `docker-compose.yml`
- [x] Verify full stack (`docker compose up`) runs all services end-to-end
- [ ] Verify pipeline triggers and completes with test credentials

### Phase 1 Completion Gate
> Do NOT mark Phase 1 complete until all of the following are true:
- [x] All unit tests pass (`pytest`) — 26/26 including integration
- [x] Full pipeline runs end-to-end with real Tenable creds  — 14,866 findings ingested, 131 HIGH (all KEV), 490 MEDIUM, score range 2.00–7.94
- [x] Jira dry-run ticket written to logs/triage_output.jsonl (verified in integration test)
- [x] Docker compose up starts all services with no errors
- [x] `git log` shows clean, atomic commits per feature area

---

## Phase 2 — Enrichment Depth
> Goal: Add EPSS probability, real CMDB/asset criticality, Slack alerting,
> and Jira ticket deduplication. Scoring becomes fully multi-factor.

### 2.1 — EPSS Integration
- [ ] Build async EPSS client (`src/clients/epss.py`)
- [ ] Implement batch requests (up to 30 CVEs per call)
- [ ] Store epss_score + epss_percentile on VulnRecord
- [ ] Update scoring formula to include EPSS weight (×10×0.25)
- [ ] Implement EPSS ≥ 0.70 override rule (+1 tier upgrade)
- [ ] Write unit test: EPSS tier upgrade rule

### 2.2 — Asset CMDB Integration
- [ ] Define CMDB sync source (env var: CMDB_SOURCE=csv|servicenow|manual)
- [ ] Implement CSV-based CMDB loader as default (simple TSV file)
- [ ] Populate asset_cmdb table from source on startup + daily refresh
- [ ] Wire CMDB lookup into enrichment pipeline
- [ ] Write unit test: Tier 1 asset correctly retrieved from CMDB

### 2.3 — Slack Alerting
- [ ] Build Slack webhook client (`src/clients/slack.py`)
- [ ] Fire alert on CRITICAL and HIGH findings only
- [ ] Include: CVE, asset hostname, composite score, EPSS%, KEV status, Jira URL
- [ ] Write unit test: Slack payload structure matches expected format

### 2.4 — Jira Deduplication
- [ ] Before ticket creation, query Jira for open tickets with label vuln-agent-{cve_id}-{asset_id}
- [ ] Skip creation and log if open ticket exists; update last_seen on VulnRecord
- [ ] Write unit test: dedup check on repeated pipeline run

### 2.5 — Exploit Chain Analysis Layer (per docs/ChainAnalysisSpec.md)
- [x] Alembic 0002: cwe_id, composite_score → base_composite_score rename, chain columns, chain_analyses table
- [x] NVD client extracts CWE + falls back to unauthenticated on rejected API key
- [x] CWE backfill script over distinct CVEs (`src/pipeline/backfill_cwe.py`), resumable
- [x] `src/llm/chain_analyzer.py` — selection, hashing, gate, prompt, validation, apply
- [x] Every authority limit lives in `validate_chain_output`, not the prompt
- [x] `base_composite_score` immutable after chain layer runs — test enforces
- [x] Cache keyed on `(cve_set_hash, prompt_version)`, hits skip API calls
- [x] Aggregate chain-identification rate tracked in `get_run_stats()` (30% ceiling = prompt regression)
- [x] Structured `chain_analysis` log line per analysis
- [x] Unit tests: selection, hashing, should_analyze boundary, every §6 rule, apply scope, base immutability, prompt safety
- [x] Fixture gate wired into `evals/chain_eval.py` before fixture is read
- [x] Gate unit tests cover all 4 refusal conditions incl. mutated-byte case
- [x] README STATUS: chain_analysis=built, phase2=built
- [x] CLAUDE.md architecture diagram, env vars, and What NOT to Do updated
- [ ] Live eval run against tier-1 fixture (blocked: needs ANTHROPIC_API_KEY)
- [ ] Tier-2 fixture generation + eval (blocked on live tier-1 run first)
- [ ] Celery beat weekly fixture re-verification task
- [ ] `/health` reports fixture verification status
- [ ] llm_controls status flips to `tested` once evals/results/chain_eval_*.json exists

### Phase 2 Completion Gate
- [ ] All Phase 2 unit tests pass
- [ ] EPSS score visible on VulnRecord in DB
- [ ] Slack alert fires for CRITICAL test finding
- [ ] No duplicate Jira tickets on repeated runs

---

## Phase 3 — Workflow & Operations
> Goal: SLA tracking, risk acceptance, trend reporting, MITRE ATT&CK tagging.
> Agent becomes a program health monitor, not just a ticket machine.

### 3.1 — SLA Tracking
- [ ] Add sla_due_date field to VulnRecord (set at ticket creation based on tier)
- [ ] Daily Celery task: check for open tickets past SLA due date
- [ ] Fire Slack escalation to owner + flag in DB as sla_breached=True
- [ ] GET /sla-breaches FastAPI endpoint

### 3.2 — Risk Acceptance Workflow
- [ ] POST /vulns/{id}/accept — sets risk_accepted=True, stores reason + expiry
- [ ] Accepted findings excluded from SLA alerts and Slack notifications
- [ ] Daily job: re-activate expired risk acceptances (set is_active=True again)
- [ ] GET /vulns/{id} — shows acceptance status in response

### 3.3 — MITRE ATT&CK Tagging
- [ ] Download CVE-to-ATT&CK mapping JSON (MITRE publishes this)
- [ ] Add mitre_technique_ids (array) field to VulnRecord
- [ ] Tag each finding on enrichment
- [ ] GET /vulns?mitre_tactic=lateral-movement filtering support

### 3.4 — Trend Reporting
- [ ] Daily aggregation job writes to vuln_trends table (count by tier, by team)
- [ ] GET /reports/trends — returns weekly summary
- [ ] Weekly Slack digest (Monday 9am): open count by tier, top 5 overdue findings

### Phase 3 Completion Gate
- [ ] SLA breach alert fires for a manually aged test record
- [ ] Risk acceptance API sets correct fields and suppresses alert
- [ ] MITRE technique IDs populated on findings with known CVE mappings
- [ ] Trend data accumulates across two daily runs

---

## Phase 4 — Advanced Capabilities
> Goal: Shodan exposure validation, patch availability check, SOAR webhook output.

### 4.1 — Shodan Exposure Check
- [ ] Build Shodan API client (`src/clients/shodan.py`)
- [ ] For internet_facing assets, query Shodan by IP
- [ ] Store exposed_ports (JSON) on VulnRecord; upgrade tier if critical ports exposed
- [ ] Write unit test: tier upgrade on port 22/3389 exposure

### 4.2 — Patch Availability Check
- [ ] Query NVD references for vendor advisory URLs per CVE
- [ ] Set patch_available=True/False + patch_url on VulnRecord
- [ ] Add patch_available filter to GET /vulns

### 4.3 — SOAR Webhook Output
- [ ] On CRITICAL findings: POST enriched finding JSON to SOAR_WEBHOOK_URL env var
- [ ] Configurable: SOAR_ENABLED=true/false, SOAR_MIN_TIER=CRITICAL|HIGH
- [ ] Write unit test: SOAR payload structure

### Phase 4 Completion Gate
- [ ] Shodan data present on internet_facing VulnRecords in DB
- [ ] Patch availability flag correct for a known patched CVE
- [ ] SOAR webhook fires for CRITICAL test finding

---

## Notes & Decisions Log
> Claude Code: append decisions made during implementation here.

| Date | Decision | Reason |
|------|----------|--------|
| — | Initial architecture set | See SolutionDesign.md |
| 2026-04-30 | Python 3.14 on dev machine; asyncpg 0.31 pre-installed | asyncpg 0.30 pin in pyproject.toml won't build — use `asyncpg>=0.29` or install via docker |
| 2026-04-30 | NVD cache is in-process dict (not DB) for Phase 1 | Simpler; 24h TTL preserved per-process; Phase 2 can move to Redis if needed |
| 2026-04-30 | KEV feed fetched inside async with block | Bug fix: resp.json() must be called before httpx context closes |
| 2026-04-30 | Integration tests patch at method level, not httpx class | All clients share the same httpx module; patching AsyncClient across modules overwrites the same attribute — last patch wins. Method-level patching avoids this entirely |
| 2026-04-30 | kev_due_date stored as str from JSON feed | asyncpg requires datetime.date for DATE columns; added _parse_date() coercion in persist_enrichment |
| 2026-04-30 | persist_enrichment() moved from tasks.py to pipeline/ingestor.py | Makes it callable from both the Celery task and the integration test |
| 2026-08-09 | Combined chain-layer schema changes into one Alembic revision (0002) | Migration order still matches ChainAnalysisSpec §15 (cwe_id → rename → chain columns → table). One revision, one atomic upgrade. |
| 2026-08-09 | NVD_API_KEY probed at first request; falls back to unauthenticated on rejected key | NVD returns 404 with a bad key — indistinguishable from a missing CVE. One probe (200 without, 404 with) drops the key rather than silently marking every CVE not-found. Applies in both the production NvdClient and the eval verifier. |
| 2026-08-09 | Findings without an NVD CWE mapping store NULL | Per ChainAnalysisSpec §Pass 1: excluded from CWE-diversity grouping rather than defaulting to a placeholder class that would dominate selection. |
| 2026-08-09 | Verifier accepts fixture entries with `cwe_id: null` when NVD also has no CWE | Otherwise the fixture cannot faithfully represent CVEs like CVE-2021-34527 (no NVD-assigned CWE). |
| 2026-08-09 | Chain layer wired between scoring and routing via `chain_analyzer.analyze_all_assets` | Kept out of `scoring.py` — `tests/test_docs_sync.py::test_scoring_path_has_no_model_calls` enforces this at import time. |
