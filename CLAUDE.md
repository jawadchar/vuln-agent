# Vuln Triage Agent — CLAUDE.md

## Project Purpose
Automated vulnerability triage pipeline that ingests findings from Tenable.io,
enriches them with CVSS scores, CISA KEV status, EPSS probability, and asset
criticality context, then produces prioritized, actionable output for the SOC/vuln
management team. The agent reduces manual triage time by automating the
correlation, scoring, and routing of vulnerabilities.

## Key Docs (Read Before Working)
- Architecture & Data Models: `/docs/SolutionDesign.md`
- Progress & Phase Tracking: `/docs/PhasedSolutionPlan.md`
- Agentic Workflow Patterns: `/docs/AgenticCodingGuide.md`

---

## Tech Stack
| Layer            | Technology                                      |
|------------------|-------------------------------------------------|
| Language         | Python 3.12                                     |
| API Framework    | FastAPI (async)                                 |
| Database         | PostgreSQL 16 (via asyncpg)                     |
| Task Queue       | Celery + Redis (for scheduled ingestion runs)   |
| Data Sources     | Tenable.io API, NVD API v2, CISA KEV JSON feed  |
| Enrichment       | EPSS API (first.org), MITRE ATT&CK TAXII        |
| Ticketing Output | Jira REST API v3                                |
| Alerting         | Slack Webhooks                                  |
| Config/Secrets   | python-dotenv + environment variables ONLY      |
| Testing          | pytest + pytest-asyncio                         |
| Containerization | Docker + docker-compose                         |

---

## Architecture Overview (short form)
```
Tenable.io API
     │
     ▼
[Ingestion Worker]  ←── scheduled via Celery beat
     │
     ▼
[Normalization Layer]  ←── maps to internal VulnRecord schema
     │
     ▼
[Enrichment Pipeline]
  ├── NVD API v2         → CVSS v3.1 base score, vector
  ├── CISA KEV Feed      → is_kev flag, due_date
  ├── EPSS API           → exploit probability score (0.0–1.0)
  └── Asset CMDB lookup  → criticality tier, internet_facing, owner
     │
     ▼
[Risk Scoring Engine]  ←── deterministic; writes base_composite_score (immutable)
     │
     ▼
[Chain Analysis Layer]  ←── Phase 2. Bounded (+2.0 cap) and escalate-only.
     │                      Reasons over the CVE set per asset; writes to
     │                      chain_adjustment / chain_adjusted_score. Base is
     │                      never overwritten. Runs only when
     │                      CHAIN_ANALYSIS_ENABLED=true (default: false).
     ▼
[Triage Router]
  ├── CRITICAL/HIGH → Jira ticket + Slack alert (immediate)
  ├── MEDIUM        → Jira ticket (SLA: 30 days)
  └── LOW/INFO      → logged to DB, no ticket unless KEV
     │
     ▼
[PostgreSQL]  ←── persistent storage for all findings, scores, audit trail
```

---

## Coding Standards & Rules

### General
- All external API calls MUST be async (use `httpx.AsyncClient`)
- Never use `requests` library — use `httpx` everywhere
- Never hardcode secrets, API keys, or hostnames — use `os.getenv()`
- All functions must have type hints
- Docstrings required on all public functions and classes

### Error Handling
- Wrap all external API calls in try/except with specific exception types
- Log failures at ERROR level with full context (asset_id, cve_id, source)
- If enrichment source is unavailable, continue pipeline with partial data — do NOT block the whole run
- Implement exponential backoff for rate-limited APIs (Tenable, NVD)

### Logging
- Use Python `logging` module, structured JSON output via `python-json-logger`
- INFO: normal pipeline events (ingested N findings, enriched CVE-XXXX)
- WARNING: partial enrichment, API degraded
- ERROR: failed ticket creation, DB write failure, auth errors
- Never log raw API keys or full HTTP response bodies

### Database
- Use Alembic for all schema migrations — never raw ALTER TABLE in code
- All DB operations through SQLAlchemy async ORM
- Every VulnRecord insert must be idempotent (upsert on tenable_plugin_id + asset_id)

### Testing
- Unit tests required for: risk scoring formula, CVSS parser, KEV lookup
- Integration tests required for: Tenable ingestion mock, Jira ticket creation mock
- Use `pytest-httpx` to mock all external HTTP calls in tests

---

## Risk Scoring Formula (Reference)
```
composite_score = (
    (cvss_base * 0.30) +
    (epss_score * 10 * 0.25) +    # normalized to 0–10 scale
    (kev_bonus) +                  # +3.0 if in CISA KEV
    (asset_criticality_weight)     # Tier 1=3.0, Tier 2=2.0, Tier 3=1.0, Tier 4=0.5
)
```
Final score is capped at 10.0. Scores ≥ 9.0 = CRITICAL, 7.0–8.9 = HIGH,
4.0–6.9 = MEDIUM, < 4.0 = LOW.

---

## Environment Variables Required
```
# --- Tenable (REQUIRED — real credentials) ---
TENABLE_ACCESS_KEY=
TENABLE_SECRET_KEY=

# --- NVD (get free key at nvd.nist.gov/developers/request-an-api-key) ---
NVD_API_KEY=

# --- Dry Run Mode (Phase 1 default = true) ---
DRY_RUN=true
TRIAGE_OUTPUT_LOG=logs/triage_output.jsonl

# --- Jira (leave blank in Phase 1 — not used when DRY_RUN=true) ---
JIRA_BASE_URL=
JIRA_API_TOKEN=
JIRA_USER_EMAIL=
JIRA_PROJECT_KEY=
JIRA_ISSUE_TYPE=Bug

# --- Slack (leave blank in Phase 1 — not used when DRY_RUN=true) ---
SLACK_WEBHOOK_URL=

# --- Infrastructure ---
DATABASE_URL=postgresql+asyncpg://vulnagent:vulnagent@localhost:5432/vulnagent
REDIS_URL=redis://localhost:6379/0

# --- CMDB ---
CMDB_CSV_PATH=data/assets.csv

# --- Pipeline Schedule ---
PIPELINE_SCHEDULE_HOURS=1

# --- Chain Analysis Layer (Phase 2, opt-in) ---
ANTHROPIC_API_KEY=
CHAIN_ANALYSIS_ENABLED=false
CHAIN_MIN_FINDINGS=2
CHAIN_MIN_SEVERITY=MEDIUM
CHAIN_MAX_FINDINGS_PER_PROMPT=40
CHAIN_MAX_ADJUSTMENT=2.0
CHAIN_MODEL=claude-haiku-4-5
CHAIN_PROMPT_VERSION=v1

# --- Fixture Verification (eval gate) ---
FIXTURE_VERIFICATION_MAX_AGE_DAYS=30
FIXTURE_VERIFICATION_SCHEDULE_DAYS=7
```

---

## Phase 1 Environment Decisions (Approved)
These decisions are locked for Phase 1. Do not deviate without updating this doc.

| Decision | Choice | Reason |
|---|---|---|
| CMDB source | CSV file (`data/assets.csv`) | Training/lab environment with Azure VMs — no enterprise CMDB |
| Jira | Dry-run mode — log to file only | Training environment — no real Jira instance |
| Slack | Dry-run mode — log to file only | Training environment — no real Slack workspace |
| Tenable | Real API — live credentials | User has confirmed Tenable.io access |
| Output log | `logs/triage_output.jsonl` | One JSON line per would-be ticket, human-readable |

### Dry-Run Behavior
When `DRY_RUN=true` (default for Phase 1), the triage router:
- Does NOT call Jira API
- Does NOT call Slack API
- Writes a full ticket payload to `logs/triage_output.jsonl` instead
- Logs: `[DRY RUN] Would create Jira ticket: {payload}`

Set `DRY_RUN=false` in `.env` to enable real Jira + Slack (Phase 2+).

### CMDB CSV Format
File: `data/assets.csv`
```
hostname,ip_address,criticality_tier,owner_team,internet_facing,environment
```
Tier 1 = crown jewel, Tier 2 = important, Tier 3 = standard, Tier 4 = dev/test.
Claude Code should create this file with placeholder Azure VM rows and instructions
for the user to fill in their actual VM hostnames and IPs.

---

## What NOT to Do
- Do NOT poll Tenable more than once per hour — respect rate limits
- Do NOT create duplicate Jira tickets — always check for existing open ticket by CVE+asset before creating
- Do NOT delete records — use `is_active=False` flag for resolved/accepted vulns
- Do NOT skip asset criticality lookup — if CMDB is unavailable, default to Tier 2 (not Tier 4)
- Do NOT change the composite score formula without updating this doc and tests
- Do NOT overwrite `base_composite_score` from any layer — it is the immutable audit anchor
- Do NOT put chain-layer authority limits into the prompt — they live in `validate_chain_output` so `CHAIN_MAX_ADJUSTMENT` can be tightened at runtime without a prompt change
- Do NOT feed plugin_output, banners, hostnames, or IPs into the chain analysis prompt — inputs are CVE, CVSS vector, CWE only
