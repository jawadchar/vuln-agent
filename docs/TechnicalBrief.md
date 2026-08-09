# Vuln Triage Agent — Technical Brief

## What It Is

An automated vulnerability triage pipeline that ingests raw findings from Tenable.io, enriches them with threat intelligence and asset context, scores them with a composite risk formula, and routes them to Jira/Slack (or a dry-run log) based on priority tier. Built as a personal project to demonstrate agentic pipeline design, async Python patterns, and real-world security data integration.

**Problem it solves:** Enterprise vulnerability scanners generate tens of thousands of findings per scan. Raw CVSS scores don't reflect real-world exploitation risk or asset criticality, so analysts spend hours manually correlating scanner output with CISA KEV, EPSS, and asset context to decide what to patch first. This agent automates that entire correlation and routing workflow.

---

## Architecture

```
Tenable.io Exports API
        │
        ▼
[Ingestion Worker]  ← Celery beat, scheduled hourly
        │
        ▼
[Normalization Layer]  ← maps raw Tenable JSON → internal VulnRecord schema
        │
        ▼
[Enrichment Pipeline]  (parallel async fan-out)
    ├── NVD API v2         → CVSS v3.1 base score + vector
    ├── CISA KEV Feed      → is_kev flag + due_date
    ├── EPSS API           → exploit probability (0.0–1.0)  [Phase 2]
    └── CMDB CSV lookup    → criticality tier, internet_facing, owner
        │
        ▼
[Risk Scoring Engine]  ← composite formula + override rules
        │
        ▼
[Triage Router]
    ├── CRITICAL/HIGH → Jira ticket + Slack alert  (immediate)
    ├── MEDIUM        → Jira ticket                (SLA: 30 days)
    └── LOW/INFO      → DB log only                (unless KEV-flagged)
        │
        ▼
[PostgreSQL]  ← persistent storage, audit trail, idempotent upserts
```

---

## Tech Stack

| Layer            | Technology                                    |
|------------------|-----------------------------------------------|
| Language         | Python 3.12+                                  |
| API Framework    | FastAPI (async)                               |
| Database         | PostgreSQL 16 via SQLAlchemy async + asyncpg  |
| Migrations       | Alembic                                       |
| Task Queue       | Celery + Redis (broker + result backend)      |
| HTTP Client      | httpx (fully async — `requests` banned)       |
| Data Sources     | Tenable.io API, NVD API v2, CISA KEV JSON     |
| Ticketing        | Jira REST API v3 (Atlassian Document Format)  |
| Alerting         | Slack Webhooks                                |
| Config/Secrets   | python-dotenv + env vars                      |
| Testing          | pytest + pytest-asyncio + pytest-httpx        |
| Containerization | Docker + docker-compose (multi-stage build)   |

---

## Risk Scoring Formula

```
composite_score = (cvss_base × 0.30)
                + (epss_score × 10 × 0.25)   # normalized to 0–10 scale
                + kev_bonus                   # +3.0 if in CISA KEV
                + asset_weight                # Tier1=3.0, Tier2=2.0, Tier3=1.0, Tier4=0.5
```

Score capped at **10.0**.

| Tier     | Score    | SLA        | Action                          |
|----------|----------|------------|---------------------------------|
| CRITICAL | ≥ 9.0    | 24–72 hrs  | Jira P1 + Slack @channel        |
| HIGH     | 7.0–8.9  | 7 days     | Jira P2 + Slack DM to owner     |
| MEDIUM   | 4.0–6.9  | 30 days    | Jira P3, no Slack               |
| LOW      | < 4.0    | 90 days    | DB log only (unless KEV)        |

**Hard override rules applied after scoring:**
1. Any CVE in CISA KEV → escalated to minimum **HIGH** (active exploitation trumps CVSS)
2. Tier 1 (crown jewel) asset + CVSS ≥ 7.0 → escalated to **CRITICAL**
3. EPSS ≥ 0.70 (top 30% exploit probability) → +1 tier upgrade

---

## Key Design Decisions

| Decision | Rationale |
|---|---|
| **Tenable Exports API over Vulns list endpoint** | Bulk chunked export handles large datasets (14K+ findings) without pagination timeouts. |
| **Async httpx everywhere, no `requests`** | Enrichment fans out to 3+ APIs per finding. Async prevents blocking on I/O and enables concurrent per-finding enrichment. |
| **Upsert on `(tenable_plugin_id, asset_id)`** | Same vulnerability is re-scanned repeatedly. We update `last_seen`, never create duplicates. Idempotency is a hard requirement. |
| **KEV override to minimum HIGH** | CISA KEV listing means active exploitation in the wild. A low CVSS score is irrelevant if attackers are already using it. |
| **CMDB via CSV file (Phase 1)** | Training/lab environment has no ServiceNow. CSV is trivially editable and swappable for real CMDB integration later. |
| **Default Tier 2 when CMDB miss** | Tier 4 (lowest weight) default would under-triage critical assets during a CMDB outage. Tier 2 is a safe conservative default. |
| **Dry-run mode by default** | `DRY_RUN=true` writes full ticket payloads to `logs/triage_output.jsonl` instead of calling Jira/Slack. Safe to test against real Tenable data without spamming a real ticket queue. |
| **NVD 24h in-process cache** | NVD rate-limits to 50 requests/30s with API key. Repeated CVE lookups across scans hit cache, not the wire. |
| **Method-level mocking in tests** | All three API clients share the same `httpx` module import — patching `AsyncClient` at module level had a last-write-wins problem across test blocks. |

---

## Data Model (core tables)

- **`vuln_records`** — one row per unique (plugin_id, asset_id) pair. Holds CVE, CVSS, EPSS, is_kev, composite_score, priority_tier, first_seen, last_seen, jira_ticket_key, risk_acceptance metadata.
- **`enrichment_runs`** — audit trail of every pipeline run: start/end timestamp, status (RUNNING/SUCCESS/PARTIAL/FAILED), findings_ingested, tickets_created, errors.
- **`asset_cmdb`** — hostname, IP, criticality_tier, owner_team, internet_facing flag, environment tag, arbitrary tags JSONB.

---

## What This Run Produced (2026-08-04)

**Input:** live Tenable.io scan against a mixed Windows/Linux lab environment.

### Volume
- **11,009 findings ingested** this cycle
- **25,184 total VulnRecord rows** in DB (accumulated across all runs)
- Runtime: ~15 minutes end-to-end
- Exit status: SUCCESS

### Triage Output (`logs/triage_output.jsonl`)
- **99 HIGH-priority tickets** — all CVEs on the CISA KEV catalog
- **648 MEDIUM-priority tickets** — standard 30-day patching SLA
- **~10,262 LOW-priority findings** — DB-logged only, no ticket
- **0 CRITICAL** — no Tier 1 assets in the current lab CMDB with CVSS ≥ 7.0
- Composite score range across all tickets: **4.04 – 7.94**

### Threat-Intel Findings
- **232 KEV-flagged rows in DB** (all-time), 100% escalated to HIGH by the override rule
- Top KEV footprints across the environment:
  - **CVE-2013-3900** (WinVerifyTrust signature validation) — 67 Windows hosts
  - **CVE-2026-45498** and **CVE-2026-33825** — 53 hosts each
  - **CVE-2026-41091** — 43 hosts
  - **CVE-2021-34527** (PrintNightmare RCE) — 8 hosts
  - **CVE-2024-9680** (Firefox use-after-free) — highest composite score at 7.94
  - **CVE-2021-44228** (Log4Shell) — 1 host still exposed

### Data-Quality Observations Surfaced by the Run
- 35 tickets carry `cve_id: None` — these are plugin-based findings (STIG audit checks, config misconfigurations) with no assigned CVE. They still get scored via the plugin's own CVSS.
- One asset reported hostname `"<agent name>"` — a Tenable agent registered without a proper hostname. Data hygiene issue in the source, not the pipeline.
- Top hosts by HIGH-ticket count are all Windows lab/test boxes with backlogged patching (`local-agent-win`, `geniece-test-vm`, `DISA-STIG-Test-*`, `bear-win-vm`).

---

## Current Status

**Phase 1 (MVP): Complete**
- Tenable ingestion, NVD + KEV enrichment, scoring engine, dry-run router, PostgreSQL persistence, Celery scheduler, FastAPI health endpoints, full Docker stack.
- **26/26 tests passing** (unit + integration).
- Proven against real Tenable data at 14,866-finding scale.

**Phase 2 (Planned):** EPSS integration, real Jira/Slack outputs, ticket deduplication, full CMDB sync.

**Phase 3 (Planned):** SLA tracking with overdue escalation, MITRE ATT&CK tagging, risk acceptance workflow, trend reporting.

**Phase 4 (Planned):** Shodan exposure validation for internet-facing assets, patch availability auto-check, SOAR webhook output.

---

## Repo Structure (for context)

```
src/
├── api/main.py              # FastAPI — /health, /runs
├── clients/
│   ├── tenable.py           # Exports API client + rate limiter
│   ├── nvd.py               # NVD v2 client + 24h cache
│   ├── kev.py               # CISA KEV downloader
│   └── jira.py              # Jira REST v3 + ADF ticket builder
├── pipeline/
│   ├── ingestor.py          # Tenable fetch + DB upsert
│   ├── enrichment.py        # NVD + KEV + CMDB enrichment
│   ├── scoring.py           # Composite score + override rules
│   └── router.py            # Route to Jira/Slack or dry-run log
├── db/{engine.py, models.py}
└── worker/{celery_app.py, tasks.py}
```
