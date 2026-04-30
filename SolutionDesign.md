# Solution Design — Vuln Triage Agent

## 1. Problem Statement
Security teams using Tenable.io face a high volume of raw vulnerability findings
with no automated prioritization. Analysts spend hours manually cross-referencing
CVSS scores, KEV lists, and asset context to decide what to work on first. This
agent automates that entire workflow.

---

## 2. Goals & Non-Goals

### Goals
- Ingest vulnerability findings from Tenable.io on a scheduled basis
- Enrich findings with CVSS v3.1, CISA KEV status, and EPSS probability
- Layer in asset criticality from internal CMDB to produce a composite risk score
- Route findings to Jira and Slack based on priority tier
- Maintain a persistent, queryable record of all findings and their triage history
- Be fully idempotent — re-running the pipeline on the same data produces the same result

### Non-Goals (Phase 1)
- Automated remediation or patching
- Vulnerability scanning (Tenable does this — we only consume its output)
- Full SOAR integration (future phase)
- User-facing web dashboard (future phase)

---

## 3. System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        EXTERNAL SOURCES                         │
│  Tenable.io API   NVD API v2   CISA KEV JSON   EPSS API (FIRST) │
└────────┬────────────────┬──────────────┬──────────────┬─────────┘
         │                │              │              │
         ▼                ▼              ▼              ▼
┌─────────────────────────────────────────────────────────────────┐
│                     INGESTION & ENRICHMENT                      │
│                                                                  │
│  ┌─────────────────┐    ┌──────────────────────────────────┐    │
│  │ Tenable Ingestor│───▶│        Enrichment Pipeline        │    │
│  │  (Celery task)  │    │  NVD lookup → KEV check →         │    │
│  └─────────────────┘    │  EPSS lookup → CMDB lookup        │    │
│                         └──────────────┬─────────────────── ┘    │
└────────────────────────────────────────┼────────────────────────┘
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────┐
│                      RISK SCORING ENGINE                         │
│         Composite Score = f(CVSS, EPSS, KEV, Asset Tier)         │
│         Assigns priority: CRITICAL / HIGH / MEDIUM / LOW         │
└────────────────────────────────────────┬────────────────────────┘
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────┐
│                        TRIAGE ROUTER                             │
│   CRITICAL/HIGH ──▶ Jira Ticket + Slack Alert                   │
│   MEDIUM        ──▶ Jira Ticket (SLA: 30 days)                  │
│   LOW           ──▶ DB log only (unless KEV flagged)             │
└────────────────────────────────────────┬────────────────────────┘
                                         │
                         ┌───────────────┴────────────┐
                         ▼                            ▼
                  ┌─────────────┐             ┌──────────────┐
                  │ PostgreSQL  │             │ Jira / Slack │
                  │  (storage)  │             │   (output)   │
                  └─────────────┘             └──────────────┘
```

---

## 4. Data Models

### VulnRecord (core finding table)
```sql
CREATE TABLE vuln_records (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenable_plugin_id   VARCHAR(20) NOT NULL,
    asset_id            VARCHAR(100) NOT NULL,
    asset_hostname      VARCHAR(255),
    asset_ip            INET,
    asset_criticality   INTEGER,        -- 1=highest, 4=lowest
    asset_internet_facing BOOLEAN DEFAULT FALSE,
    cve_id              VARCHAR(20),    -- e.g. CVE-2024-12345
    plugin_name         TEXT NOT NULL,
    cvss_base_score     NUMERIC(3,1),
    cvss_vector         VARCHAR(100),
    epss_score          NUMERIC(5,4),   -- 0.0000 to 1.0000
    epss_percentile     NUMERIC(5,4),
    is_kev              BOOLEAN DEFAULT FALSE,
    kev_due_date        DATE,
    composite_score     NUMERIC(4,2),
    priority_tier       VARCHAR(10),    -- CRITICAL/HIGH/MEDIUM/LOW
    first_seen          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active           BOOLEAN DEFAULT TRUE,
    jira_ticket_key     VARCHAR(30),    -- e.g. VULN-1234
    jira_ticket_url     TEXT,
    triage_notes        TEXT,
    risk_accepted       BOOLEAN DEFAULT FALSE,
    risk_accepted_by    VARCHAR(100),
    risk_accepted_date  TIMESTAMPTZ,
    risk_accepted_reason TEXT,
    UNIQUE(tenable_plugin_id, asset_id)
);
```

### EnrichmentRun (audit trail for pipeline runs)
```sql
CREATE TABLE enrichment_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_started_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    run_finished_at TIMESTAMPTZ,
    status          VARCHAR(20),    -- RUNNING/SUCCESS/PARTIAL/FAILED
    findings_ingested   INTEGER DEFAULT 0,
    findings_enriched   INTEGER DEFAULT 0,
    tickets_created     INTEGER DEFAULT 0,
    alerts_sent         INTEGER DEFAULT 0,
    error_summary   TEXT
);
```

### AssetCmdb (local CMDB cache)
```sql
CREATE TABLE asset_cmdb (
    asset_id        VARCHAR(100) PRIMARY KEY,
    hostname        VARCHAR(255),
    ip_address      INET,
    criticality_tier INTEGER NOT NULL,  -- 1=crown jewel, 2=important, 3=standard, 4=dev/test
    owner_team      VARCHAR(100),
    owner_email     VARCHAR(255),
    internet_facing BOOLEAN DEFAULT FALSE,
    environment     VARCHAR(30),    -- prod/staging/dev
    tags            JSONB,
    last_synced     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

## 5. External API Integration Details

### Tenable.io
- **Endpoint**: `GET /workbenches/vulnerabilities/info` (plugin detail)
- **Auth**: `X-ApiKeys: accessKey=; secretKey=`
- **Rate limit**: 200 req/min — implement token bucket
- **Pagination**: Use `offset` + `limit=100`, page until empty response
- **Key fields to pull**: plugin_id, asset.id, asset.hostname, asset.ipv4,
  severity, plugin.name, plugin.cve, plugin.cvss3_base_score

### NVD API v2
- **Endpoint**: `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE}`
- **Auth**: `apiKey` query param (free, but required for higher rate limits)
- **Rate limit**: 50 req/30s with API key — implement sleep between batches
- **Cache**: Store NVD responses in DB for 24h to avoid redundant calls

### CISA KEV
- **Source**: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Method**: Download full JSON once per day, load into memory as a set of CVE IDs
- **No auth required**

### EPSS (FIRST.org)
- **Endpoint**: `GET https://api.first.org/data/1.0/epss?cve={CVE}`
- **Auth**: None required
- **Response**: `epss` (probability 0.0–1.0), `percentile`
- **Batch**: Can query up to 30 CVEs per request via comma-separated list

---

## 6. Risk Scoring Logic

Priority tiers are determined by the composite score:

| Tier     | Score Range | SLA        | Action                        |
|----------|-------------|------------|-------------------------------|
| CRITICAL | 9.0 – 10.0  | 24–72 hrs  | Jira P1 + Slack @channel      |
| HIGH     | 7.0 – 8.9   | 7 days     | Jira P2 + Slack DM to owner   |
| MEDIUM   | 4.0 – 6.9   | 30 days    | Jira P3, no Slack             |
| LOW      | < 4.0       | 90 days    | DB log only (unless KEV)      |

**Override Rules (hard rules applied after scoring):**
1. Any CVE in CISA KEV is automatically escalated to minimum HIGH, regardless of score
2. Any finding on a Tier 1 (crown jewel) asset with CVSS ≥ 7.0 is escalated to CRITICAL
3. Any finding with EPSS ≥ 0.70 (top 30% exploitation probability) gets +1 tier upgrade

---

## 7. Jira Ticket Template

```
Summary: [PRIORITY] CVE-XXXX-XXXXX on {hostname} — {plugin_name}

Description:
| Field              | Value                    |
|--------------------|--------------------------|
| CVE                | {cve_id}                 |
| Asset              | {hostname} ({ip})        |
| Asset Criticality  | Tier {n}                 |
| CVSS v3.1 Score    | {cvss_base_score}        |
| EPSS Probability   | {epss_score} ({pct}%ile) |
| CISA KEV           | {Yes / No}               |
| KEV Due Date       | {date or N/A}            |
| Composite Score    | {composite_score}        |
| First Seen         | {first_seen}             |
| Asset Owner        | {owner_team} / {email}   |

Recommended Action:
Apply vendor patch per advisory. Verify with Tenable rescan after patching.

References:
- NVD: https://nvd.nist.gov/vuln/detail/{cve_id}
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
```

---

## 8. Phased Delivery Plan

### Phase 1 — Core Pipeline (MVP)
- [ ] Tenable.io ingestion worker
- [ ] VulnRecord normalization & DB persistence
- [ ] NVD + KEV enrichment
- [ ] Basic composite scoring (CVSS + KEV only, no EPSS yet)
- [ ] Jira ticket creation (no dedup yet)

### Phase 2 — Enrichment Depth
- [ ] EPSS integration
- [ ] Asset criticality from CMDB
- [ ] Ticket deduplication logic
- [ ] Slack alerting

### Phase 3 — Workflow & Operations
- [ ] Risk acceptance workflow (CLI or API endpoint)
- [ ] SLA tracking and overdue alerting
- [ ] Trend reports (vuln count over time per asset/team)
- [ ] MITRE ATT&CK technique tagging per CVE

### Phase 4 — Advanced (Post-MVP)
- [ ] Internet exposure enrichment (Shodan lookup for asset IPs)
- [ ] Patch availability auto-check (vendor advisories)
- [ ] Web dashboard (FastAPI + React)
- [ ] SOAR integration (Splunk SOAR / Palo Alto XSOAR)

---

## 9. Key Decisions Log

| Decision | Rationale |
|---|---|
| EPSS over pure CVSS | CVSS measures severity, not likelihood of exploitation. EPSS directly measures real-world exploit activity. Better signal for triage prioritization. |
| Async httpx over requests | Tenable pagination requires many sequential API calls. Async allows concurrent enrichment calls without blocking. |
| Upsert on plugin_id+asset_id | Same vuln can be re-scanned many times. We want to update `last_seen`, not create duplicates. |
| Celery beat for scheduling | Allows independent scaling of workers. Redis as broker is already needed for caching KEV data. |
| Default to Tier 2 if CMDB unavailable | Tier 4 (lowest) default would under-triage critical assets during CMDB outage. Tier 2 is safe default. |
