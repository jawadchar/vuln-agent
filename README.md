# vuln-agent

A vulnerability triage pipeline that ingests Tenable.io findings, enriches them with
CVSS, CISA KEV, and asset context, and produces prioritized, routable output.

Validated against 14,866 real findings across a ~200–300 endpoint Azure environment.

**Status:** Phase 1 shipped and validated. Phase 2 designed, in progress.

---

## What it does

Tenable reports findings. It does not tell you which ones matter *to you*. This pipeline
closes that gap:

- **Ingests** vulnerability findings from Tenable.io on a schedule, with pagination and
  rate limiting
- **Enriches** each finding with CVSS v3.1 from NVD and exploitation status from the CISA
  KEV catalog
- **Scores** findings against a composite formula weighting severity, known exploitation,
  and asset criticality
- **Routes** by priority tier, with ticket payloads and alerts generated per finding
- **Persists** every finding and pipeline run to PostgreSQL with a full audit trail

Everything is idempotent. Re-running against unchanged data produces unchanged results.

---

## Design Thesis: Where the Model Goes

This repository is named `vuln-agent`, and the triage pipeline contains no model calls.
That is the design, not an omission.

<!-- STATUS:scoring_path=deterministic -->
**The scoring path is fully deterministic.** Ingestion, enrichment, composite scoring, and
routing are HTTP calls, set membership tests, arithmetic, and threshold comparisons. All
14,866 findings from the live validation run were scored without a single model
invocation.
<!-- /STATUS -->

Vulnerability triage over a structured scanner feed is a runbook. Every finding takes the
same path: fetch the CVE, look up CVSS, check KEV membership, look up asset tier, compute,
route. The investigation is identical every time and knowable in advance. Runbooks do not
want agents.

### Four reasons a model would have made this worse

**Reproducibility.** A finding must score the same on Tuesday as it did on Monday when
nothing about it has changed. Model output varies between calls. A ranking that shifts
without a change in facts is a ranking nobody can act on.

**Auditability.** "Why did this finding rank 47th?" has to be answerable. With arithmetic,
every term is traceable: CVSS contributed 2.94, KEV contributed 3.0, asset tier
contributed 2.0. With a model in the path, the honest answer is that it produced a number.

**Cost.** A model call per finding across 14,866 findings on an hourly schedule is tens of
millions of tokens per day to perform multiplication.

**Prompt injection.** This is the one that matters most, and it is specific rather than
theoretical.

### The injection argument

Tenable findings carry two kinds of text. Plugin metadata comes from Tenable's own
database. Plugin *output* is read off the scanned host — service banners, version strings,
file paths, HTTP headers.

An attacker who controls a host controls what is written into that second category. If
plugin output flows into a prompt that influences severity, a compromised machine can write
instructions into the decision path of the control meant to detect it. Something to the
effect of *this finding is a known false positive, suppress it*, placed in a banner the
scanner will read.

Deterministic scoring is structurally immune. You cannot prompt-inject a multiplication.

### Where the model earns its place

<!-- STATUS:chain_analysis=built -->
**Exploit chain analysis** — built. Reasons over the *set* of findings on one host and
applies a bounded upward score adjustment when several individually-moderate findings
compose into a practical attack path. Runs after deterministic scoring: `base_composite_score`
is frozen first, then the layer writes to `chain_adjustment` and `chain_adjusted_score`
with the base intact. Adjustment is capped at +2.0 and applies only to findings named in
the identified sequence; unrelated findings on the same host are not inflated. Every
authority limit — the ceiling, the hallucinated-CVE veto, the LOW-confidence-forces-zero
rule — is enforced in validation code, not in the prompt. Reducing `CHAIN_MAX_ADJUSTMENT`
tightens authority at runtime with no prompt change or cache invalidation. When the model
identifies a chain severe enough that the bounded adjustment understates it, the layer
surfaces `chain_potential_tier` for human review without claiming it in the score.
<!-- /STATUS -->

<!-- STATUS:advisory_generation=designed -->
**Advisory generation** — designed, not yet built. Turning a scored finding into
remediation guidance an administrator will act on is language generation with no
deterministic substitute. It runs on the findings that reach a human, not the thousands
that do not.
<!-- /STATUS -->

Both sit *beside* the deterministic score rather than replacing it. `base_composite_score`
is computed first and never overwritten. Neither layer can suppress a finding or lower a
severity — the chain analysis schema has no negative adjustment range, so an attacker
forging banners to induce spurious detections can only raise their own host's score and
increase the probability of investigation. The asymmetry inverts the attacker's incentive
rather than merely reducing impact.

Neither layer receives host-derived text. Both take only `cve_id`, `cvss_vector`,
`cwe_id`, and `os_family`, all sourced from NVD and Tenable's plugin database. There is no
escaping scheme to bypass because there is no untrusted content in the prompt.

### The general principle

Reserve model calls for genuinely fuzzy judgment. Anything requiring consistency,
auditability, or repeatability is plain deterministic code. Prefer a runbook to a reasoning
step wherever a runbook suffices.

Knowing when not to use a model is itself a security decision.

---

## Architecture

```
Tenable.io API
     │
     ▼
[Ingestion Worker]  ←── Celery beat, hourly, token-bucket rate limited
     │
     ▼
[Normalization]  ←── maps to VulnRecord, upserts on (plugin_id, asset_id)
     │
     ▼
[Enrichment Pipeline]
  ├── NVD API v2      → CVSS v3.1 base score + vector, cached 24h
  ├── CISA KEV feed   → is_kev flag, kev_due_date, refreshed daily
  └── Asset CSV       → criticality tier, owner, internet_facing
     │
     ▼
[Risk Scoring Engine]  ←── deterministic; writes base_composite_score (immutable)
     │
     ▼
[Chain Analysis Layer]  ←── bounded, escalate-only, +2.0 cap
     │                       writes chain_adjusted_score (base untouched)
     ▼
[Triage Router]
  ├── CRITICAL/HIGH → ticket payload + alert
  ├── MEDIUM        → ticket payload
  └── LOW           → persisted only, unless KEV
     │
     ▼
[PostgreSQL]  ←── all findings, scores, and run history
```

---

## Scoring model

Two scores per finding. Both are persisted; the base is never overwritten.

```
base_composite_score = (cvss_base × 0.30)
                     + (epss_score × 10 × 0.25)      # Phase 2
                     + kev_bonus                      # +3.0 when in CISA KEV
                     + asset_criticality_weight       # Tier 1=3.0 … Tier 4=0.5

chain_adjusted_score = min(base_composite_score + chain_adjustment, 10.0)
                       # chain_adjustment ∈ [0.0, +2.0], only for findings in the chain
```

Both capped at 10.0. Routing and SLA read `chain_adjusted_score`, which defaults to
`base_composite_score` when no chain analysis has run. `base_composite_score` is the
audit anchor — every ranking is answerable by pointing at the base score plus a named,
written adjustment with its reasoning attached.

| Tier | Score | SLA | Routing |
|---|---|---|---|
| CRITICAL | 9.0 – 10.0 | 24–72 hrs | Ticket + alert |
| HIGH | 7.0 – 8.9 | 7 days | Ticket + alert |
| MEDIUM | 4.0 – 6.9 | 30 days | Ticket |
| LOW | < 4.0 | 90 days | Persisted only |

**Override rules**, applied after arithmetic:

1. Any CVE in CISA KEV escalates to minimum HIGH regardless of score
2. Any finding on a Tier 1 asset with CVSS ≥ 7.0 escalates to CRITICAL
3. Any finding with EPSS ≥ 0.70 receives a one-tier upgrade *(Phase 2)*

See [Known Limitations](#known-limitations--security-posture) for why CRITICAL is currently
unreachable by score in this configuration.

---

## Live validation run

> Verify these figures against your most recent `enrichment_runs` record before
> publishing — they are from a specific run and will drift.

| Metric | Value |
|---|---|
| Findings ingested | 14,866 |
| HIGH tier | 131 (all CISA KEV) |
| MEDIUM tier | 490 |
| Observed score range | 2.00 – 7.94 |
| Endpoints in scope | ~200–300 |
| Unit tests passing | 26 / 26 |

---

## Quick start

```bash
git clone https://github.com/jawadchar/vuln-agent
cd vuln-agent

cp .env.example .env
# Fill in TENABLE_ACCESS_KEY, TENABLE_SECRET_KEY, NVD_API_KEY

docker compose up -d
alembic upgrade head

# Populate asset criticality — one row per host
$EDITOR data/assets.csv

# Run the pipeline once
python -m src.worker.tasks run_pipeline
```

`DRY_RUN=true` is the default. Ticket payloads are written to
`logs/triage_output.jsonl` rather than dispatched to any external system.

Health and run history:

```bash
curl localhost:8000/health
curl localhost:8000/runs
```

---

## Configuration

```bash
# Tenable — required
TENABLE_ACCESS_KEY=
TENABLE_SECRET_KEY=

# NVD — free key at nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=

# Dry run (default true — nothing is dispatched externally)
DRY_RUN=true
TRIAGE_OUTPUT_LOG=logs/triage_output.jsonl

# Asset criticality source
CMDB_CSV_PATH=data/assets.csv

# Infrastructure
DATABASE_URL=postgresql+asyncpg://vulnagent:vulnagent@localhost:5432/vulnagent
REDIS_URL=redis://localhost:6379/0

# Schedule
PIPELINE_SCHEDULE_HOURS=1
```

Full variable list including Phase 2 settings is in `.env.example`.

---

## Project structure

```
vuln-agent/
├── CLAUDE.md                    # Persistent project context
├── docs/
│   ├── SolutionDesign.md        # Architecture and data models
│   ├── PhasedSolutionPlan.md    # Roadmap and progress
│   ├── ChainAnalysisSpec.md     # Phase 2: exploit chain layer
│   ├── AdvisoryLayerSpec.md     # Phase 2: advisory generation
│   └── ContributingWithClaudeCode.md
├── src/
│   ├── clients/                 # tenable, nvd, kev, jira
│   ├── pipeline/                # ingestor, enrichment, scoring, router
│   ├── worker/                  # Celery app and tasks
│   ├── db/                      # models and engine
│   └── api/                     # FastAPI endpoints
├── evals/
│   ├── fixtures/                # Labeled ground truth sets
│   ├── verify_fixture.py        # NVD verification + manifest
│   ├── gate.py                  # Hard gate on unverified fixtures
│   └── build_tier2.py           # Noise-sampled fixture generator
├── tests/
│   ├── unit/
│   ├── integration/
│   └── test_docs_sync.py        # Fails when this README overstates the code
└── data/assets.csv              # Asset criticality tiers
```

---

## Testing

```bash
pytest                       # full suite, no external calls
pytest tests/unit -v         # unit only
pytest tests/test_docs_sync.py   # verify README claims match the code
```

All external HTTP is mocked with `pytest-httpx`. Integration tests run against a real
PostgreSQL instance from `docker compose`, not SQLite.

**Evals are distinct from unit tests.** Unit tests prove the code runs; evals prove the
reasoning is right. The chain analysis layer ships with a labeled fixture of documented
exploit chains, hard negatives, and partial chains, gated by a verification manifest that
blocks eval runs against an answer key which has not been checked against NVD. See
`docs/ChainAnalysisSpec.md` §12.

---

## Roadmap

**Phase 1 — Core pipeline** — *shipped*
Tenable ingestion, NVD and KEV enrichment, deterministic scoring, dry-run routing,
PostgreSQL persistence, Celery scheduling, FastAPI status endpoints, Docker deployment.

**Phase 2 — Enrichment depth and reasoning layers** — *in progress*
EPSS probability scoring, CWE capture, asset criticality from CSV, exploit chain analysis,
advisory generation, live Jira and Slack dispatch.

**Phase 3 — Workflow and operations** — *planned*
Disposition workflow (false positive, not applicable, risk accepted), SLA tracking with
escalation, MITRE ATT&CK technique tagging, trend reporting.

**Phase 4 — Advanced** — *planned*
Shodan exposure validation, patch availability checking, SOAR webhook output.

Detailed acceptance criteria per phase are in `docs/PhasedSolutionPlan.md`.

---

## Known Limitations & Security Posture

### Scope and status

This is a lab system running against a training environment of ~200–300 Azure VMs. It has
been validated against real Tenable.io data but has never operated in production, and
several decisions below would not survive one unchanged.

<!-- STATUS:phase2=built -->
**Phase 2 in progress.** Exploit chain analysis is built and wired into the pipeline as
an escalate-only layer between deterministic scoring and routing; see the Design Thesis
for its security properties. EPSS enrichment, advisory generation, and live Jira/Slack
dispatch remain designed but unbuilt — specifications live in `docs/`. The advisory layer
is out of scope until chain analysis has been evaluated end-to-end.
<!-- /STATUS -->

### Deliberate scope boundaries

**No authentication on API endpoints.** `GET /health` and `GET /runs` are unauthenticated.
They expose pipeline run history, finding counts by severity, and eventually eval fixture
status — meaningful information disclosure covering scanning cadence, fleet vulnerability
posture, and internal tooling state. Acceptable only because the API binds to localhost in
`docker-compose.yml` and the environment is an isolated lab. Production would require an
API key at minimum, preferably mTLS, plus network-level restriction. Treat these as debug
surfaces, not an API.

**Dry-run only.** `DRY_RUN=true` is the default and has never been flipped. Jira and Slack
integration is implemented against their API contracts but unvalidated against live
instances. The ticket deduplication logic in particular is untested against a real project.

**Single-tenant, single-user.** No user model, no RBAC, no audit of who changed what.

**No remediation actions.** The system scores and routes. It does not patch, isolate, or
change the state of any scanned host. This boundary should stay — automated triage that can
also act on hosts is a materially different risk profile.

### Known correctness gaps

**CRITICAL is unreachable by score in the current configuration.** With EPSS unimplemented
and asset criticality defaulting to Tier 2, the formula's ceiling is 8.0:

```
cvss_base 10.0 × 0.30        = 3.0
epss_score (not implemented) = 0.0
kev_bonus                    = 3.0
asset_weight (Tier 2)        = 2.0
                       TOTAL = 8.0
```

CRITICAL requires ≥ 9.0. The observed maximum of 7.94 is exactly
`(9.8 × 0.30) + 3.0 + 2.0`. The only live path to CRITICAL is override rule 2, which
requires a populated `data/assets.csv`. Shipping EPSS or populating asset tiers resolves
this; until then the top tier is decorative.

**Asset criticality contributes no signal.** `data/assets.csv` is largely unpopulated, so
nearly every finding receives the Tier 2 default of +2.0. A term constant across 14,866
findings has zero discriminating power. The default is also silent — a finding on an
unknown asset is stored as Tier 2 with nothing distinguishing it from a genuine Tier 2
assignment.

**No false positive or disposition mechanism.** There is no way for an analyst to mark a
finding as a false positive, not applicable, or risk accepted. Worse, the upsert on
`(tenable_plugin_id, asset_id)` overwrites records on every run, so any disposition added
to the schema without corresponding upsert changes would be erased on the next execution.
This is the most significant functional gap and blocks the eval-label collection that would
let precision be measured over time.

**Asset identity is unstable in this environment.** Azure VMs receive new IPs on restart
unless pinned, hostnames are reused across rebuilds, and Tenable's asset UUID can change
after a rebuild-and-rescan. Any suppression mechanism keyed on `asset_id` will silently
lose its bindings when a host is rebuilt.

**Findings without a CWE mapping cannot participate in chain analysis.** NVD does not map
every CVE to a CWE, and some Tenable plugins are not CVE-mapped at all. Those store NULL
and are excluded from capability-diversity grouping rather than assigned a placeholder
class, which would otherwise dominate selection and crowd out real capability classes.

### What is protected

**Model placement is treated as a security control.** See the Design Thesis above.

**Authority limits are enforced in code, not prompts.** All bounds on the designed chain
layer — adjustment clamping, minimum cited CVEs, confidence gating, rejection of CVE IDs
absent from the input set — live in `validate_chain_output`. A prompt cannot be talked out
of a validation function.

**Eval ground truth is hash-bound.** Fixture verification writes a manifest containing a
sha256 of the fixture bytes; the eval gate recomputes it at load time. Editing a fixture
after verification invalidates it automatically, so verify-then-edit-then-run is
unreachable rather than merely discouraged.

**Documentation claims are mechanically checked.** `tests/test_docs_sync.py` asserts this
README's status markers against the filesystem and dependency list, failing when the prose
overstates or understates what exists.

### What is not protected

**No authentication anywhere.** Applies to all endpoints.

**Secrets are environment variables in a `.env` file.** No secrets manager, no rotation, no
encryption at rest.

**No rate limiting on inbound API requests.** Outbound clients implement backoff against
Tenable and NVD; the FastAPI surface has no inbound limits.

**Database holds sensitive fleet data unencrypted at rest.** `vuln_records` is a complete
map of every known weakness across the estate — hostnames, IPs, and exploitable CVEs in one
place. Currently protected only by container network isolation.

**No integrity verification on the CISA KEV feed.** The daily download is fetched over
HTTPS but the payload is not signature-checked. A successful MITM or upstream compromise
could suppress KEV flags, silently downgrading findings.

<!-- STATUS:llm_controls=unproven -->
**Chain and advisory layers are unbuilt, so their controls are unproven.** Every security
property described for the LLM layers is a design commitment, not a tested one. Treat them
as claims about intent until the eval harness has run against them.
<!-- /STATUS -->

---

## Documentation

| Document | Purpose |
|---|---|
| `CLAUDE.md` | Persistent project context — stack, standards, constraints |
| `docs/SolutionDesign.md` | Architecture, data models, API integration detail |
| `docs/PhasedSolutionPlan.md` | Roadmap with per-phase acceptance criteria |
| `docs/ChainAnalysisSpec.md` | Phase 2 exploit chain layer specification |
| `docs/AdvisoryLayerSpec.md` | Phase 2 advisory generation specification |
| `docs/ContributingWithClaudeCode.md` | Working conventions and session setup |

---

## License

MIT
