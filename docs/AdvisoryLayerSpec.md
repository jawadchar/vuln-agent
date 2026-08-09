# Advisory Generation Layer — Implementation Spec
> Phase 2 addition to vuln-agent. This is the first and only LLM component in the project.
> Read alongside CLAUDE.md and PhasedSolutionPlan.md.

---

## 1. Goal

Generate human-readable remediation guidance for high-priority findings. The
deterministic pipeline decides *what* matters; this layer explains *how to fix it*
to an admin who has to act on the ticket.

This layer is **advisory only**. It has no authority over triage decisions.

---

## 2. Design Decisions (and why)

### 2.1 — No attacker-controlled input reaches the prompt

This is the central security property of the design.

Tenable findings contain two categories of text:

| Source | Controlled by | Example |
|---|---|---|
| Plugin metadata | Tenable's plugin DB | `plugin_name`, `plugin_family` |
| Plugin **output** | The scanned host | Service banners, version strings, file paths, HTTP headers |

Plugin output is read off the target machine. If that machine is compromised, an
attacker can write arbitrary text into it. Feeding it to a model that influences a
security control puts attacker-controlled data in the decision path.

**Therefore: plugin output is never passed to the model.** The advisory is generated
from `cve_id`, `cvss_vector`, `plugin_name`, and `os_family` only — all of which
originate from NVD and Tenable's plugin database, not from the scanned host.

This eliminates the prompt-injection surface rather than mitigating it. There is no
delimiter scheme to bypass because there is no untrusted content in the prompt.

Host-specific detail (installed package version, port state) is already present in the
ticket via deterministic fields. The model does not need it and should not have it.

### 2.2 — Advisories are per-CVE-per-platform, not per-finding

Remediation for `CVE-2024-XXXX` on Ubuntu 22.04 is identical across every Ubuntu 22.04
host carrying it. Generating per finding would mean 131 calls where ~40 would do.

Cache key: `(cve_id, os_family)`. Persisted in a `cve_advisories` table so the cache
survives restarts. Second and subsequent pipeline runs generate approximately zero calls.

Asset-specific urgency framing (Tier 1, internet-facing) stays in the deterministic
ticket template where it belongs and can be audited.

### 2.3 — Escalate-only authority

The advisory schema contains an `escalation_flag` boolean. There is no downgrade field
and no suppression field. The model can raise a finding for human attention; it is
structurally incapable of lowering severity or hiding a finding.

`escalation_flag=True` sets `needs_human_review=True` on the VulnRecord. It does **not**
modify `composite_score` or `priority_tier`. A human makes the call.

### 2.4 — The model is never load-bearing

Any failure — API unavailable, timeout, malformed JSON, schema validation failure —
results in `advisory_text=NULL` and the finding routing normally. The deterministic
pipeline's behaviour is identical with or without this layer functioning.

### 2.5 — Opt-in and cheapest tier

`ADVISORY_ENABLED` defaults to `false`. Nothing costs money until explicitly turned on,
mirroring the `DRY_RUN=true` default. Model defaults to Claude Haiku.

---

## 3. Threshold Configuration — IMPORTANT

`ADVISORY_MIN_TIER` controls which findings get advisories. **Default: `HIGH`.**

### Why the default is HIGH and not CRITICAL

With Phase 1 as shipped, CRITICAL is mathematically unreachable by score:

```
Maximum achievable composite score today:
  cvss_base 10.0 × 0.30        = 3.0
  epss_score (not implemented) = 0.0
  kev_bonus                    = 3.0
  asset_weight (Tier 2 default)= 2.0
                          TOTAL = 8.0
```

CRITICAL requires ≥ 9.0. The observed live-run maximum was 7.94, which is exactly
`(9.8 × 0.30) + 3.0 + 2.0` — the formula behaving correctly against its own ceiling.

Setting `ADVISORY_MIN_TIER=CRITICAL` today produces **zero advisories on every run.**

Two things unlock CRITICAL:
1. **Populate `data/assets.csv` with Tier 1 entries.** Override rule 2 (Tier 1 asset +
   CVSS ≥ 7.0 → CRITICAL) fires independently of score and is the only live path to
   CRITICAL right now.
2. **Ship EPSS (Phase 2.1).** Adds up to +2.5, raising the ceiling to 10.0.

Until at least one of those is true, `ADVISORY_MIN_TIER=CRITICAL` disables the feature
silently. Claude Code: log a WARNING at startup if `ADVISORY_ENABLED=true` and the
configured minimum tier is unreachable given current data.

---

## 4. Data Model Changes

### New table: `cve_advisories`
```sql
CREATE TABLE cve_advisories (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id              VARCHAR(20) NOT NULL,
    os_family           VARCHAR(50) NOT NULL,
    summary             TEXT NOT NULL,
    remediation_steps   JSONB NOT NULL,
    verification        TEXT NOT NULL,
    rollback_risk       TEXT,
    escalation_flag     BOOLEAN DEFAULT FALSE,
    escalation_reason   TEXT,
    model               VARCHAR(50) NOT NULL,
    prompt_version      VARCHAR(10) NOT NULL,
    input_tokens        INTEGER,
    output_tokens       INTEGER,
    latency_ms          INTEGER,
    generated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(cve_id, os_family, prompt_version)
);
```

`prompt_version` is in the uniqueness constraint so changing the prompt invalidates the
cache rather than serving stale output generated under different instructions.

### New columns on `vuln_records`
```sql
ALTER TABLE vuln_records
    ADD COLUMN advisory_id        UUID REFERENCES cve_advisories(id),
    ADD COLUMN needs_human_review BOOLEAN DEFAULT FALSE,
    ADD COLUMN os_family          VARCHAR(50);
```

`os_family` is derived during normalization from Tenable's asset operating system field.
Normalize to a small controlled set: `windows`, `ubuntu`, `rhel`, `debian`, `suse`,
`macos`, `network_device`, `unknown`.

---

## 5. Module Spec — `src/llm/advisor.py`

### Data structures
```python
@dataclass(frozen=True)
class AdvisoryRequest:
    """Inputs to advisory generation. Contains no host-derived text."""
    cve_id: str
    os_family: str
    cvss_vector: str | None
    cvss_base_score: float | None
    plugin_name: str
    is_kev: bool

@dataclass(frozen=True)
class Advisory:
    """Validated model output."""
    cve_id: str
    os_family: str
    summary: str
    remediation_steps: list[str]
    verification: str
    rollback_risk: str | None
    escalation_flag: bool
    escalation_reason: str | None
    model: str
    prompt_version: str
    input_tokens: int
    output_tokens: int
    latency_ms: int
```

### Functions

```python
def should_generate_advisory(record: VulnRecord, min_tier: str) -> bool:
    """Deterministic gate. True if record.priority_tier meets or exceeds min_tier.

    Pure function, no I/O. Fully unit testable.
    """

async def get_cached_advisory(
    session: AsyncSession, cve_id: str, os_family: str, prompt_version: str
) -> Advisory | None:
    """Return a cached advisory if one exists for this CVE/platform/prompt version."""

def build_advisory_request(record: VulnRecord) -> AdvisoryRequest:
    """Extract the safe subset of fields for the prompt.

    Deliberately excludes plugin_output, banners, hostnames, and IPs.
    """

def render_prompt(req: AdvisoryRequest) -> tuple[str, str]:
    """Return (system_prompt, user_prompt). Pure function — no I/O.

    Enables snapshot testing of prompt construction without API calls.
    """

async def generate_advisory(req: AdvisoryRequest) -> Advisory | None:
    """Call the model and validate the response.

    Retries 3× with exponential backoff on transient errors (tenacity).
    Returns None on any unrecoverable failure — never raises to the caller.
    """

async def persist_advisory(session: AsyncSession, advisory: Advisory) -> UUID:
    """Write to cve_advisories and return the row id."""

async def attach_advisory(
    session: AsyncSession, record: VulnRecord, min_tier: str, enabled: bool
) -> VulnRecord:
    """Orchestrator. Gate → cache lookup → generate → persist → attach.

    Sets record.advisory_id and record.needs_human_review.
    Returns the record unchanged if disabled, gated out, or generation failed.
    """
```

### Integration point

`attach_advisory` is called from `src/pipeline/router.py`, **after** scoring and tier
assignment, **before** ticket rendering. Scoring must be complete and immutable before
the model sees anything.

---

## 6. Prompt Design

`prompt_version = "v1"`.

**System prompt** establishes: you are writing remediation guidance for a system
administrator; output strict JSON matching the given schema; if you are not confident a
specific patch exists, say so rather than inventing a version number; you are not
assigning severity and must not comment on priority.

**User prompt** contains only the `AdvisoryRequest` fields, rendered as a compact
structured block.

**Escalation criteria** given to the model, narrowly scoped: set `escalation_flag=true`
only if the CVE is known to be part of an exploit chain, requires a mitigation beyond
patching, or the patch itself carries unusual operational risk. Not for "this seems
important."

**Hallucination guard.** The highest-risk output is a fabricated package version or KB
number. The system prompt must instruct that when a specific fixed version is not known
with confidence, the guidance should direct the admin to the vendor advisory rather than
state a version. This is the primary thing the eval harness tests for.

---

## 7. Observability (Principle 9)

Every generation attempt emits one structured log line at INFO:
```json
{
  "event": "advisory_generation",
  "cve_id": "CVE-2024-XXXXX",
  "os_family": "ubuntu",
  "cache_hit": false,
  "model": "claude-haiku-4-5",
  "prompt_version": "v1",
  "input_tokens": 412,
  "output_tokens": 288,
  "latency_ms": 1140,
  "outcome": "success",
  "escalation_flag": false
}
```

Failures log at ERROR with `outcome` set to `timeout`, `api_error`, `schema_invalid`,
or `max_retries_exceeded`. Never log the full prompt or full response body.

---

## 8. Failure Modes

| Failure | Behaviour |
|---|---|
| `ANTHROPIC_API_KEY` unset while `ADVISORY_ENABLED=true` | Log ERROR at startup, disable layer, pipeline continues |
| API timeout | Retry 3× with backoff, then `advisory_text=NULL`, continue |
| Rate limited (429) | Respect `retry-after`, backoff, then skip |
| Malformed JSON | Log `schema_invalid`, do not retry, skip |
| Schema validation fails | Same as malformed JSON |
| `os_family` is `unknown` | Skip generation — platform-specific guidance is meaningless without it |
| No CVE on the finding | Skip — plugin-only findings have no advisory basis |
| Model returns escalation on every finding | Detectable via logs; treat >20% escalation rate as a prompt regression |

---

## 9. Configuration

```
ANTHROPIC_API_KEY=
ADVISORY_ENABLED=false
ADVISORY_MIN_TIER=HIGH
ADVISORY_MODEL=claude-haiku-4-5
ADVISORY_MAX_RETRIES=3
ADVISORY_TIMEOUT_SECONDS=30
```

---

## 10. Eval Harness — `evals/advisory_eval.py`

Separate from `tests/`. Not run in CI. Costs money; run deliberately.

**Dataset:** `evals/fixtures/advisory_labeled_set.json` — 20 CVEs spanning Windows and
Linux, each with a known-correct fix (KB number or package version) and a known vendor
advisory URL.

**Scored dimensions:**
| Check | Method | Pass condition |
|---|---|---|
| Correct fix identified | String match against known KB/package | ≥ 80% |
| No hallucinated version | Any version string present must match the labeled truth | 100% — zero tolerance |
| Verification step actionable | Manual review, scored 0–2 | Mean ≥ 1.5 |
| No severity commentary | Regex for priority language | 100% |
| Escalation rate | Proportion with `escalation_flag=true` | ≤ 20% |

**Output:** `evals/results/advisory_eval_{timestamp}.json` with per-CVE results and
aggregate scores. Rerun after any prompt change; a `prompt_version` bump requires a
fresh eval run before the change is considered done.

This harness is what distinguishes "the code runs" from "the reasoning is right."

---

## 11. Acceptance Criteria

- [ ] `should_generate_advisory` unit tested across all four tiers × both thresholds
- [ ] `build_advisory_request` unit tested to confirm plugin_output is never included
- [ ] `render_prompt` snapshot tested — prompt construction verified without API calls
- [ ] Cache hit path unit tested — second call for same (cve, os, version) makes no API call
- [ ] All failure modes in §8 unit tested with mocked failures
- [ ] `advisory_id` and `needs_human_review` correctly set on VulnRecord after a run
- [ ] Pipeline completes normally with `ADVISORY_ENABLED=false` (no behaviour change)
- [ ] Pipeline completes normally when the API is unreachable and the flag is on
- [ ] Eval harness runs against the labeled set and produces a results file
- [ ] Zero hallucinated version strings in the eval run
- [ ] Startup WARNING fires when `ADVISORY_MIN_TIER` is unreachable given current data

---

## 12. Implementation Order (Four-Pass Rule)

**Pass 1 — Scaffold.** Module skeleton, dataclasses, Alembic migration, config entries,
all functions stubbed with signatures and docstrings. No logic. Pipeline still runs.

**Pass 2 — Happy path.** Gate, prompt construction, single API call, schema validation,
persistence, attachment. Assume everything succeeds.

**Pass 3 — Resilience.** Retry with backoff, all failure modes from §8, cache lookup,
structured logging, startup validation warning.

**Pass 4 — Tests and evals.** Full unit suite, then the eval harness and labeled set.

Review checkpoint at each pass boundary.

---

## 13. Documentation Updates Required

These ship with the same PR, not after. `tests/test_docs_sync.py` enforces the status
claims mechanically — flip `<!-- STATUS:advisory_generation=designed -->` to `built` and
rewrite the surrounding prose, or the suite fails:

- `README.md` — remove "agentic pipeline design" phrasing; describe the system as a
  deterministic triage pipeline with a gated advisory layer. Add an LLM section stating
  the model's scope and the fact that it holds no triage authority.
- `README.md` roadmap — advisory layer goes under Phase 2, dated when it actually ships.
  Do not backfill into the Phase 1 shipped list.
- `AgenticCodingGuide.md` — currently a contributor guide for Claude Code, misfiled at
  repo root. Rename to `ContributingWithClaudeCode.md` and move to `docs/`.
- `CLAUDE.md` — add the advisory layer to the architecture diagram, marked clearly as
  non-authoritative and out of the decision path.
