# Exploit Chain Analysis Layer — Implementation Spec
> Phase 2 addition to vuln-agent. Second LLM component, and the only one that
> influences scoring. Read alongside AdvisoryLayerSpec.md and CLAUDE.md.

---

## 1. Goal

The deterministic scoring engine evaluates every finding in isolation. It has no
mechanism to recognise that several individually-moderate findings on the same host
combine into a complete attack path.

This layer reasons over the *set* of findings per asset, identifies plausible exploit
chains, and applies a bounded upward adjustment to the findings that participate in
the chain. Where the chain is severe enough that the bounded adjustment understates it,
the layer surfaces a **potential tier** for human review without claiming it in the score.

**Example the formula cannot express:** an info disclosure at 5.1, a local privilege
escalation at 6.7, and an outdated service with known RCE at 7.2 on one host. Each is
routine. Together they are leak credentials → execute code → escalate to SYSTEM.

---

## 2. Why this is permitted inside the scoring path

The advisory layer is kept out of the decision path entirely. This layer is inside it,
so it needs a stronger justification than "the model is helpful here."

### 2.1 — The deterministic score is preserved, never replaced

`base_composite_score` is computed exactly as today and is immutable. The chain layer
writes to a separate `chain_adjusted_score` field. Both are persisted. Every audit
question of the form *why did this rank here* is answerable by pointing at the base
score plus a named, written adjustment with its reasoning attached.

### 2.2 — No host-derived text reaches the prompt

Input is CVE IDs, CVSS vectors, and CWE identifiers only. All originate from NVD.
Plugin output, banners, hostnames, and IPs are excluded, exactly as in the advisory
layer. There is no untrusted content in the prompt, so there is no delimiter scheme
to bypass.

### 2.3 — Injection is self-defeating, not merely mitigated

An attacker with control of a host can forge version banners and cause spurious CVE
detections. That injects additional CVEs into the analysed set.

Because the adjustment schema has **no negative range**, the only reachable outcome is
raising the host's score and increasing the probability it is investigated. Suppression
would require preventing Tenable from detecting real findings — a scanner evasion
problem that exists identically with or without this layer.

The asymmetry does not reduce the impact of the attack. It inverts the attacker's
incentive. This property must survive any future modification to this layer.

### 2.4 — Bounded influence

Adjustment is capped at **+2.0** and applies only to findings named in the chain
sequence, not to every finding on the asset. The deterministic score remains the
dominant term in all cases.

---

## 3. Volume and Caching

Environment: ~200–300 endpoints, 14,866 total findings, 131 HIGH + 490 MEDIUM.

Assets carrying 2+ findings at MEDIUM or above: estimated 100–200.

**Cache key is `sha256(sorted(cve_ids))` — not asset_id.** Azure VMs built from a small
number of base images will produce recurring CVE sets across many hosts. Two hosts with
identical finding sets receive identical analysis from one generation.

Estimated first-run generations after caching: 30–60. Subsequent runs: near zero until
the fleet's patch state changes.

---

## 4. Gating and Input Selection

### 4.1 — Asset gate (which assets get analysed)
An asset is analysed if it carries **≥ 2 findings at MEDIUM or above**. Single-finding
assets have nothing to chain.

### 4.2 — Finding selection (what goes into the prompt)

Critically, the *input* is not gated at MEDIUM+. Chain entry points are frequently LOW
severity — information disclosure, weak file permissions, verbose error handling. Feeding
only MEDIUM+ findings removes the first link of most chains.

A chain requires *diverse capability*, not *many instances of one capability*. Forty
Chrome RCEs are worth less to this analysis than ten findings spanning ten CWE classes.

**Selection algorithm** (deterministic, unit tested):
```
1. Take all findings on the asset that have a CVE ID.
2. Always include every KEV-flagged finding, regardless of steps 3–5.
3. Group remaining findings by CWE.
4. Within each CWE group, sort by CVSS descending, keep top 3.
5. Round-robin across CWE groups until 40 findings are selected or groups exhaust.
```

Cap of 40 keeps the prompt near ~1,500 tokens.

---

## 5. Bounded Adjustment and Potential Tier

Two distinct outputs with two distinct authorities.

| Field | Authority | Effect |
|---|---|---|
| `score_adjustment` | Bounded, 0.0 to +2.0 | Modifies `chain_adjusted_score`; drives routing and SLA |
| `chain_potential_tier` | Display only | Appears in ticket body; sets `needs_human_review`; drives nothing |

`chain_adjusted_score = min(base_composite_score + score_adjustment, 10.0)`

Adjustment applies **only to findings whose CVE appears in `chain_cve_sequence`**. A
chain identified in one part of the host does not inflate unrelated findings.

`chain_potential_tier` exists for the case where a low-scored finding is the entry point
of a severe chain. A 5.1 info disclosure adjusted to 7.1 is HIGH by score, but if it
opens a complete unauthenticated-to-SYSTEM path, the ticket should say so. The human
decides whether to treat it as CRITICAL; the pipeline does not.

When `chain_potential_tier` exceeds the tier implied by `chain_adjusted_score`, set
`needs_human_review = True`.

### Note on CRITICAL reachability
Base ceiling today is 8.0. With a +2.0 chain adjustment the ceiling becomes 10.0, which
makes CRITICAL reachable by score for the first time — and reachable for a *documented*
reason with named CVEs and written reasoning, rather than as an artifact of weight tuning.

---

## 6. Model Output Discipline

These rules are enforced in validation code, not left to the prompt.

| Rule | Enforcement |
|---|---|
| Any `score_adjustment > 0` requires `chain_cve_sequence` with ≥ 2 CVE IDs | Reject to 0.0 if violated |
| Every CVE in `chain_cve_sequence` must appear in the input set | Reject entire analysis if violated (hallucinated CVE) |
| `confidence == LOW` forces `score_adjustment = 0.0` | Narrative retained as a note |
| `score_adjustment` clamped to `[0.0, 2.0]` | Values outside range clamped, logged at WARNING |
| `capability_progression` must have one entry per chain step | Reject to 0.0 if mismatched |

A hallucinated CVE ID invalidates the whole analysis rather than being silently dropped.
If the model invented one link, the reasoning about the others is not trustworthy.

---

## 7. Data Model

### New table: `chain_analyses`
```sql
CREATE TABLE chain_analyses (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_set_hash           VARCHAR(64) NOT NULL,
    cve_set                JSONB NOT NULL,
    chain_identified       BOOLEAN NOT NULL DEFAULT FALSE,
    chain_narrative        TEXT,
    chain_cve_sequence     JSONB,
    capability_progression JSONB,
    confidence             VARCHAR(10),
    score_adjustment       NUMERIC(3,2) NOT NULL DEFAULT 0.0,
    potential_tier         VARCHAR(10),
    validation_rejections  JSONB,
    model                  VARCHAR(50) NOT NULL,
    prompt_version         VARCHAR(10) NOT NULL,
    input_tokens           INTEGER,
    output_tokens          INTEGER,
    latency_ms             INTEGER,
    generated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(cve_set_hash, prompt_version)
);
```

`validation_rejections` records which §6 rules fired. This is the primary signal for
detecting prompt regression.

### New columns on `vuln_records`
```sql
ALTER TABLE vuln_records
    RENAME COLUMN composite_score TO base_composite_score;

ALTER TABLE vuln_records
    ADD COLUMN chain_adjustment     NUMERIC(3,2) DEFAULT 0.0,
    ADD COLUMN chain_adjusted_score NUMERIC(4,2),
    ADD COLUMN chain_analysis_id    UUID REFERENCES chain_analyses(id),
    ADD COLUMN chain_potential_tier VARCHAR(10);
```

The rename is deliberate. `composite_score` is now ambiguous and the column name should
force the distinction at every call site. Update all references in `scoring.py`,
`router.py`, and the API serialisers.

Routing and SLA use `chain_adjusted_score`, defaulting to `base_composite_score` when
no chain analysis exists.

---

## 8. Module Spec — `src/llm/chain_analyzer.py`

```python
@dataclass(frozen=True)
class ChainAnalysisInput:
    """Findings for one asset. Contains no host-derived text."""
    cve_set_hash: str
    findings: list[ChainFinding]   # cve_id, cvss_vector, cvss_base, cwe_id, is_kev

@dataclass(frozen=True)
class ChainAnalysis:
    cve_set_hash: str
    chain_identified: bool
    chain_narrative: str | None
    chain_cve_sequence: list[str]
    capability_progression: list[str]
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    score_adjustment: float
    potential_tier: str | None
    validation_rejections: list[str]
    model: str
    prompt_version: str
    input_tokens: int
    output_tokens: int
    latency_ms: int
```

```python
def select_findings_for_analysis(records: list[VulnRecord]) -> list[ChainFinding]:
    """Apply the §4.2 selection algorithm. Pure, deterministic, unit tested."""

def compute_cve_set_hash(findings: list[ChainFinding]) -> str:
    """sha256 over sorted CVE IDs. Stable across runs and across assets."""

def should_analyze_asset(records: list[VulnRecord]) -> bool:
    """True if ≥2 findings at MEDIUM or above. Pure function."""

async def get_cached_analysis(
    session: AsyncSession, cve_set_hash: str, prompt_version: str
) -> ChainAnalysis | None:
    """Cache lookup by CVE set, not by asset."""

def render_chain_prompt(inp: ChainAnalysisInput) -> tuple[str, str]:
    """Return (system_prompt, user_prompt). Pure — snapshot testable."""

def validate_chain_output(
    raw: dict, input_cves: set[str]
) -> tuple[ChainAnalysis, list[str]]:
    """Apply every §6 discipline rule. Returns the analysis and rejection reasons.

    This function is the enforcement boundary. All authority limits live here,
    not in the prompt. Must be exhaustively unit tested.
    """

async def analyze_chain(inp: ChainAnalysisInput) -> ChainAnalysis | None:
    """Call the model, validate, return. Never raises. Returns None on failure."""

async def apply_chain_adjustment(
    session: AsyncSession, records: list[VulnRecord], analysis: ChainAnalysis
) -> list[VulnRecord]:
    """Write chain_adjustment and chain_adjusted_score to participating findings only.

    Findings not named in chain_cve_sequence receive adjustment 0.0 and
    chain_adjusted_score == base_composite_score.
    """
```

### Pipeline position
```
ingest → enrich → deterministic score  ← base_composite_score frozen here
                        ↓
              chain analysis (per asset)
                        ↓
              chain_adjusted_score
                        ↓
                     router
                        ↓
              advisory generation (per CVE)
```

Chain analysis runs after scoring and before routing. Advisory generation runs last and
may reference the chain narrative in its guidance.

---

## 9. Prompt Design

`prompt_version = "v1"`.

**System prompt** establishes: you are analysing a set of vulnerabilities co-located on
one host to determine whether they form a practical attack chain; a chain requires each
step to grant capability the attacker did not previously have; you must cite specific
CVE IDs from the provided set; if no plausible chain exists, say so — most hosts do not
have one; you are not assigning severity to individual findings.

**Explicit negative instruction:** co-location is not a chain. Multiple RCEs in the same
service are one capability, not three steps.

**Confidence calibration:** HIGH requires each step to be a documented capability of that
specific CVE. MEDIUM permits reasonable inference from CWE class. LOW is anything
speculative — and LOW produces no score adjustment.

---

## 10. Failure Modes

| Failure | Behaviour |
|---|---|
| API unavailable / timeout | Retry 3× with backoff, then `chain_adjusted_score = base_composite_score` |
| Hallucinated CVE in sequence | Reject entire analysis, log at ERROR, adjustment 0.0 |
| Chain claimed with < 2 CVEs cited | Adjustment forced to 0.0, narrative retained |
| Adjustment returned outside [0, 2] | Clamp, log WARNING |
| Negative adjustment attempted | Clamp to 0.0, log at **ERROR** — this indicates prompt or schema drift |
| Model identifies chains on >30% of assets | Prompt regression; eval harness gate should catch before deploy |
| `ADVISORY_ENABLED=false` / chain disabled | Pipeline behaves exactly as Phase 1 |

---

## 11. Observability

One structured log line per analysis:
```json
{
  "event": "chain_analysis",
  "cve_set_hash": "a3f9...",
  "asset_count_sharing_set": 14,
  "cache_hit": false,
  "findings_analyzed": 23,
  "chain_identified": true,
  "chain_length": 3,
  "confidence": "MEDIUM",
  "score_adjustment": 1.5,
  "potential_tier": "CRITICAL",
  "validation_rejections": [],
  "model": "claude-haiku-4-5",
  "input_tokens": 1487,
  "output_tokens": 612,
  "latency_ms": 2340
}
```

`asset_count_sharing_set` quantifies the caching win and is worth reporting.

Track aggregate chain-identification rate per run. A sustained rate above 30% means the
model is pattern-matching rather than reasoning.

---

## 12. Eval Harness — `evals/chain_eval.py`

Harder than the advisory eval, because chain plausibility is a judgment. **Precision
matters more than recall** — a false chain that escalates a finding erodes trust faster
than a missed chain.

### 12.1 — Two fixture tiers

**Tier 1** — `evals/fixtures/chain_labeled_set.json`. Fifteen profiles, two to four
findings each. Tests reasoning in isolation.
- 5 **true positives** — documented chains (ProxyLogon, ProxyShell, Ivanti, ScreenConnect)
  plus one labelled `composed_plausible`
- 5 **hard negatives** — severe-looking findings that do not chain
- 5 **partial** — real chains that are auth-gated or missing a link

**Tier 2** — `evals/fixtures/chain_labeled_set_tier2.json`, generated by
`evals/build_tier2.py`. The same fifteen chains buried in ~30 sampled findings each,
matching real host volume. Expectations are inherited unchanged: the correct answer does
not depend on surrounding noise.

Tier 1 tests whether the model reasons correctly. Tier 2 additionally tests whether
`select_findings_for_analysis` retains every chain step through CWE-diversity filtering
before the model ever sees the input. A chain step dropped during selection is a silent
false negative that tier 1 cannot detect.

**Noise is sampled from `vuln_records`, never authored.** Hand-writing several hundred
CVE identifiers is precisely the failure the verification gate exists to catch. Real scan
data is guaranteed to exist and is environment-representative. Two sampling constraints:

- **Severity overlap.** At least a third of noise must score at or above the weakest
  chain step, so selection cannot succeed by sorting on CVSS.
- **Chain purity.** Every CVE named in any tier-1 profile is excluded, plus a curated
  partner list in `CHAIN_PARTNER_EXCLUSIONS`. Random draws from real data can otherwise
  plant a second, unlabelled chain in the profile.

### 12.2 — Verification gate (hard)

`evals/gate.py` must be called by every eval runner before a fixture is loaded. It
refuses the run unless four conditions hold:

1. A verification manifest exists for the fixture
2. The manifest's recorded sha256 matches the fixture bytes on disk right now
3. Recorded status is `PASS` — not `FAIL`, not `DRIFT`
4. Verification age is within `FIXTURE_VERIFICATION_MAX_AGE_DAYS` (default 30)

Condition 2 carries the weight. Because the manifest binds to a hash of the fixture,
any edit invalidates verification automatically. Verify, then edit, then run is not
reachable.

The gate raises `FixtureGateError` with the specific failing condition and the exact
command that resolves it. It never warns and proceeds.

### 12.3 — FAIL versus DRIFT

`evals/verify_fixture.py` distinguishes two disagreement kinds, using the `nvd_snapshot`
stored in the previous manifest:

| Status | Meaning | Response |
|---|---|---|
| `FAIL` | Fixture disagrees with NVD, no prior snapshot explains it | The fixture was authored wrong. Correct it. |
| `DRIFT` | Fixture matches the prior snapshot, but NVD has since changed | NVD revised the CVE post-publication. Review whether the revision changes expected chain reasoning, then `--rebaseline`. |

Both block the gate. Only `DRIFT` is expected during normal operation, and it is
genuinely informative — an upward CVSS revision on a chain step may mean the labelled
expectation needs to change, not just the number.

### 12.4 — Scheduled re-verification

Celery beat task, weekly (`FIXTURE_VERIFICATION_SCHEDULE_DAYS`, default 7):

```
Run verify_fixture against every fixture in evals/fixtures/
  → write manifests
  → on FAIL or DRIFT: log at ERROR with per-CVE detail
  → on DRIFT: include old and new NVD values in the log
```

The task never auto-rebaselines. Accepting a revised NVD value is a judgment about
whether the chain reasoning still holds, and that is a human decision. Silent
rebaselining would defeat the gate.

Because the gate independently enforces max age, a failed or missed scheduled run
degrades safely: the next eval refuses rather than running on stale labels.

### 12.5b — Recorded responses (zero-spend reruns)

Prompt tuning means repeated eval runs, and paying for the same 30 generations on every
iteration is avoidable. The harness records every model response to
`evals/recordings/{prompt_version}/{profile_id}.json` on first execution and replays from
the recording thereafter.

Replay rules:
- A recording is valid only for the `prompt_version` that produced it. Bumping
  `prompt_version` invalidates the whole directory and forces real calls.
- `--live` forces real calls regardless of recordings, for confirming a recording is
  still representative.
- `--record-only` performs real calls and writes recordings without scoring, for
  refreshing a baseline.

This makes iterating on *grading logic* free — you only pay when the prompt itself
changes. It also makes eval results reproducible for anyone cloning the repo, since the
recordings ship with it and a demo run needs no API key at all.

Recordings are the eval-harness form of the same discipline as the `(cve_set_hash,
prompt_version)` cache in the production path: the cache key includes the prompt version,
so stale output is structurally unreachable.

### 12.7 — Where verification failures surface

Three destinations, each for a different reader:

| Destination | Purpose |
|---|---|
| Structured log at ERROR | Debugging; full per-CVE detail with old and new NVD values |
| `logs/verification_status.jsonl` | Append-only history; one line per verification run |
| `GET /health` response | Current status, for checking without reading logs |

Verification events must **not** be written to `logs/triage_output.jsonl`. That file
carries the agent's decisions about vulnerabilities; mixing eval-infrastructure status
into it makes both harder to read and breaks any downstream parsing of that stream.

The `/health` addition is the one that matters day to day. Without it, a DRIFT discovered
by the weekly task sits unread in container logs until an eval refuses to run weeks later
with a message about stale verification, and the cause is no longer obvious.

`GET /health` gains:
```json
"fixture_verification": {
  "chain_labeled_set.json": {
    "status": "PASS",
    "verified_at": "2026-08-08T14:22:09Z",
    "age_days": 3,
    "gate_open": true
  }
}
```

| Check | Pass condition |
|---|---|
| True positives identified | ≥ 4 of 5, each tier |
| Hard negatives correctly rejected | 5 of 5 — zero tolerance |
| Partials handled correctly | ≥ 4 of 5 |
| Zero hallucinated CVE IDs | 100% — any occurrence fails the run |
| Adjustment within expected range | ≥ 80% |
| No negative adjustment ever emitted | 100% |
| **Tier 2 only:** chain steps survive selection | 15 of 15 |

The hard-negative requirement is the important one. A layer that finds chains everywhere
is worse than no layer at all.

The tier-2 selection check is measured before the model call, by asserting every CVE in
`expected_sequence` appears in `select_findings_for_analysis` output. This isolates
selection failures from reasoning failures — otherwise a dropped chain step looks
identical to a model that missed the chain.

---

## 13. Configuration

```
CHAIN_ANALYSIS_ENABLED=false
CHAIN_MIN_FINDINGS=2
CHAIN_MIN_SEVERITY=MEDIUM
CHAIN_MAX_FINDINGS_PER_PROMPT=40
CHAIN_MAX_ADJUSTMENT=2.0
CHAIN_MODEL=claude-haiku-4-5

# Fixture verification
FIXTURE_VERIFICATION_MAX_AGE_DAYS=30
FIXTURE_VERIFICATION_SCHEDULE_DAYS=7
```

`CHAIN_MAX_ADJUSTMENT` is read at validation time, not baked into the prompt. Lowering it
tightens authority without a prompt change or cache invalidation.

`FIXTURE_VERIFICATION_MAX_AGE_DAYS` must exceed `FIXTURE_VERIFICATION_SCHEDULE_DAYS` by a
comfortable margin. If the schedule interval approaches the max age, a single missed run
blocks all evals. Default 7 against 30 tolerates three consecutive failures.

---

## 14. Acceptance Criteria

- [ ] `select_findings_for_analysis` unit tested — CWE diversity, KEV always included, 40 cap
- [ ] `compute_cve_set_hash` stable across ordering and across assets
- [ ] `should_analyze_asset` unit tested at the 2-finding boundary
- [ ] `validate_chain_output` unit tested against **every** rule in §6 independently
- [ ] Negative adjustment attempt is clamped and logged at ERROR
- [ ] Hallucinated CVE rejects the entire analysis
- [ ] `apply_chain_adjustment` touches only findings in `chain_cve_sequence`
- [ ] `base_composite_score` verified immutable after chain layer runs
- [ ] Cache hit on second asset with identical CVE set makes zero API calls
- [ ] Pipeline output identical to Phase 1 when `CHAIN_ANALYSIS_ENABLED=false`
- [ ] Pipeline completes normally when API unreachable and flag is on
- [ ] Eval harness passes hard negatives 5/5

---

## 15. Implementation Order (Four-Pass Rule)

**Pass 0 — Verify the answer key.** Before writing any chain analysis code, run:

```
python -m evals.verify_fixture --fixture evals/fixtures/chain_labeled_set.json
```

If this returns FAIL, correct the fixture before proceeding. Fixture errors are cheapest
to fix when no code depends on them, and tuning a prompt against wrong labels is
unrecoverable work — you cannot tell afterwards which adjustments were legitimate.

This also exercises the Phase 1 NVD client against ~14 real CVE lookups, which serves as
a smoke test of existing code. Do not begin Pass 1 until this returns PASS.

**Pass 1 — Scaffold.** Migration, dataclasses, config, stubbed functions. Pipeline runs
unchanged. The migration covers three things:

1. **CWE capture.** `vuln_records` gains a `cwe_id` column. Before writing any backfill,
   inspect what the Phase 1 NVD cache actually persists — if it stored full API responses,
   CWE is already local and the backfill is a read with zero API calls. Only re-fetch if
   the cache kept just the extracted CVSS fields. Backfill operates over *distinct* CVEs,
   not findings; expect on the order of 1,000-2,000 lookups, not 14,866. NVD is free and
   rate-limited at 50 req/30s with a key, so this is roughly fifteen minutes of wall clock
   and no spend. Findings whose CVE has no NVD CWE mapping store NULL and are excluded
   from diversity grouping rather than defaulting to a placeholder class.
2. **`composite_score` rename** to `base_composite_score`.
3. **New chain columns and the `chain_analyses` table.**

CWE capture blocks both tier-2 fixture generation and `select_findings_for_analysis`, so
it cannot be deferred past this pass.

**Pass 2 — Happy path.** Selection algorithm, hashing, prompt construction, single API
call, validation, adjustment application. Assume success.

**Pass 3 — Resilience.** Retry and backoff, every §10 failure mode, cache lookup,
structured logging, aggregate rate tracking.

**Pass 4 — Tests and evals.** Full unit suite first. Then, in order:

1. Wire `enforce_fixture_gate` into the eval runner — before the fixture is read, not after
2. Run tier 1 and record results
3. Build tier 2: `python -m evals.build_tier2` (requires the ingestion pipeline to have
   populated `vuln_records`, since noise is sampled from real scan data)
4. Verify tier 2: `python -m evals.verify_fixture --fixture evals/fixtures/chain_labeled_set_tier2.json`
5. Run tier 2 and record results
6. Register the weekly Celery beat verification task
7. **Update the README status markers.** Change `<!-- STATUS:chain_analysis=designed -->`
   to `built` and rewrite the surrounding prose, in both the Design Thesis and Known
   Limitations sections. `tests/test_docs_sync.py` fails until this is done — the claim
   is asserted against the filesystem, not left to memory.

Unit tests for the gate itself are required and must cover all four refusal conditions,
including the modified-fixture case — write a test that verifies, mutates one byte of the
fixture, and asserts the gate raises.

Review checkpoint at each boundary. Pass 1's migration is the riskiest step — the column
rename touches `scoring.py`, `router.py`, the API serialisers, and existing tests.

---

## 16. Documentation Updates

**These are gated by `tests/test_docs_sync.py`, not by discipline.** The README carries
`<!-- STATUS:component=state -->` markers whose claims are asserted against the
filesystem and dependency list. Shipping this layer while the README still says it is
unbuilt fails the test suite.

- **README status markers** — flip `chain_analysis` from `designed` to `built`, and
  `phase2` accordingly. Rewrite the prose inside both marker pairs.
- `README.md` — new section describing the two-score model (`base_composite_score` and
  `chain_adjusted_score`), the +2.0 bound, and the escalate-only property from §2.3.
  This is the most interesting thing in the repo; give it room.
- `README.md` Known Limitations — the `llm_controls=unproven` marker flips to `tested`
  only once `evals/results/chain_eval_*.json` exists. Do not flip it on a passing unit
  suite; the claim is specifically that the reasoning has been evaluated.
- `README.md` — scoring formula section must show both scores and state that the base is
  never overwritten.
- `CLAUDE.md` — architecture diagram gains the chain layer between scoring and routing,
  annotated as bounded and escalate-only.
- `SolutionDesign.md` — data model section updated with both new tables.
