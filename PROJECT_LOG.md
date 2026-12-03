# PROJECT LOG — Agentic Anti-Forensic Detection System

*The running lab notebook. Updated every working session. This is the narrative
record (decisions + rationale + tests), the companion to the `BUILD_TRACKER.md`
checklist. Mine this when writing the paper's Design & Methodology sections.*

**Researcher:** Uju (Humz) · BiT Lab, LSU · Advisor: Dr. Ibrahim Baggili
**Target venue:** USENIX Security / IEEE S&P (fallback: DFRWS)
**Live repo:** https://github.com/UjuEOkoye/anti-foresic-agent (VM: `~/Uju/anti-foresic-agent`; LSU HPC SuperMike-III: `/work/esther/anti-foresic-agent`)
**Local project:** `C:\Users\uokoye4\anti-forensic-agent`
**Log started:** 2026-10-02

---

## 1. WHAT WE ARE BUILDING (one paragraph)

An agentic AI system that detects anti-forensic tools and behaviors on mobile
(Android) devices by investigating **already-acquired, preserved forensic
artifacts**. The agent discovers *whether* an anti-forensic tool was used,
*which* app did it, and *what class* of behavior it was — and it does this by
**behavior**, never from a list of known app names, so it can catch tools it has
never seen before.

### The two novelties (protect these above all)
1. **Behavior-based discovery, not a name list.** The tool's identity is an
   *output* of the investigation, never an input. This is what gives
   unknown-tool generalization.
2. **Detection under concealment (W1).** "Found nothing" ≠ "clean device." An
   expected-but-missing artifact can itself be the evidence. Every prior system
   (PROVSEEK, CyberSleuth, Praxis) assumes evidence is present and honest; our
   whole threat model is the negation of that.

---

## 2. THE CANONICAL PIPELINE (v6) + FILE MAPPING

The authoritative 13-box diagram (uploaded 2026-10-02; full copy in Drive as
`PIPELINE_v6_diagram.md`). Tags: [H]=Human, [S]=Scripted/no-AI, [A]=Agent.

| Box | Element | Tag | Our file | Status |
|-----|---------|-----|----------|--------|
| — | Mobile device (in custody) | — | — | — |
| 1 | Scope-setting (human sets case, not the suspect app) | H | — | human step |
| 2 | Acquisition + preservation (hash, verify, rooted/non-rooted) | S | CleanerScope adb tooling | prior work |
| 3 | Broad artifact collection + normalization | S | CleanerScope tooling; `main.py scan_capture()` (inventory, lite) | prior work + lite inventory ✅ |
| 4 | Lightweight triage (prioritize candidates, NOT conclude) | A/S | — | to build |
| 5 | Evidence distillation ("reduce what the LLM sees, not what the evidence contains") | A | `dual_output.py` (partly) | ✅ built |
| 6 | **Bounded AI investigation — the ReAct loop** | A | `bounded_loop.py` | ✅ built+tested; runs 6.6/6.7/6.8; pinned context; LIVE end-to-end (2026-11-17) |
| 6.1 | Case / evidence memory | A | `case_memory.py` | ✅ built+tested |
| 6.2 | Hypothesis generation / revision (5W1H) + knowledge base | A | `llm_reasoner.py`, `knowledge_base/` | ✅ built + live; KB wired |
| 6.3 | Investigation planning | A | `llm_reasoner.py` | ✅ built + live |
| 6.4 | Tool selection + **schema validation gate** | A | `tool_schema.py`, `tool_catalog.py`, `validation_gate.py`, `registry.py` | ✅ built+tested |
| 6.5 | Targeted evidence retrieval (propose→verify→accept; full raw + projected) | A | `read_sharedprefs.py`, `read_usagestats.py`, `read_logcat.py`, `dual_output.py` | ✅ built+tested |
| 6.6 | Correlation + consistency + **absence analysis** | A | `correlation.py` | ✅ built+tested + WIRED (B2a) |
| 6.7 | Alternative-hypothesis check (ACH) | A | `ach.py` | ✅ built+tested + WIRED (B2b); reframing in progress (Fix 1) |
| 6.8 | Self-verification | A | `self_verification.py` | ✅ built+tested + WIRED as conclude gate (B1) |
| 7 | Anti-forensic behavior classification (TO/DH/AW/Enc/Unknown) | A | `report_builder.py` (future) | to build |
| 8 | Evidence attribution + synthesis | A | `report_builder.py` (future) | to build |
| 9 | Integrity + consistency assessment | A | `report_builder.py` (future) | to build |
| 10 | Timeline reconstruction (before→during→after) | A | `report_builder.py` (future) | to build |
| 11 | Evidence-grounded explanation | A | `report_builder.py` (future) | to build |
| 12 | Investigator review / gate (confirm / request more / redirect) | H | — | human step |
| 13 | Forensic report | A/H | `report_builder.py` (future) | to build |

---

## 3. BUILD JOURNAL (newest entries added at the bottom of each file's block)

### `engine/tool_schema.py` — box 6.4 · ✅ built + tested
**What it is:** the blueprint every forensic tool is described with.
- `FieldType` (enum): STRING / INTEGER / BOOLEAN / TIMESTAMP / OBJECT / LIST / ANY.
  `ANY` exists because CleanerScope's `raw_value` is polymorphic (string OR object).
- `FieldSpec` (dataclass): name, field_type, description, required, pattern,
  allowed_values — carries the per-field validation rules.
- `ToolSchema` (dataclass): name, purpose, args, output, handler (Callable);
  helpers `arg_names()`, `required_args()`.
**Key design decision:** tools are described as GENERIC forensic operations
(`read_sharedprefs`), never named after a specific anti-forensic app. This is the
code-level guard on novelty #1 (no app-name list in the detection path).
**Grounded in:** CleanerScope extractor JSON shape (app / package / version /
artifact_path / raw_value / evidence_class / mapped_label / implementation_note).

### `engine/tool_catalog.py` — box 6.4 · ✅ built + tested
**What it is:** the allow-listed registry of tools the agent is permitted to call.
- `ToolCatalog`: `register()`, `get()` (raises `ToolNotAllowed`), `is_allowed()`,
  `names()`, `all_tools()`, `describe_for_prompt()`, `__len__()`.
- Exceptions: `ToolNotAllowed`, `DuplicateToolName`.
**Why:** the agent can only ever use tools on this list. A hallucinated tool name
is refused before anything runs. (Security + reproducibility.)

### `tools/read_sharedprefs.py` — box 6.5 · ✅ built + tested on real data
**What it is:** the first REAL forensic tool. Reads all key-value pairs from an
Android `shared_prefs` XML.
- Handler `_read_sharedprefs(artifact_path)` → dict with `status`
  (ok / not_found / unreadable), `artifact_path`, `entries`, `note`.
- Reads value from the `value=` attribute OR the inner text (both XML shapes).
- Treats `not_found` as a **first-class signal** (an acquisition limit, NOT "clean").
- Wrapped as `READ_SHAREDPREFS = ToolSchema(...)`.
**Test result:** pulled the real AndroidEraser `savekey_reports` key —
`mValue:DoD5220_22_ME, mCycles:3, mPattern:[[53],[202],[-1]]` plus the full
per-file report list. Confirmed generic (no app-specific knowledge in it).

### `tools/registry.py` — box 6.4 · ✅ built + tested
**What it is:** `build_catalog()` — the single place the allow-list is assembled.
Registers all tools (READ_SHAREDPREFS, READ_USAGESTATS, READ_LOGCAT). Everything
that needs the catalog calls this.

### `engine/validation_gate.py` — box 6.4 (the gate) · ✅ built + tested
**What it is:** the "bouncer" between a proposed tool call and the tool running.
- `ValidationResult` (dataclass): valid, tool_name, errors; `as_observation()`.
- `validate_call(catalog, tool_name, args)` runs three checks: (1) tool on the
  allow-list? (2) all required args present? (3) each arg obeys its FieldSpec
  (incl. bool-vs-int guard `isinstance(value, int) and not isinstance(value, bool)`).
**Design rule (from TRIAD):** "decoupled execution" — the LLM's rationale does NOT
authorize execution; only schema-validity does. A bad call → structured error →
re-plan; the tool is never touched.
**Test result:** VALID / MISSING / FAKE all handled correctly.

### `engine/dual_output.py` — boxes 5 + 6.5 · ✅ built + tested on real data
**What it is:** keeps TWO copies of every tool result.
- `AuditStore`: full raw per call, `evidence_id` (E0001…), SHA-256 hash, retrievable.
- `project()`: compact VERBATIM view — selects fields (`keep_fields`) OR truncates
  long strings to `DEFAULT_MAX_VALUE_LEN=300` with a marker. **Never paraphrases.**
- `DualOutput.handle()` → `{projected, evidence}`.
**Design rule (from TRIAD):** "Reduce what the LLM sees, not what the evidence
contains." Agent reasons on the compact view; the report cites the full raw by id+hash.
**Test result:** 6115-char `savekey_reports` → truncated projected view + full raw
preserved under E0001 with hash `2671a66c...`.
**Bugfix (2026-11-14) — the "empty evidence" bug:** in the first live runs the agent saw
every tool result as `{}`. Cause: the model guessed `keep_fields` names (it is never told
each tool's output field names), none matched, so `project()` returned an empty dict — which
reads to the agent as "the file is empty." Fix: (1) `project()` now falls back to the full
(length-truncated) view when none of the requested fields exist — never an empty view;
(2) the loop ignores the agent's guessed `keep_fields` for now (passes None). Agent-driven
field selection stays deferred until the agent is given each tool's output schema.

### `engine/case_memory.py` — box 6.1 · ✅ built + tested (2026-10-02)
**What it is:** the agent's case notebook for ONE investigation. Pure data, no LLM.
- `Hypothesis` (OPEN / CONFIRMED / REFUTED / DROPPED) — things the agent *guesses*.
- `Finding` — things a tool *proved*; MUST cite ≥1 audit-store `evidence_id`.
- `NegativeIndicator` — looked-for and NOT found; `suspicious` flag. **W1 lives here.**
- `LogEntry` — never-erased, timestamped investigation history (RQ5).
- `CaseMemory`: `propose_hypothesis`, `confirm/refute/drop_hypothesis`,
  `record_finding` (REJECTS an ungrounded finding), `record_absence`,
  `all_hypotheses()` (added for 6.8), `summary_for_prompt()`.
**Design rule:** `propose → verify → accept` is physical — hypothesis and finding
live in separate stores. Only findings reach the report. "The LLM can guess; only
the data can confirm."
**Test result (2026-10-02):** ungrounded finding REJECTED; grounded finding citing
E0001 recorded; hypothesis open→confirmed; suspicious absence recorded.
**Gap seen in live run #1 (2026-11-17):** no de-duplication — the same finding was stored
4× and the same absence 8×. Fix queued (Fix 3).

### `engine/bounded_loop.py` — box 6 (the ReAct loop) · ✅ built + tested (2026-10-03; extended 2026-11-09 → 11-16)
**What it is:** the engine that drives the investigation (Reason → Act → Observe)
with a step budget. `ActionKind` (CALL_TOOL / ANALYZE / CONCLUDE), `AgentAction`,
`Reasoner` interface + `FakeReasoner` (scripted, no LLM), `BoundedInvestigationLoop`
(max_steps default 12), `InvestigationResult`.
**Reasoner seam:** the loop does NOT call an LLM directly — it calls
`reasoner.next_action(context)`. FakeReasoner (test, no LLM/GPU/cost) OR the real
`LLMReasoner` — same interface.
**Test result (2026-10-03):** 3-step mini-investigation; gate blocked a hallucinated
`wipe_device` call BEFORE execution (audit held 1 record for 2 calls); re-planned;
F0001 cited E0001; N0001 recorded; concluded in 3 steps.
**Extended (2026-11-09, Half B):** now runs 6.8 as a conclude gate, and 6.6 + 6.7 on
the new ANALYZE move (see the Half-B entries below).
**Extended (2026-11-12): KB wired** — `__init__(..., knowledge_base=None)`; `_build_context`
retrieves the top-3 KB cards using a query built from open hypotheses + the last observation
and appends them, clearly labelled as general background, NOT case evidence.
**Extended (2026-11-14): tool execution logs the call args + feeds readable JSON** —
`tool_call` log line now shows `tool(args) -> E000n`; the observation is
`[E000n] <json of projected view>`.
**Fix (2026-11-14) — PINNED CONTEXT ("agent amnesia"):** live runs on both the 7B and the
32B model got stuck re-thinking the same artifact for 6–9 steps. Root cause was ours, not
the model's: the agent only saw the LAST observation, so (a) the artifact inventory vanished
after step 1, and (b) any ANALYZE step replaced the evidence with "Analysis step recorded."
The 32B even recorded a FALSE absence ("usage_stats not found") for a file it had read at
step 1 — then the ACH gate correctly blocked it. Fix: every prompt now carries a pinned
block — CASE BRIEFING (task + inventory), EVIDENCE GATHERED SO FAR (each evidence id + its
compact view, capped at 2,500 chars; full raw stays in the audit store), ARTIFACTS NOT YET
READ (a shrinking to-do list). Test `test_pinned_context.py`.
**Added (2026-11-16): live progress line** per step (`[step n/N] -> action (Xs)` + prompt
token estimate), so a slow run is visibly alive; enabled from `main.py`.

### `engine/correlation.py` — box 6.6 · ✅ built + tested standalone (2026-10-03); WIRED (2026-11-09)
**What it is:** the first cognitive stage. Two deterministic jobs:
- Correlation across sources — `correlate(observations)`: groups `Observation(source_id,
  claim_key, value)` by claim_key; one value from ≥2 sources = `Corroboration`;
  ≥2 distinct values = `Conflict`.
- Absence analysis (W1) — `absence_analysis(expected, present_locators)`: expected-vs-
  present set-difference → `Absence`, each carrying 4 `ABSENCE_EXPLANATIONS`.
- `run_correlation(memory, ...)` writes corroborations/conflicts to the log and each
  absence via `record_absence(suspicious=True)`.
**Rule enforced:** "missing ≠ deleted" — an absence LISTS candidate explanations
(innocent ones first); it never concludes "deleted." 6.7 resolves them.
**Test (2026-10-03):** 1 corroboration (wiped_file across E0001+E0002), 1 conflict
(device_timezone), 1 absence with 4 candidates; N0001 written to case memory.

### `engine/ach.py` — box 6.7 · ✅ built + tested standalone (2026-10-03); WIRED (2026-11-09)
**What it is:** the Alternative-Hypothesis Check (W6, anti-confirmation-bias). Before a
claim can stand as anti-forensic, all four innocent explanations (NORMAL / ANOTHER_APP /
SYSTEM_BEHAVIOR / ACQUISITION_LIMIT) must each be dispositioned RULED_OUT / PLAUSIBLE /
CANNOT_EXCLUDE.
**Gate (deterministic):** clears = all four addressed (completeness) AND none PLAUSIBLE;
confidence = "blocked" (missing or any plausible) / "reduced" (clears but any
cannot_exclude) / "high" (all ruled_out). `run_ach` / `run_ach_stage`.
**Test (2026-10-03):** Claim A → REDUCED (3 ruled_out + acquisition_limit cannot_exclude);
Claim B → BLOCKED (normal_behavior plausible) = the Tier-2 false-positive guard.
**Live run #1 (2026-11-17) exposed a framing flaw:** the model judged "normal behavior"
PLAUSIBLE for the wipe itself (a person may wipe for ordinary privacy reasons) — i.e. it
answered a question about INTENT. It also ran ACH on side-claims (a logcat absence) instead
of the main claim. Every check blocked → verdict "inconclusive" despite strong evidence.
Fix 1 (in progress): reframe the alternatives as "could this evidence exist WITHOUT the
technique having been executed?" and require ACH on the main claim. See DECISIONS.

### `engine/self_verification.py` — box 6.8 · ✅ built + tested standalone (2026-10-03); WIRED as conclude gate (2026-11-09)
**What it is:** the final self-audit before concluding. Two checks:
- Grounding — every `Finding`'s evidence_ids must exist in the audit store, else flag
  `ungrounded_finding` (anti-hallucination backstop).
- Hypothesis resolution — an OPEN hypothesis with a fully-grounded supporting finding is
  auto-CONFIRMED; a CONFIRMED hypothesis with no grounded support is flagged
  `confirmed_without_support`.
- `verify()` is pure; `run_self_verification(memory, audit_store, auto_confirm=True)` logs
  flags + upgrades supported-open hypotheses.
**Required a 1-method add to `case_memory.py`:** `all_hypotheses()`.
**Test (2026-10-03):** flagged F0002 (cites fake E9999) + H0002 (confirmed without
support); auto-confirmed H0001; VERIFIED=False.
**Live run #1 (2026-11-17):** VERIFIED=True, 0 flags, 4 findings checked — no hallucinated
evidence in a real investigation.

### MILESTONE (2026-10-03): the loop's full brain exists (standalone)
Boxes 6.6 / 6.7 / 6.8 all built + tested as explicit, deterministic, ablatable stages.
At this point they were standalone — `bounded_loop.run()` did not call them yet.

### `tools/read_usagestats.py` — box 6.5 (STEP 4) · ✅ built + tested on REAL full file (2026-10-04)
**What it is:** reads an Android usage_stats XML file (the app-use timeline — one of the
most durable artifacts, surviving uninstall + reboot → central to RQ2). Per-package
counters + ordered event/activity sequence. GENERIC — returns raw `type` codes and class
names; interpreting them is the agent/KB's job.
**Test (real file, PhaseB):** 18 packages, 24 events, `androideraser launches=4 timeActive=10315`.

### `tools/read_logcat.py` — box 6.5 (STEP 4) · ✅ built + tested on REAL full file (2026-10-04)
**What it is:** reads a logcat text dump. (1) returns lines matching an **agent-supplied**
`pattern`; (2) generically extracts filesystem paths. not_found first-class.
**REAL-DATA BUG found + fixed (methodology win):** Windows logcat dumps are **UTF-16LE**
(BOM `\xff\xfe`). Reading as utf-8 silently garbled everything → 0 matches on the first
real run. Added `_decode_log_bytes()` — honors a BOM and otherwise sniffs UTF-16 by
NUL-byte count. Confirmed the encoding with a byte-peek BEFORE editing.
**Test (real file):** 44,002 lines (was mis-read as 88,017), 58 `Clearing DocumentFile`
matches, 91 paths.
**Lesson for the paper:** forensic artifact tools must sniff encoding, not assume UTF-8.
**Note (2026-11-14):** with no `pattern`, `match_count=0` (only paths are extracted) — the
agent must supply a pattern to search; prompt guidance may be added.

### MILESTONE (2026-10-04): STEP 4 complete — the toolbox is proven on real data
Both box-6.5 tools built and tested on the COMPLETE real capture artifacts.

### `engine/llm_reasoner.py` — boxes 6.2 + 6.3 (STEP 5, the brain) · ✅ offline-tested + LIVE on VM (2026-11-09) + LIVE on LSU HPC (2026-11-17)
**What it is:** the real reasoner that replaces FakeReasoner. Same single method
`next_action(context) → AgentAction`, so nothing else in the engine changes.
- `_build_llm()` — langchain-ollama `ChatOllama` via env vars `OLLAMA_MODEL` /
  `OLLAMA_BASE_URL` / `OLLAMA_TEMPERATURE` (default 0) / `OLLAMA_NUM_CTX` (default 16384,
  added 2026-11-14). Same convention as the lab's lang-graph-basic starter, so it points at
  the department model server the same way. (This is the ONLY thing taken from the
  labmate's code — a standard 3-line library usage + matching env-var names; no logic copied.)
- `extract_first_json_object()` — robust JSON parsing (strips prose / ```json fences).
- `_render_tool_contract(catalog)` — renders each tool's name + purpose + ARGS into the
  prompt. This FIXES `describe_for_prompt()` only listing name+purpose (a real model
  would otherwise guess arg names and get bounced by the gate every step). Put in the
  reasoner so the tested `tool_catalog.py` stays untouched.
- `LLMReasoner` — builds the prompt (forensic rules + tool contract + current case
  state), asks the model, maps the JSON to an `AgentAction`. Guardrails in the prompt:
  stay neutral, never name an app, a finding must cite a real evidence id, missing≠deleted.
  One repair retry on bad JSON.
**Offline test (fake model, no GPU):** JSON extraction robust; mapping correct (junk keys
dropped); the real reasoner drove the real loop end-to-end (3 steps, 2 evidence, 1 finding).
**VM live test (qwen2.5:7b-instruct):** returned clean JSON, reasoned sensibly, and picked
a REAL tool (read_usagestats). Model server = Ollama at localhost:11434; GPUs = 5 (P100×2,
V100×2 32GB, P40); models pulled = qwen2.5-coder:32b / qwen2.5:7b-instruct / llama3.1:8b / qwen3:8b.
**Observed (expected, not a bug):** on an EMPTY synthetic context the 7B model GUESSED an
artifact path (even reused an evidence-id token in a path) = the W3 hallucination class.
Fine for a smoke test; confirms the agent must be GIVEN the real artifact paths (box 3/5
inventory) on real runs, or it invents them.
**Fix (2026-11-14) — context window + reply validation.** Once evidence was pinned, the
32B ran fine for 3–4 steps, then every reply came back as `Tool '' is not in the allow-list`.
Cause: Ollama's default context window is small and it SILENTLY cuts the START of an
over-long prompt — exactly where the rules and the JSON format live — so the model replied
with non-action JSON (likely echoed evidence), which the parser defaulted to call_tool with
an empty name. Fixes: (1) `num_ctx` set from `OLLAMA_NUM_CTX` (default 16384);
(2) `is_valid_action_doc()` — a reply only counts if it names call_tool (with a tool_name) /
analyze / conclude; anything else triggers the repair retry; (3) if the repair also fails,
return a no-op ANALYZE (the run continues; budget still bounds it) with the first 200 chars
of the bad reply logged — previously one bad reply ended the whole run.
Test `test_reply_validation.py`.
**Fix (2026-11-16) — Qwen3 thinking.** Qwen3 writes private reasoning inside
`<think>…</think>` before the answer; braces in it could be grabbed by the JSON extractor.
`strip_thinking()` removes the block in `_ask()`. Test 5 in `test_reply_validation.py`.

### Half B — wiring 6.6/6.7/6.8 into `bounded_loop.run()` (2026-11-09/10)
Done in three offline-tested sub-steps, each committed separately.
- **B1 — box 6.8 as the CONCLUDE GATE.** Before any conclusion, `run_self_verification`
  runs; if a finding cites a non-existent evidence id → conclusion REFUSED, flag fed back,
  run ends `inconclusive`. Structural guarantee: **cannot CONCLUDE on ungrounded evidence.**
  Test `test_selfverify_gate.py`: clean grounded conclusion passes; hallucinated-evidence
  conclusion blocked → inconclusive + `ungrounded_finding` flag logged.
- **B2a — box 6.6 via a new third agent move `ActionKind.ANALYZE`.** The agent now has
  three moves: GATHER (call_tool) / ANALYZE (connect the dots) / CONCLUDE. On ANALYZE it
  attaches `observations` [{source_id, claim_key, value}] + `expected` [{label, locator,
  reason}] + `present_locators`; the loop runs `run_correlation` → corroborations/conflicts
  + suspicious absences. Test `test_correlation_wired.py`: corroboration across E0001+E0002;
  expected-but-missing usage_stats → suspicious absence (W1).
- **B2b — box 6.7 via the ANALYZE move.** The agent attaches `alt_check` {claim,
  assessments:[{category, disposition, rationale, evidence_ids}]}; the loop maps strings→enums
  → `run_ach_stage` → logs confidence high/reduced/blocked. Any `plausible` innocent story
  BLOCKS a guilty call. Test `test_ach_wired.py`: 3-ruled-out+1-cannot_exclude → REDUCED;
  one plausible → BLOCKED.
`AgentAction` gained fields: `observations`, `expected`, `present_locators`, `alt_check`.
`llm_reasoner` prompt + parser updated to emit/parse all of them + the `analyze` action.
All 5 offline tests green on the laptop; nothing in the stage files / tool_catalog /
case_memory changed.

### MILESTONE (2026-11-10): STEP 5 + Half B complete — the full brain is live in the loop
The reasoner is live on the VM, and the loop now does the full cycle: gather → analyze
(correlate 6.6 + ACH 6.7) → conclude (6.8 grounded-only gate). W1 and W6 are enforced by
code, not left to the LLM. This was the hardest, most novel part of the system.

### `knowledge_base/` — box 6.2 (the agent's general forensic textbook) · ✅ built + tested (2026-11-11); WIRED (2026-11-12)
**What it is:** general domain knowledge the agent consults while investigating (the companion to
box 6). Separate from case memory (this-case facts), and contains NO app names.
**Structure (`kb.py` — logic):** `KnowledgeCard` (title, category, summary, indicators, keywords)
+ `KnowledgeBase` with `retrieve(query)` (keyword overlap; keywords/title weighted x2 over body),
`by_category()`, `as_prompt_block()`; `build_knowledge_base()` assembles it. Holds no facts itself.
**Content (`cards.py` — the research artifact Uju owns/expands):** organised by the SoK 6-category
taxonomy — AW (Artifact Wiping), TO (**Trail** Obfuscation), DH (Data Hiding; **encryption is a
sub-type here, not its own category**), PIA (Presence/Installation). AT (Attacks on Tools = our
Adversary-B) and AAF (AI/adversarial; multimedia) are documented but OUT OF SCOPE (no detection
cards — not visible from on-device artifacts). AW cards are grounded in CleanerScope, generalised
to behaviour/artifact-type level: method-recorded overwriting (AW-01), select-then-operate
workflow (AW-02), cross-artifact corroboration (AW-03), artifact survival-vs-destruction (AW-04,
powers W1). Plus normal-baseline cards (feed ACH 6.7) and two forensic-principle cards
(missing!=deleted; corroboration).
**Guardrail:** `test_knowledge_base.py` scans every card for known wiping-app names and FAILS if
any appears — "no app names in the detection path" is now an enforced test. Also checks encryption
is not its own category.
**v1 limits (noted):** retrieval is keyword-based (embeddings deferred); PIA must stay a GENERIC
profile, never a named-app lookup, or it silently becomes ForensicAF.
**Ranking fix:** a normal-baseline card ranked first for a wiping query → keyword weighting +
variant keywords.
**WIRED (2026-11-12):** `bounded_loop._build_context` retrieves top-3 cards per step and appends
them as background. Test `test_kb_wired.py`. **Live evidence it works (run #1):** the agent's own
thoughts used the cards' vocabulary — "method-recorded overwriting indicators" (AW-01) and
"durable timeline survival" (AW-04).
**Gap seen in run #1:** no card says logcat does not routinely record file I/O, so the agent
expected file-operation logs and recorded 8 false "suspicious" absences. Fix 2 queued.

### `main.py` — STEP 7 (entry point) · ✅ rewritten + tested (2026-11-12/13)
**What it is:** runs one investigation on one capture folder.
- `scan_capture(folder)` (box 3 lite) — classifies shared_prefs / usage_stats / logcat files
  generically (skips version + weekly/monthly/yearly usage_stats).
- `format_inventory()` — seeds the agent's `initial_observation` with REAL paths (so it never
  invents paths — the W3 lesson).
- `build_reasoner(mode, catalog)` — `--mode test` (scripted) or `--mode live` (LLMReasoner).
- `print_result(res, verbose)` — hypotheses, grounded findings, suspicious absences, conclusion,
  and with `--verbose` the full ordered investigation log.
- argparse: `--case`, `--mode test|live`, `--max-steps`, `--verbose`. Progress lines on (2026-11-16).
**Test:** `test_main_smoke.py`. Also `diagnose_tools.py` — calls each tool directly on a capture and
prints a summary + raw snippet (used to confirm the tools return real data before blaming the agent).

### INFRASTRUCTURE (2026-11-14 → 11-17): VM → LSU HPC
- **VM finding:** the department VM's Ollama service has been running **100% on CPU** since
  2026-10-27 — logs show `GPULayers:[]` for every load, while all 5 GPUs sat idle. Each agent step
  took **8–21 minutes**; a 15-step 32B run did not finish in 3+ hours. Not our code; the service
  needs an admin restart. (Earlier "the 32B is slow" impressions were this.)
- **Moved to LSU HPC SuperMike-III** (allocation `hpc_llm007`, ~149k SUs). GPU job via
  `salloc -A hpc_llm007 -p gpu -N 1 -n 16 --gres=gpu:1 -t <time>` → node with
  **NVIDIA A100-PCIE-40GB**. LSU's `ollama/0.22.0` module (compute nodes only) serves a shared
  pre-downloaded model store incl. **qwen3:32b (the TRIAD model)**, qwen3-coder:30b, gemma3:27b,
  mistral-small3.2:24b, llama4, mistral-large. We run our own `ollama serve` on a private port
  (127.0.0.1:11500) inside the job. Code + conda env (`/work/esther/envs/afagent`) + capture
  live in `/work/esther`. Cost: 64 SUs per GPU-hour.

### LIVE RUN #1 (2026-11-17) — first complete end-to-end investigation (AW case, AndroidEraser2)
**Setup:** qwen3:32b on A100-40GB, num_ctx 16384, max_steps 15, capture = CleanerScope
AndroidEraser2 (2 logcat, 3 usage_stats [phases B/C/D], 1 shared_prefs).
**Numbers:** 12 steps · ~6 min total · 19–46 s/step (gather ~20 s, analyze 31–46 s) ·
peak prompt ≈ 5,200 tokens · 6 audit records · 4 grounded findings · 8 absences ·
self-verification VERIFIED=True (0 flags). Status "concluded", verdict "inconclusive".
**What worked:** read all 6 artifacts in a sensible order (shared_prefs at step 2); extracted the
core AW signature from the wipe report (DoD5220_22_ME, 3 cycles, processed byte count); every
finding grounded to real evidence ids; cross-source corroboration
`secure_wipe_execution confirmed by E0002 (shared_prefs) + E0005 + E0006 (usage_stats)`;
read the POST-UNINSTALL usage_stats specifically to test "durable timeline survival" — the
CleanerScope insight emerging in the agent's own reasoning; KB vocabulary visible in thoughts.
**What failed:** (1) verdict contradicts evidence — ACH framed as intent ("normal behavior
plausible") and run on side-claims → every check BLOCKED → "inconclusive"; (2) 8 false suspicious
absences: "file-operation logs missing from logcat" (logcat does not routinely log file I/O —
a wrong expectation, violates W1's own "missing ≠ deleted"); (3) duplicates (F0001–F0004 same
finding); (4) no hypothesis proposed; findings not linked; conclusion is one bare word;
(5) steps 9–11 near-identical (looping).
**Eval note:** the package name appears in usage_stats + the shared_prefs filename. This run
reasoned from CONTENT (the DoD method), but evaluation needs name-neutralized variants to prove
detection is behavioural, not name recognition.
**Fix plan (in order):** Fix 1 ACH reframe (execution not intent; ACH on the main claim) →
Fix 2 KB card on logcat expectations → Fix 3 dedup findings/absences → Fix 4 structured
conclusion (verdict + category + confidence + evidence ids; leads into report_builder) →
Fix 5 anti-repetition guard.

### FIX 1 (2026-11-17) — ACH asks about EXECUTION, not INTENT · ✅ built + tested + run
**Change:** `engine/ach.py` gained `ALT_CATEGORY_QUESTIONS` + `describe_alternatives_for_prompt()`
— each of the four alternatives is now one precise question about the EVIDENCE ("could this
exist WITHOUT the technique having been executed?"); the decision gate itself is unchanged.
`llm_reasoner.py` renders those questions into the prompt (single source of truth = ach.py)
and adds three rules: execution-not-intent (motive is out of scope), run alt_check on the MAIN
claim phrased as an execution claim, and do not conclude "inconclusive" when the main claim
cleared. Test `test_ach_reframe.py` (questions exist; prompt carries rules; gate unchanged;
end-to-end execution claim with all ruled out → HIGH).
**Risk noted:** easier to say "detected" → must be checked on Tier-2 clean negatives.

### LIVE RUN #2 (2026-11-17) — after Fix 1 (same model, capture, settings as run #1)
**Numbers:** 9 steps · ~4 min · 19–43 s/step · peak prompt ≈ 5,100 tokens · 6 audit records ·
2 findings · 2 absences · VERIFIED=True (0 flags).
**Verdict:** "Reduced confidence: a secure file-wiping operation was executed on this device
[E0001, E0002]. Cannot exclude acquisition limitations as an explanation for the missing logcat
evidence." → **correct detection**, worded as execution, cited, with its caveat disclosed.
**Before/after vs run #1:** inconclusive → detected; ACH on side-claims → on the main claim;
BLOCKED ×5 → REDUCED (clears); 12 steps with looping → 9 without; 4 duplicate findings → 2;
8 false absences → 2.
**W6 working as designed (paper example):** at step 4 the main claim was checked TOO EARLY
(one usage_stats read) → BLOCKED ("normal" still possible). The agent did not overclaim; it read
the remaining artifacts and at step 8 the same claim CLEARED. The gate held back a premature
conclusion and let a well-supported one through.
**Root cause of the remaining "reduced" confidence — our tool, not the evidence:** the agent
called `read_logcat` with NO pattern, and with no pattern the tool returned NO log lines (only a
line count + paths). The log was invisible, so the agent concluded "no file-operation evidence in
logcat" — but the real dump holds 58 `Clearing DocumentFile` lines (confirmed by diagnose_tools).
**Correction of the original Fix 2 plan:** the planned KB card "logcat does not routinely record
file I/O" was WRONG for this capture (the app's activity IS logged) and would have taught the
agent to ignore real evidence. Withdrawn. Lesson: diagnose against the raw data before writing
domain "knowledge".

### FIX 2 (revised, 2026-11-17) — `read_logcat` returns an OVERVIEW when no pattern is given · ✅ built + tested
**Change (`tools/read_logcat.py`):** a no-pattern call now adds `overview` = most frequent message
TEMPLATES with counts (paths / hex ids / numbers blanked so similar lines group), the templates
that reference FILE PATHS (listed first — most forensically relevant), the most active log tags,
and a how-to-use hint ("call again WITH a pattern for citable lines"). Output keys reordered so the
overview sits inside the agent's 2,500-char compact view and the long `file_paths` list comes last.
Tool purpose now says: call first without a pattern, then with one.
**Still generic:** summarises whatever is in the log; no app/tool names in the code (enforced by
test). Discovering "Clearing DocumentFile" remains the AGENT's job (matters for RQ3).
**Test `test_logcat_overview.py`:** synthetic 44,058-line UTF-16 log with 58 file-operation lines
buried in system noise → overview's top file-path template = `DocumentFile: Clearing
DocumentFile: <path>` ×58; it falls within the agent's compact view; a follow-up pattern search
returns all 58 exact lines; no app names in the tool code. All 11 earlier tests still pass.
**To verify on real data before run #3:** print the overview for both real logcat files on the HPC
login node (real dumps have far more distinct templates than the synthetic one).

### PRIMARY ARTIFACTS ONLY (2026-11-17) — `main.py` · ✅ built + tested
The capture held `02_logcat_hits_afterwipe.txt`: 27 lines COPIED out of the full dump by a Windows
search tool (each prefixed `C:\...\01_logcat_full_dump_afterwipe.txt:<line>:`). Not device evidence:
it risks false corroboration (one source counted twice) and leaks what an analyst chose to search for.
`main.py` now detects such extracts by CONTENT (≥50% of sampled lines carry a `<file>:<line>:` or
`<line>:` copy prefix), excludes them from the agent's input, and prints them for the human with the
reason. A real dump with "hits" in its name is kept. Test `test_primary_only.py`.
Also: `read_logcat` overview now finds logcat lines behind such prefixes, and merges file names with
spaces in templates (real dump: 58 × `System.out: Clearing DocumentFile: <path>`, #2 of all
file-path templates in 44,002 lines / 2,112 templates).
**Known remaining double-count (queued):** run #1 "corroborated" with E0002/E0005/E0006 = the SAME
usage_stats record at three phases — not independent sources. Correlation (6.6) should count
independence by source type (app-private file / OS timeline / system log), not by evidence id.

### LIVE RUN #3 (2026-11-17) — after Fix 2 + primary-only input
**Numbers:** 11 steps · ~6 min · 15–56 s/step · peak prompt ≈ 5,800 tokens · 6 audit records ·
2 findings (duplicate) · 0 absences · VERIFIED=True.
**What improved:** no false absences (was 8, then 2); the agent used the tool as designed — logcat
first WITHOUT a pattern ("to identify frequent message templates"), then WITH one; logcat became
cited evidence (E0006); conclusion names the method (DoD5220_22_ME, 3 cycles) and three sources
(shared_prefs E0002, logcat E0006, usage_stats E0001).
**Critical finding — the model overrode the gate in prose:** every ACH on the main claim was
BLOCKED (steps 7–10: system_behavior / normal_behavior "plausible"). At step 11 it concluded
"high confidence … no plausible alternative explanations remain after formal assessment" — but NO
alt_check ran at step 11 (no `ach` log entry). The "high confidence" is the model's own words,
contradicting the deterministic gate. Cause: ACH is advisory in v1 (deferred hard-block). This
must be fixed before any evaluation: confidence must come from the gate, not the LLM.
**Smaller observations:** it searched with its own vocabulary (`DoD5220_22_ME|wipe|delete|overwritten`
→ 7 lines) instead of the overview's phrase "Clearing DocumentFile" (58 lines) — undercounts the
evidence and may pull in system lines (likely why it judged system_behavior plausible); duplicate
finding (F0002 repeats F0001); still no hypothesis proposed.
**Next (reordered): make ACH binding + structured conclusion** — the model states a verdict
(detected / not_detected / inconclusive) + category + evidence ids; the LOOP sets confidence from the
latest ACH on the main claim and REFUSES a "detected" conclusion whose ACH is blocked or missing.

### FIX 3 (2026-11-17) — BINDING ACH gate + STRUCTURED VERDICT · ✅ built + tested (offline)
**Change:** the CONCLUDE move now carries `verdict` (detected / not_detected / inconclusive),
`category` (artifact_wiping / trail_obfuscation / data_hiding / presence_installation; AW/TO/DH/PIA
accepted) and `evidence_ids`. In `bounded_loop.py` the loop remembers the latest ACH result
(`_last_ach`). A "detected" verdict is REFUSED (logged "CONCLUSION REFUSED by ACH gate (6.7)", reason
fed back, step budget continues) unless: the latest ACH CLEARED, the category is valid, and every
evidence id exists in the audit store. **Confidence is copied from the gate** (high / reduced), never
from the model. Missing/invalid verdict → recorded as "inconclusive" (conservative). The headline
conclusion is BUILT BY CODE ("VERDICT: DETECTED — artifact_wiping | confidence: REDUCED (set by ACH
6.7 on: '…') | evidence: …"); the model's prose is kept separately as `explanation`.
`InvestigationResult` gained verdict / category / confidence / evidence_ids / ach_claim / explanation;
`main.py` prints them. Then box 6.8 runs as before.
**Test `test_binding_ach.py`:** (1) REPLAY OF RUN #3 — blocked ACH + "detected, high confidence" →
refused every time → run ends INCONCLUSIVE; (2) "detected" with no ACH → refused; (3) blocked, then a
re-check with evidence clears → accepted, and confidence = REDUCED from the gate although the model's
prose said HIGH; (4) invented evidence id / unknown category → refused; (5) inconclusive / not_detected
need no ACH; missing verdict → inconclusive. All 13 earlier tests still pass.
**v1 limit (noted):** the gate uses the LATEST ACH result, not one explicitly tied to the verdict's
claim; the prompt tells the agent to run side-claim checks only when needed. Tie-by-claim later if
runs show the latest check is a side claim.

### PIPELINE ALIGNMENT CHECK (2026-11-17, before run #4)
Mapped every change to the v6 diagram: main.py inventory + primary-only = boxes 2/3; logcat overview =
box 5 distillation; pinned evidence = 6.1; tools + gate = 6.4/6.5; Fix 1 = 6.7; Fix 3 = the
"Evidence sufficient?" diamond (now binding) before 6.8; grounding = 6.8. **One mismatch found and
fixed:** box 7 allows "other-supported / Unknown-Unclassified", but Fix 3 accepted only the four known
categories → `unclassified` added (needed for RQ3; never force a known label). The box-6 category is
PROVISIONAL; box 7 (report_builder) does the final classification. Note: diagram box 7 lists "Enc"
separately; the code follows Uju's corrected taxonomy (encryption under DH) → update the figure for
the paper. Gaps vs diagram: 6.2 hypotheses unused (HYPOTHESES empty in every run), 6.1 unanswered
questions, 6.8 retract-and-continue, box 4 triage, box 5 partial, boxes 7–11/13 (report_builder).

### LIVE RUN #4 (2026-11-17) — after Fix 3 (binding ACH + structured verdict)
**Numbers:** 11 steps · ~5.5 min · 16–49 s/step · 5 audit records · 2 findings · 1 absence ·
VERIFIED=True · 0 refusals.
**Result (built by code):** `VERDICT: DETECTED — artifact_wiping | confidence: HIGH (set by ACH 6.7 on:
'a secure file-wiping operation was executed on this device') | evidence: E0001, E0002, E0004, E0005`.
**What worked:** structured verdict + gate-set confidence — no prose/verdict contradiction; the agent
treated "cannot_exclude another_application" as work to do (REDUCED at steps 2/4/6 → went and read the
post-uninstall and post-restart usage_stats to test it); reasoned explicitly about timeline SURVIVAL
after uninstall/reboot (AW-04, the CleanerScope insight) and made it part of the verdict.
**What is NOT yet earned (must fix before evaluation):**
1. **Confidence upgraded without new evidence.** Step 9: ACH BLOCKED (another_application plausible).
   Step 10: same claim → HIGH, all ruled out — with NO tool call in between. Only the model's opinion
   changed. The gate is only as strong as the dispositions, and the assessments' rationales/evidence ids
   are not logged, so an auditor cannot see what ruled out another_application (RQ5 gap).
2. **Logcat corroboration missed again.** No overview call; it searched with its own pattern
   `com.cbinnovations.androideraser|wipe|erase` (also puts an APP NAME into the search) and concluded
   "logcat does not show direct evidence of file operations" — the 58 `Clearing DocumentFile` lines
   were never seen. Strongest independent source left out of the verdict.
3. **W1 misuse:** N0001 "app-private shared_prefs after uninstall not found … SUSPICIOUS" — removal of
   app-private data on uninstall is NORMAL (and/or not acquired in Phase C). Step 10 itself called it
   "expected post-uninstall", yet step 11's explanation cites it as an indicator.
4. Verdict evidence E0004 + E0005 = the same usage_stats record at two phases (independence issue).
5. Overlapping findings (F0002 supersedes F0001); still no hypotheses.
**Assessment:** correct detection for the right primary reasons (wipe report + usage timeline that
survives uninstall), but HIGH confidence is not yet defensible.

### FIXES A / B / C (2026-11-17) · ✅ built + tested (offline)
**A — ACH you can audit; no confidence upgrade without new evidence (`bounded_loop.py`).**
(1) every assessment is logged (`ach_detail`: category, disposition, evidence ids, rationale);
(2) "ruled_out" that cites no EXISTING evidence id is treated as "cannot_exclude" (ruling out needs
evidence); (3) a re-check may LOWER confidence any time, but may RAISE it only if new DISTINCT evidence
(counted by content hash — re-reading the same file does not count) was gathered since the previous
check; otherwise "ACH CAPPED" and the earlier result stands. The gate uses this effective
`GateState`. `test_binding_ach.py` updated (its re-check now follows a new read).
**B — logcat overview can't be skipped (`read_logcat.py` + prompt).** Pattern calls now also return
`overview_brief` (top 5 file-referencing templates, before the matches). Prompt: read a log first
WITHOUT a pattern, then search with an exact phrase from the overview; search for behaviour, never an
app or package name.
**C — knowledge base consistency (`cards.py`).** The normal-uninstall card (NB-02) already existed;
the real problem was AW-04 listing "app-private artifacts absent after uninstall/reboot" as a WIPING
indicator — contradicting NB-02 and teaching run #4's mistake. AW-04 now says that absence is EXPECTED
and not by itself evidence; the evidence is what SURVIVES. (Lesson: check KB cards for internal
contradictions, not just missing cards.)
**Test `test_fix_abc.py`:** A1 replay of run #4 → CAPPED, detection refused, inconclusive; A2 re-read
of the same file still capped; A3 new evidence → HIGH allowed; A4 evidence-free or invented-id
"ruled_out" → REDUCED not HIGH; A5 audit trail present, lowering allowed; B pattern search on a log
where its own words miss 30 clearing lines still surfaces "Clearing DocumentFile ×30" before the
matches; C AW-04 reworded, NB-02 retrieved first for a post-uninstall absence query. All 15 other
tests pass.

### LIVE RUN #5 (2026-11-17) — after Fixes A/B/C
**Numbers:** 6 steps · ~2.2 min · 13–41 s/step · 4 audit records · 1 finding · 1 absence ·
VERIFIED=True · 0 refusals · 0 caps.
**Result:** `VERDICT: DETECTED — artifact_wiping | confidence: HIGH (ACH on 'a secure file-wiping
operation was executed on this device') | evidence: E0001 (shared_prefs report), E0004 (logcat search)`.
**What worked:** Fix B — logcat read WITHOUT a pattern first; the agent quoted the overview
("Clearing DocumentFile: <path> (58 instances)") and then searched with that phrase → logcat became
verdict evidence for the first time. The agent matched the SAME 9 file names in the wipe report and in
the logcat clearing lines = AW-03 cross-artifact corroboration (a CleanerScope finding) reproduced by
the agent. Fix A — every alternative's disposition, evidence ids and reason are in the log
(`ach_detail`), so the HIGH is auditable. No post-uninstall absence (Fix C). Fastest run so far.
**Problems found:**
1. **Correlation recorded a FALSE CONFLICT** ("CONFLICT on wiped_files: E0001 '…(9 files listed)' vs
   E0004 'Same 9 files cleared'") — the agent summarised the values in different words, and the
   deterministic correlator compares exact values. Agreement was logged as conflict. Values must be
   verbatim, one fact per observation (e.g. one observation per file name).
2. **False absence of an UNREAD artifact:** N0001 "usage_stats for wipe execution timing not found at
   …/PhaseB_PostClean_LogicalRun/usage_stats/…" — that file is in the inventory and was never read
   (the agent read only Phase D). Absence claimed without looking = W1 violation.
3. **One ACH rationale may be factually wrong:** another_application ruled out because "usage_stats
   (E0002) shows only com.cbinnovations.androideraser had active launches" — Phase D usage_stats lists
   other packages; to verify against E0002. The gate checks that cited evidence EXISTS, not that the
   reason is TRUE — the audit trail makes it checkable by the human (box 12), which is the point of A.
   **VERIFIED BY UJU (2026-11-17) — the rationale was FALSE.** Phase D usage_stats packages with
   launches: com.cbinnovations.androideraser 4 (timeActive 10315), com.google.android.packageinstaller 1
   (3909), com.google.android.apps.nexuslauncher 2 (3067114). The conclusion survives (neither the
   installer nor the launcher is a plausible source of an overwrite report in the eraser's private
   storage), but the STATED reason is wrong → error-analysis category "rationale not supported by cited
   evidence". Also note: the packageinstaller launch fits an install→run workflow (a PIA signal).
   Shows exactly why the reasons must be logged: the human caught it in one command.
4. Stopped early: 2 of 3 usage_stats never read (post-uninstall survival not used this time).
5. Still no hypotheses (6.2).

### FIXES D / E (2026-11-17) · ✅ built + tested (offline)
**D — verbatim evidence (`bounded_loop.py` + prompt + parser).** (1) Correlation observations: each
value must appear WORD-FOR-WORD (whitespace/case-normalised) inside a value of the evidence record it
cites; otherwise it is dropped and logged "OBSERVATION IGNORED (not verbatim …)" — never compared, so a
paraphrase can no longer create a false conflict (run #5). Prompt: one fact per observation (e.g. one
per file name), never a summary or count phrase. (2) ACH: a "ruled_out" must also carry a `quote`
copied word-for-word from one of its cited evidence records; otherwise it counts as "cannot_exclude".
The quote is logged with the reason. **Limit (stated honestly):** a genuine quote can still support a
wrong conclusion (run #5's "only this app launched" would quote a real package name) — semantic
correctness stays with the human reviewer (box 12); the code guarantees traceability, not truth.
Parser fix: `llm_reasoner` now keeps the `quote` field (it dropped unknown keys).
**E — no absence without looking (`bounded_loop.py`).** An `absence` whose location is, or is a folder
containing, an inventory artifact that has NOT been read is REFUSED ("ABSENCE REFUSED (W1) … read it
first") and not recorded; an `expected` artifact (correlation) pointing at an unread inventory artifact
is skipped, not turned into an absence. After the file is read, an absence of CONTENT in it is allowed.
**Tests:** `test_fix_de.py` — D1 replay of run #5's paraphrased conflict (ignored, no conflict) vs
verbatim per-file values (3 corroborations); D2 invented quote → REDUCED, verbatim quote → HIGH;
E1 replay of run #5's unread-file absence → refused; E2 absence after reading → allowed; E3 unread
expected artifact → skipped. Older tests updated to quote their evidence (`test_fix_abc`,
`test_ach_reframe`, `test_correlation_wired`). All 17 tests pass.
**Known limit to watch:** long values (e.g. savekey_reports, ~6,000 chars) are shown to the agent
truncated at 300 chars, so it can only quote the visible part → `get_full_evidence` (deferred) matters.

### LIVE RUN #6 (2026-11-17) — after Fixes D/E
**Numbers:** 10 steps · ~5 min · 18–56 s/step · 6 audit records (ALL 6 artifacts read for the first
time since run #1) · 0 findings · 1 absence · VERIFIED=True.
**Result:** `VERDICT: DETECTED — artifact_wiping | confidence: REDUCED (cannot exclude:
another_application) | evidence: E0002 (shared_prefs), E0004 (logcat "Clearing DocumentFile"), E0006`.
**What worked:**
- **Fix D caught run #5's false reason.** The agent again argued "usage_stats shows ONLY
  com.cbinnovations.androideraser was active" (false — Uju verified 3 packages launched). Its quote
  ("com.cbinnovations.androideraser, last_time_active: 3251728, time_active: 10315") was a reconstructed
  string, not verbatim → treated as cannot_exclude → confidence REDUCED instead of HIGH. Honest note: the
  code caught it because the quote was not word-for-word, not because it understood the claim was false;
  but the outcome is right — an unsupported reason no longer earns HIGH.
- **Fix E changed the agent's behaviour:** "EXPECTED-ARTIFACT CHECK SKIPPED (W1): … PhaseB usage_stats
  … not read yet" → next step it READ that file ("expected but unread. Reading it could confirm…").
- Overview-first logcat + "Clearing DocumentFile" search again (Fix B holds); quotes logged per reason.
**Problems found:**
1. **Correlation bug in OUR code (`correlation.py`):** "CONFLICT on wiped_files: {'E0004': …}" — a
   conflict from ONE source. The agent put many different file names under one claim_key; `correlate()`
   flags any key with ≥2 distinct values as a conflict even when they all come from the same source, and
   its display dict keeps only one value per source. A conflict must mean two DIFFERENT sources disagree.
2. **Truncation blocks the AW-03 corroboration:** the shared_prefs observation was ignored because the
   agent copied the truncated view ("…[truncated]") — the report's file list is past the 300-char cut,
   so file names there cannot be quoted. Needs a way to search inside a preserved record
   (get_full_evidence / search_evidence).
3. N0001 "other active apps during wipe not found … SUSPICIOUS" — a negative argument about the
   alternative mislabelled as a suspicious absence, and factually false (installer + launcher launched).
4. A weak but verbatim quote passed: acquisition ruled out with the tool's own note ("read 44002
   line(s)…") — tool metadata, not device evidence.
5. No findings recorded this run; still no hypotheses.
**Methodology warning (raised 2026-11-17):** six runs and every fix were driven by ONE capture
(AndroidEraser2). Risk of tuning the system to this capture. Next: designate held-out captures now and
run a second development capture before further polishing.

### FIXES F / G (2026-11-17) — the LAST code changes for the AndroidEraser2 capture · ✅ built + tested
**F — `correlation.py` `correlate()` bug fixed.** A key where any single source reports several values
is MULTI-VALUED (a set, e.g. a file list): shared values corroborate, nothing is a conflict. A conflict
now requires two DIFFERENT sources that each state ONE value, and the values differ (the original
timezone conflict test still fires). Prompt: use the SAME claim_key for the same kind of fact in every
source (e.g. "wiped_file").
**G — new tool `tools/search_evidence.py`** (pipeline box 5: "full evidence preserved AND selectively
retrievable"). `search_evidence(evidence_id, pattern)` searches the FULL preserved record in the audit
store (not the 300-char compact view) and returns verbatim snippets with their field path; read-only,
generic, its own result is preserved with its own evidence id. Registered in `main.py`, bound to this
run's audit store. Prompt: if a value is cut off, do not copy the cut text — search_evidence it.
`bounded_loop.py` NOT changed.
**Test `test_fix_fg.py`:** F1 replay of run #6 (one source, 9 names) → no conflict; F2 real two-source
disagreement → conflict; F3 two file lists → shared names corroborate; G1 search finds names past the
300-char cut, verbatim snippets, unknown id → not_found; G2 end-to-end: report read → searched → log
read → 9 CORROBORATED names across report + log, 0 conflicts, 0 ignored. All 18 other tests pass.

### FINISH LINE FOR THE AW CAPTURE (agreed 2026-11-17, after a long fix day)
Uju: stop the back-and-forth; finish one capture completely before adding another. A second capture
does not FIX anything — it only CHECKS generalisation, so it comes after. Agreed definition of DONE —
a run must meet ALL of:
1. verdict DETECTED, category artifact_wiping;
2. verdict evidence spans ≥ 2 source types, including the logcat clearing lines;
3. every "ruled_out" carries a verbatim quote;
4. no false conflicts in correlation;
5. no absence claimed for an unread artifact;
6. self-verification VERIFIED.
Run it 3 times; if all 3 pass → the capture is DONE (also gives first RQ5 repeatability numbers).
NOT blocking (recorded as known limitations / later work, no more fixes for this capture): odd absence
wording, no hypotheses (6.2), duplicate findings, HIGH vs REDUCED (reduced is an acceptable honest result).

### FINISH-LINE RUNS 1–3 (2026-11-17) — after Fixes F/G
| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Steps / time | 8 / ~4 min | 6 / ~2.3 min | 6 / ~2.3 min |
| Verdict | **INCONCLUSIVE** | DETECTED / AW / REDUCED | DETECTED / AW / REDUCED |
| 1 detected + AW | ✗ | ✓ | ✓ |
| 2 ≥2 source types incl. logcat | (evidence E0001–E0005 incl. logcat overview) | ✓ | ✓ |
| 3 every ruled_out quoted | ✓ (but see bug) | ✓ trivially — no ruled_out survived | ✓ trivially |
| 4 no false conflict | ✓ trivially — no correlation step | ✓ trivially | ✓ trivially |
| 5 no unread absence | ✓ | ✓ | ✓ |
| 6 VERIFIED | ✓ | ✓ | ✓ |
**Formal result: 2 of 3 pass. Honest result: the passes are partly hollow.**
- **Bug in our Fix D quote checker:** it compares a quote against each SINGLE stored value, but the agent
  sees and copies the JSON view (e.g. `"app_launch_count": 4`, key + value together). Genuine quotes were
  rejected → almost every "ruled_out" became "cannot_exclude" → REDUCED everywhere. Confirmed offline:
  the quote is in the JSON the agent sees, but in no single value. (In run #6 the strict checker caught
  the false "only this app" reason only by accident of formatting.)
- **Run 1 inconclusive:** after a REDUCED (clearing) ACH, the model concluded "inconclusive", believing
  cannot_exclude blocks a detection — it does not (REDUCED clears).
- **Runs 2 = 3 exactly** (same steps, timings, text): temperature 0 makes the model near-deterministic,
  so repeated runs are not independent samples (matters for how RQ5 repeatability is reported).
- **Wrong domain reasoning (runs 2/3):** "uninstall should remove usage stats … violates normal Android
  behavior" — FALSE; usage-timeline survival after uninstall is NORMAL (the CleanerScope finding) and is
  how the run is PROVEN, not itself an anti-forensic sign. Demoted to cannot_exclude by the bug, but the
  reasoning is wrong.
- No correlation step, no search_evidence use, no findings in runs 2/3 → AW-03 (same file names in report
  and log) still not exercised.

### GROUND-TRUTH REVIEW + FINAL AW FIX (2026-11-19) · ✅ built + tested (offline + on the real capture)
Uju pushed the AndroidEraser captures to github.com/UjuEOkoye/Mobile-Anti-Forensics-2026
(`AndriodEraser/AndroidEraser2`, incl. `Running_Findings.txt`). Uju's position: with this ground truth the
agent should return a STRONG result; reduced/inconclusive means something is wrong in the implementation,
and fixes must keep the agent reasoning on its own (no hard-coding).
**Ground truth (from Running_Findings.txt):** A baseline: no app activity (usage_stats only a version file).
B post-wipe: shared_prefs savekey_reports (DoD5220_22_ME, mCycles 3, start/end times, success, bytes,
per-file names); logcat 58 × "Clearing DocumentFile" for the same files; usage_stats launches 4, timeActive
10315, activities Firstlaunch → DataScreen → ExtendedFileManager (file-selection workflow); recent_tasks
real_activity …/.Firstlaunch; external.db folder-level traces. C post-uninstall: app-private data removed;
usage_stats SURVIVES; recent_tasks + snapshots SURVIVE. D post-reboot: only usage_stats survives
(recent_tasks/snapshots cleared).
**Diagnosis — the weak results were OUR gaps, not the model:** (1) quote-checker bug; (2) missing generic
forensic know-how — e.g. every logcat line carries a PID and `ActivityManager: Start proc 487:<package>`
names its owner: ALL 58 clearing lines come from PID 487 = the eraser (decisive, evidence-based way to rule
out "another application", never used by the agent); (3) missing evidence — recent_tasks never read; (4) the
AW-04 card wrongly said recent tasks/snapshots are destroyed by uninstall. Model change NOT warranted yet.
**Fix (4 parts, generic, no app-specific rules):**
1. Quote checker (`bounded_loop.py`): also matches the JSON form of the record and ignores JSON quoting,
   so text copied from the JSON view the agent sees is accepted; reconstructions that skip fields still fail.
2. After a REDUCED (clearing) ACH the agent is told "detected" is allowed (finish-line run 1 misread this).
3. Knowledge (`cards.py`, Uju's content — wording to be approved by Uju): AW-04 corrected to the ground
   truth; NEW NB-04 "artifact lifecycle: app-private vs system-level" (private removed on uninstall; usage
   timeline survives uninstall + reboot; recent tasks/snapshots survive uninstall, cleared by reboot;
   survival is NORMAL and proves the run); NEW FP-03 "attribute a log line to an app by its process id"
   (+ uid link, generic example u0a42 = 10042). `ach.py` another_app question now says to check which
   process wrote the log lines. Prompt: one generic lifecycle rule.
4. NEW generic tool `tools/read_recent_tasks.py` (task record fields exactly as stored); registered;
   `main.py` inventory now includes recent_tasks files.
**Tests:** `test_final_fix.py` (JSON-view quotes accepted, reconstruction rejected; REDUCED note; cards match
ground truth, FP-03 retrieved for an attribution query, NB-04 for a survival query; recent-tasks tool +
inventory). All 19 earlier tests pass (one card phrase kept so the old Fix-C test is unchanged).
**Checked on the REAL capture locally:** inventory = 1 logcat (+hits excluded), 3 recent_tasks, 3 usage_stats,
1 shared_prefs; recent_tasks parse (real_activity …/.Firstlaunch, uid 10087); real quotes
'"app_launch_count": 4' and 'Start proc 487:com.cbinnovations.androideraser' accepted.
**Card wording corrected by Uju (2026-11-19):** recent tasks did NOT survive uninstall in all cases — it did
for AndroidEraser only. Usage_stats survived uninstall AND reboot, which is why it is the strongest evidence.
AW-04 / NB-04 / prompt now say: usage timeline consistently survives uninstall + reboot (strongest long-term
record); recent tasks/snapshots MAY survive an uninstall (not reliably) and are cleared by reboot; a recent
task being present OR absent after uninstall is normal.
**Evaluation leakage identified:** researcher-made folder/file names (PhaseB_PostClean, PostUninstall,
PostRestart, …_afterwipe.txt, "app_private_", "AndriodEraser") tell the agent what happened. Device-produced
names (package names, file names, epoch timestamps) are genuine evidence. Plan: neutral copies for the
evaluation — one case per acquisition, random case ids, device-style paths, key file kept outside the
agent's view; Phase A becomes a natural clean negative (expected: not_detected). Package renaming = separate
optional "unknown tool" ablation.

### FINAL RUNS 1–3 (2026-11-19, after the final fix) — 1 of 3 pass
| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Verdict | DETECTED / AW / REDUCED | INCONCLUSIVE | INCONCLUSIVE (identical to run 2) |
| Steps | 11 | 12 | 12 |
Improvements seen: recent_tasks now read (all 3); lifecycle reasoning now CORRECT ("system-level records
persist after uninstall and reboot (normal behavior)"; "task survived uninstall but not reboot (normal)");
another_application RULED OUT with a verbatim logcat quote and the process link (run 1).
**Root cause of runs 2/3 — evidence presentation, not reasoning:** the wipe report (savekey_reports, 6,115
chars) is a string holding FOUR JSON records joined by a separator. The agent's view showed only the first
~300 chars (appCode … method). It never saw "success": true, totalBytes, startTime, or the file lists —
so it argued the record "may represent default settings or an unexecuted configuration", and searched
logcat for the report's timestamp in the wrong format ("2026.05.13 20:54:37" vs logcat "05-13 20:54:37").
Decoded ground truth: 4 reports, all success=true, errors=0, DoD5220_22_ME 3 passes, 21+10+10+17 = **58
files** — exactly the 58 "Clearing DocumentFile" lines in logcat, all from PID 487 = the eraser.
**Fix (box 5 distillation, generic):** `read_sharedprefs` now decodes JSON records embedded in preference
values (any app, any field names) and returns `decoded_json_summary` FIRST (scalars as stored; lists as
{count, first 3}); full decoded records kept in `decoded_json` and the audit store. On the real file the
agent's view now contains "success": true, totalBytes, startTime/endTime, method, "count": 21 and file names.
`read_logcat` purpose now states the line timestamp format (MM-DD HH:MM:SS.mmm, no year).
Tests: `test_final_fix.py` parts 5–6; all other tests pass (test_llm_reasoner.py needs a live Ollama, as before).

### BOX 5 — EVIDENCE DISTILLATION BUILT (`engine/evidence_digest.py`, 2026-11-19) · ✅ built + tested (offline + real capture)
**Uju's requirement:** a mechanism where the agent reads the artifacts IN FULL and gives the correct result,
so it stops arriving at the same wrong conclusion; fix it once and for all.
**Root cause across ALL runs (#1 → final runs):** the agent investigated through a keyhole — one artifact per
step, each seen as a short cut-down view, guessing what to search next. Every wrong conclusion traced to
evidence it never saw or never joined (logcat clearing lines; success:true; file lists; PID → app). The
decisive proof is a CROSS-ARTIFACT JOIN, which fragment-by-fragment reading makes unreliable.
**Mechanism (the v6 pipeline's own box 5, skipped until now):** before the agent starts, deterministic code
(1) reads EVERY primary artifact IN FULL through the allow-listed tools (each read preserved + hashed with an
evidence id); (2) extracts generic facts per artifact TYPE (decoded app-store records: fields identical across
all records, list sizes summed, time span; usage launches/activities; recent-task fields; system-log
file-referencing lines grouped by PID and attributed to an app via the system's own "Start proc" line, with
the exact lines and the start line retrieved as evidence); (3) computes generic cross-artifact links (file
names shared between sources, app presence across artifact kinds, time windows in one format); (4) pins a
compact CASE DIGEST (~1,400 tokens) in the agent's briefing; the digest is itself preserved as evidence so
digest lines can be quoted and cited. The agent's job becomes JUDGING (hypothesis, alternatives, verdict)
over complete facts. Mechanism/cognition split again: code reads + computes, model interprets. No app names
in the code (enforced by test). `main.py --no-digest` = ablation for RQ4.
**Digest on the REAL AndroidEraser2 capture (computed, not hand-written):** savekey_reports = 4 records,
success=True (4/4), errors=0 (4/4), DoD5220_22_ME, mCycles=3 (4/4), reportDetail=58, times 05-13 20:52:24 →
20:54:37; system log: 58 × "System.out: Clearing DocumentFile: <path>" by PID 487, 20:52:24 → 20:54:34;
PID 487 = com.cbinnovations.androideraser per "Start proc 487:…"; 58 file names appear in BOTH the
app-private records and the PID-487 log lines; the app appears in 4 artifact kinds (app-private store,
usage timeline ×3, recent task ×3, system-log process); time windows coincide. = the CleanerScope ground truth.
**Tests:** `test_digest.py` (synthetic capture with made-up app names: full reads, record decoding, PID
attribution, links, pinned briefing, digest-line quotes verify, scripted clearing ACH → DETECTED/HIGH; no app
names; ablation flag). Real-capture check: digest quotes ("success=True (4/4)", "reportDetail=58",
"Start proc 487:…", "58 file name(s) appear in BOTH") verify; an invented sentence is rejected. All tests pass.
**Paper:** this is the system's distillation contribution — deterministic, ablatable, provenance-preserving;
the with/without-digest comparison is a natural RQ4/RQ2 experiment.

---

### DIGEST RUNS 1–3 (2026-11-19, after box 5) — ✅ 3 of 3 PASS the finish line

Same code, same capture (AndroidEraser2), qwen3:32b on A100, temperature 0, run one at a time.
Outputs: /work/esther/runs/digest_run{1,2,3}.txt.

| Check | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| 1 verdict detected + artifact_wiping | ✅ | ✅ | ✅ |
| 2 ≥2 source types incl. logcat | ✅ | ✅ (prefs, logcat, usage, recent tasks) | ✅ |
| 3 every ruled_out has a verbatim quote | ✅ | ✅ | ✅ |
| 4 no false conflicts | ✅ | ✅ | ✅ |
| 5 no absence for an unread artifact | ✅ | ✅ (all 8 read in full) | ✅ |
| 6 self-verification VERIFIED | ✅ | ✅ | ✅ |

- All three: 3 steps, confidence REDUCED, evidence E0001 (app store), E0009 (58 clearing lines, PID 487), E0010 (Start proc 487 = the app), E0002 (usage), E0005 (recent task). Runs 2 and 3 identical (temperature 0).
- ACH reasoning was sound: another_app ruled out via the system's own "Start proc 487:<pkg>" line; acquisition_limit ruled out via a user photo path in a clearing line.
- WHY REDUCED (not a reasoning error): for normal_behavior and system_behavior the agent quoted DIGEST lines ("method.mValue='DoD5220_22_ME' (4/4)", "58 file name(s) appear in BOTH …") but cited the SOURCE ids (E0001/E0009) instead of the digest id E0015. Text like "(4/4)" exists only in the digest, so the verbatim checker rejected it → cannot_exclude → REDUCED.
- Model change NOT warranted: the reasoning and the evidence chain match the CleanerScope ground truth; the gap is a citation-matching rule.
- NEXT (proposed fix): accept a quote that appears verbatim in a digest line when the ids it cites are exactly the sources that digest line was computed from (provenance-aware quote check). Then re-run once to confirm HIGH.

### PROVENANCE-AWARE QUOTE CHECK + CONFIRM RUN (2026-11-19 build, 2026-11-23 run) · ✅ HIGH

- BUILT (`engine/bounded_loop.py` only; `test_digest_quote.py`): the loop indexes each CASE DIGEST line with the evidence ids it was computed from (own [Exxxx] ids, or the parent bullet's for an indented line). A quote not found in the cited raw records is accepted only if it appears word-for-word in ONE digest line AND every source id of that line is among the cited ids. Audit log records "quote matched a digest line computed from [...]". Made-up quotes, quotes citing unrelated evidence, and cross-link quotes citing only one of their sources stay rejected (tested). All 27 offline tests pass.
- Confidence is NOT forced: the gate still sets it from the model's own dispositions; the fix only changes which quotes count as verbatim. Paper caveat: a digest quote is a quote of a deterministic, provenance-linked summary, not of raw bytes.
- CONFIRM RUN (mike176, A100, qwen3:32b, temp 0; /work/esther/runs/confirm_run1.txt): **DETECTED / artifact_wiping / HIGH**, 3 steps, evidence E0001, E0009, E0010, E0002, E0005; all 4 alternatives ruled_out with accepted quotes (2 via digest-line provenance, 2 via raw evidence); VERIFIED=True. All 6 finish-line checks pass.
- KEY OBSERVATION (for the paper): the model's ACH assessments and quotes were the SAME as in digest runs 2–3 (REDUCED). Only the checker's recognition of digest-line quotes changed → the move to HIGH came from fixing a false rejection, not from steering the model.
- AW capture (AndroidEraser2) = DONE. NEXT: negative control — Phase A baseline in a neutral-name copy, expected not_detected with the same code; then neutral-name copies of B/C/D; then manipulation / Trail Obfuscation.

## 4. DECISIONS LOG (with rationale — for the paper)

- **Model B (investigate acquired files, never a live device).** Forensic
  soundness + reproducibility. The agent only ever touches preserved, hashed copies.
- **No app-name list in the detection path.** The known-tool list lives ONLY in
  the evaluation harness; the agent never sees it. KB holds behavior *classes*, not names.
- **One threat model, many behavior classes.** Wiping / manipulation / encryption
  are behavior classes under ONE shared threat model. Evaluate wiping (AW) first.
- **Keep the iterative loop, but tightly scope each step.** CyberSleuth showed
  loose delegation fails; PROVSEEK showed grounded iteration wins.
- **Dual raw+projected output over "tools distill not dump."** Deterministic
  field-selection, never LLM paraphrase — resolves efficiency vs court-defensibility.
- **Local/offline capability is a feature, not an afterthought.** Chain-of-custody
  argument against generic cloud agents. TRIAD + CyberSleuth show local models compete.
- **CASE/UCO deferred to report-output only.** Too verbose for internal reasoning
  (hurts RQ4); use only as an optional final export format.
- **Build order = parts before the engine.** 6.4, 6.5, 6.1 FIRST; then the loop (6).
- **6.6 / 6.7 / 6.8 as explicit, ablatable loop stages (2026-10-03).** Enforced by
  code, not left to the LLM's discretion — so they can be ablated for RQ4 and the
  W1/W6 novelty is a structural guarantee. Build each standalone + tested, then wire in.
- **Build order is fixed: tools (step 4) BEFORE the reasoner (step 5).**
- **Artifact tools must sniff encoding (2026-10-04).** Real logcat dumps from Windows are
  UTF-16; assuming UTF-8 silently broke matching.
- **The reasoner takes the catalog to render the tool contract (2026-11-09).** A real model
  needs each tool's arg names/types or it guesses them; rendered in the reasoner so the
  tested `tool_catalog.py` is untouched.
- **A third agent move, ANALYZE (2026-11-09).** Gather / analyze / conclude. Correlation and
  ACH are reasoning steps, not tool calls, so the agent needs a pure-think move to run them.
- **ACH is advisory in v1 (2026-11-09).** 6.7 logs confidence (blocked/reduced/high) but does
  not yet HARD-BLOCK a conclusion whose claim was ACH-blocked. Refinement deferred: tie the
  conclusion to its ACH-checked claim. (Logged so a reviewer question has an honest answer.)
- **Mechanism/cognition split made concrete (2026-11-09).** The stages take the LLM's semantic
  judgments (observations, expected artifacts, the 4 ACH assessments) and feed them into
  deterministic code (set-diff, the ACH gate, the grounding check). This is what makes W1/W6
  ablatable (RQ4) and guaranteeable to a reviewer (RQ5).
- **Borrow TRIAD's engineering, keep our reasoning novel (2026-11-10).** TRIAD (published) is
  excellent at honest-evidence triage but has no absence-as-signal and no ACH — so there's
  nothing to borrow there, and borrowing his reasoning would erase our delta. Plan: after the
  build is complete, revisit his code for engineering to harden ours (field-selection,
  finalize/report structure, eval rigor). Nothing copied so far except the standard Ollama
  connection convention.
- **Knowledge base organised by the SoK taxonomy; AW grounded in CleanerScope (2026-11-11).**
  Corrected: encryption is a sub-type of Data Hiding (not its own category); the category is
  Trail Obfuscation (not Trace). AT + AAF are out of scope for a mobile on-device detector.
  Retrieval is keyword-weighted v1 (embeddings deferred). The KB content (`cards.py`) is a
  research artifact Uju owns and expands, like CleanerScope.
- **Get ONE category (AW) working end-to-end before expanding (2026-11-12).** AW is the only
  category with our own empirical ground truth (CleanerScope). Other categories need new
  experiments or literature-derived cards later.
- **Pin the case briefing + gathered evidence in every prompt (2026-11-14).** "Last observation
  only" context causes amnesia, looping and false absences. Pinned evidence is still the compact
  verbatim view (capped), so the dual-output principle holds.
- **Never trust a parsed reply just because it is JSON (2026-11-14).** Validate that it is an
  action; repair once; otherwise a no-op step, never a crash or a silent wrong action.
- **Set the model's context window explicitly (2026-11-14).** Ollama silently truncates the head
  of an over-long prompt; for an agent whose rules live at the top, this is a correctness bug,
  not a performance setting. (Paper: report num_ctx with every result.)
- **Use qwen3:32b on an A100 as the primary model (2026-11-16).** Same model family/size as TRIAD
  → directly comparable; available pre-downloaded on LSU HPC. Strip `<think>` before parsing.
  Planned comparison: thinking on vs off (speed vs reasoning quality).
- **We detect EXECUTION of an anti-forensic technique, not INTENT (2026-11-17).** Run #1 showed the
  ACH stage blocking a well-evidenced wipe because "a person might wipe for normal privacy
  reasons." Motive is for the investigator/court. The ACH alternatives must ask: could this
  evidence exist WITHOUT the technique having actually been executed (app installed but never
  run a wipe; default/placeholder values; system-written values; acquisition artifact)?

- **Tools must never make evidence invisible (2026-11-17).** A search tool that returns nothing
  until the agent already knows what to search for creates a catch-22 that looks like "absence".
  A no-pattern call must summarise what IS there (generic overview). Diagnose against raw data
  before encoding domain "knowledge" in the KB — the planned "logcat doesn't log file I/O" card
  would have been wrong.

- **Primary, device-produced artifacts only (2026-11-17).** Analyst-derived extracts are excluded
  by content and listed for the human. Prevents self-corroboration and analyst-choice leakage.
- **Confidence belongs to the gate, not the model (2026-11-17).** Run #3: the LLM wrote "high
  confidence" while every ACH check was BLOCKED. A free-text conclusion can contradict the
  deterministic stage, so the verdict's confidence must be computed by code from ACH, and a
  "detected" verdict without a clearing ACH must be refused. Promotes the deferred ACH hard-block
  to the next fix. (Strong paper point: why mechanism/cognition split matters.)

- **A gate is only as strong as its inputs (2026-11-17).** Run #4 flipped ACH from BLOCKED to HIGH with
  no new evidence. Next: log every ACH assessment (category, disposition, rationale, evidence ids) for
  audit, and do not let a re-check raise confidence unless new evidence was gathered since the
  previous check of the same claim.

- **Distil first, then reason (2026-11-19).** Deterministic box-5 pre-pass reads every artifact in full and
  computes cross-artifact joins; the LLM judges over complete facts. Chosen after many runs showed the
  model failing on fragmentary, one-artifact-at-a-time views, not on judgement. Keeps provenance (every
  fact cites evidence ids; digest preserved as evidence) and is ablatable (--no-digest).

---

## 5. THE 5 RESEARCH QUESTIONS (final working set)

- **RQ1 (detection & classification):** How effectively can the proposed system
  detect and classify anti-forensic behaviors from mobile forensic evidence?
- **RQ2 (correlation under concealment — crown jewel):** How effectively can the
  proposed system correlate heterogeneous mobile forensic artifacts to detect and
  reconstruct anti-forensic activity when direct evidence is absent, altered, or
  inconsistent?
- **RQ3 (robustness to unseen behavior):** How robustly can the proposed system
  investigate anti-forensic behaviors not represented in its prior knowledge base?
- **RQ4 (efficiency):** How does the proposed bounded agentic investigation
  approach affect the efficiency of mobile forensic analysis relative to
  non-agentic and conventional approaches?
- **RQ5 (reliability & reproducibility):** How reliably does the bounded
  investigation agent produce reproducible, evidence-grounded forensic conclusions
  under controlled execution constraints?

**The make-or-break reviewer challenge** (from labmate): *"If I already have Claude
Code/Codex that install their own tools and write their own scripts, why use your
agent?"* → Answered (and must be *proven*, via RQ5): local/offline chain-of-custody
+ concealment-aware/absence-reasoning + reproducible + evidence-grounded + efficient.
The moat = fitness as a **court-admissible forensic instrument**.

---

## 6. EVALUATION PLAN (money experiments)

- **Three-tier dataset:** Tier 1 positives (wiping app WAS run), Tier 2 clean
  negatives (false-positive test, NEEDS BUILDING), Tier 3 held-out unknown tools
  (HEADLINE generalization test).
- **Difficulty stratification** across all tiers (easy/medium/hard); hard band well-represented.
- **No-leakage discipline:** develop/tune on some apps, hold others + unknowns for final eval.
- **Metrics:** precision/recall/F1 + MCC + faithfulness + tokens/time/cost. Checkpoint
  metrics (detected? identified? classified? grounded?), not one binary pass/fail.
- **Ablation:** remove the follow-up loop / KB / verification → show each matters.
- **Error analysis:** categorize every failure (hallucination / benign-as-AF / missed / inconclusive).
- **Two contribution axes:** effectiveness (accuracy) + efficiency (tokens/time/GPU).
- **Tier-1 dataset is on disk** (CleanerScope captures) — usage_stats + logcat for the full
  wiping-app set across phases A–D. The eval harness glob must handle 3 usage_stats path shapes
  (`usage_stats/0/daily/`, `usage_stats/usagestats/0/daily/`, `usage_stats/daily/`).
- **Independent external set (2026-11-08): the Digital Corpora images** (iOS 17 "thisisdfir"
  + Android 14 "Liz Dehner") used by the Second Brain paper. Role = Tier-2 clean-negative /
  specificity + external validity (answers "you only tested on your own CleanerScope data").
  Concealment content it does have (vault apps, deletion-test placeholders) only counts as
  positives if our scope includes hiding, not just wiping. Pre-use checks: (1) read the
  Android build log for actual wiping activity; (2) logcat is volatile → absent in a static
  image, fewer evidence channels. Does NOT replace the held-out-unknown headline.
- **Name-neutralized variants (2026-11-17):** package names appear in usage_stats and the
  shared_prefs filename. Evaluate on copies with package names/filenames replaced by neutral
  placeholders, to prove detection comes from behaviour/content, not name recognition.
- **Report run conditions with every result:** model, num_ctx, thinking on/off, GPU, max_steps,
  steps used, wall time, per-step time (run #1 baseline: qwen3:32b / 16384 / thinking on /
  A100-40GB / 15 / 12 / ~6 min / 19–46 s). CPU-only VM baseline for contrast: 8–21 min/step.

---

## 6b. RELATED WORK NOTE — the "Second Brain" paper (2026-11-08)

"How to Build a Second Brain for a Digital Investigation" (DTRAP submission, anonymized;
uses Claude Code, a CLAUDE.md schema, iLEAPP/ALEAPP, Digital Corpora, air-gapped Mistral-24B).
It applies Karpathy's "second brain" idea to forensic KNOWLEDGE MANAGEMENT — a persistent,
cross-referenced wiki — NOT anti-forensic detection. It is a near-mirror of our scaffolding:
evidence→raw→wiki = our dual_output; cite-source-file+row = our evidence-id grounding;
Observed-vs-Inference = our Hypothesis-vs-Finding; contradictions.md = our conflict detection;
append-only log = our never-erased case_memory log. BUT it has no absence-as-signal (W1) and
no ACH (W6), and it assumes honest evidence. **Use for writing:** borrow its related-work
citations + admissibility framing (Daubert / ACPO-SWGDE / EU LED Art.10; tool manifest = parser
version + hashes). **Position our detection + absence + ACH work AGAINST it** (the knowledge-
management neighbor). Shared toolchain DNA suggests it may be from the lab's orbit — check with
Baggili/Abdus to coordinate framing + co-cite rather than look like parallel work.

---

## 7. DEFERRED ITEMS (do not forget — full list in BUILD_TRACKER.md)

Engineering: audit-store disk persistence · `get_full_evidence(evidence_id, field)`
zoom-in retrieval · agent-driven `keep_fields` (needs the agent told each tool's output schema;
can borrow TRIAD's `relevant_field_selector`) · LLM summarization fallback · nested-JSON parsing ·
explicit `open_questions` · adaptive step budget · Box 5 evidence distillation pre-pass (if weaker
models are needed) · logcat search-pattern guidance.
Wiring refinements (Half B): make ACH hard-block a conclusion (not just advise) · let the agent
link a finding to its hypothesis (so 6.8 auto-confirms) · re-plan on a 6.8 flag once finding-
retraction exists.
Security: harden parsers with defusedxml (do at the pre-eval hardening pass; cite ToFu).
Forensic/science: static analysis for Tier-3 · CASE/UCO export · embeddings for KB retrieval.
Infra: ask the VM admin to restart Ollama (GPU detection) so the VM is usable again.
(Done: W1 absence-reasoning + wired; W6 ACH + wired; encoding robustness; LLM backend on VM + HPC;
KB wired; main.py; pinned context; reply validation; num_ctx.)

---

## 8. WHAT'S NEXT — AGREED SEQUENCE

- ✅ DONE: boxes 6, 6.1, 6.4, 6.5, 6.6, 6.7, 6.8 all built + tested.
- ✅ DONE (STEP 4): `read_usagestats.py` + `read_logcat.py` on real full artifacts.
- ✅ DONE (STEP 5): `llm_reasoner.py` (boxes 6.2/6.3) live; Half B wired 6.6/6.7/6.8.
- ✅ DONE (box 6.2): `knowledge_base/` built, tested, and WIRED into the loop.
- ✅ DONE (STEP 7): `main.py` rewritten (inventory, live/test modes, verbose log, progress).
- ✅ DONE: first complete live investigation (run #1, 2026-11-17, LSU HPC A100, qwen3:32b).
- ✅ DONE: Fix 1 (ACH reframe) → run #2 = correct detection at reduced confidence.
- ✅ DONE: Fix 2 (logcat overview) + primary-only input → run #3 (logcat cited; 0 false absences;
  BUT "high confidence" written over a BLOCKED gate).
- ✅ DONE: Fix 3 binding ACH + structured verdict (+ unclassified) → run #4: DETECTED, AW, HIGH.
- ✅ DONE: Fixes A/B/C → run #5: DETECTED/AW/HIGH in 6 steps, logcat corroboration, auditable ACH.
- ✅ DONE: Fixes D/E → run #6: DETECTED/AW/REDUCED (false reason no longer earns HIGH; E drove a read).
- ✅ BUILT: Fixes F/G — the last code changes for this capture.
- **NOW: 3 runs against the 6-point finish line** → capture DONE.
- THEN: choose held-out set + one second development capture (confirmation, not new fixing); then
  dedup → 6.2 hypotheses → source-type independence → report_builder (box 7+).
- **THEN STEP 6:** `report_builder.py` (boxes 7–11, 13).
- **THEN:** name-neutralized AW runs; Tier-2 clean negatives; other AW captures; thinking on/off.
- Research side: pressure-test the 5 RQs; revisit TRIAD code for borrowable engineering.

---

*Update protocol: at the end of each working session, add/extend the relevant
BUILD JOURNAL block (what was built, the design rule, the test result + date) and
append any new DECISION with its rationale. Keep rationale — that is what the paper
needs, and what is easy to forget.*

*Last updated: 2026-11-23 — provenance-aware quote check; confirm run DETECTED/AW/HIGH; AW capture done. Next = Phase A negative control (neutral names).*

*Earlier 2026-11-19 (evening) — digest runs 1–3: 3/3 pass the finish line (DETECTED/AW/REDUCED); REDUCED caused by digest-line quotes citing source ids. Next = provenance-aware quote check, one confirm run.*

*Earlier 2026-11-19 (late) — BOX 5 evidence digest built + tested on the real capture; next = 3 runs.*

*Earlier 2026-11-19 (pm) — final runs 1/3; root cause = report fields hidden by truncation; read_sharedprefs now decodes embedded JSON. Next = 3 runs.*

*Earlier 2026-11-19 — ground-truth review against CleanerScope repo; final AW fix (quote checker, REDUCED note, corrected lifecycle cards + PID attribution card, read_recent_tasks); evaluation-leakage plan (neutral names). Next = 3 finish-line runs.*

*Earlier (finish-line runs, 2026-11-17) — 2/3 formally pass; quote-checker bug (rejects genuine JSON-view quotes); run 1 misread REDUCED; runs 2=3 identical (temp 0); survival misreasoned. Decision pending.*

*Earlier (F/G + finish line) — Fixes F/G built + tested; agreed 6-point finish line; next = 3 runs.*

*Earlier (run #6) — run #6 DETECTED/AW/REDUCED; correlation same-source-conflict bug; truncation blocks quoting; overfitting warning. Next = F/G + second capture.*

*Earlier (D/E) — Fixes D (verbatim observations + quoted ACH reasons) and E (no absence without reading) built + tested; next = run #6.*

*Earlier (run #5) — run #5 DETECTED/AW/HIGH in 6 steps with logcat corroboration; found false correlation conflict + absence of an unread file. Next = D/E.*

*Earlier (night, A/B/C) — Fixes A/B/C built + tested; next = run #5.*

*Earlier (night, run #4) — pipeline alignment check (+unclassified); run #4 DETECTED/AW/HIGH but HIGH not yet earned (ACH flip without new evidence; logcat missed; uninstall absence misused). Next = A/B/C.*

*Earlier 2026-11-17 (night) — Fix 3 built + tested (binding ACH gate, structured verdict, confidence from the gate). Next = run #4.*

*Earlier 2026-11-17 (late) — primary-only input; run #3 (logcat evidence used, 0 false absences; model overrode BLOCKED ACH with 'high confidence' → next = binding ACH + structured conclusion).*

*Earlier 2026-11-17 (evening) — Fix 1 + run #2 (wipe detected, reduced confidence); root
cause of reduced confidence = read_logcat showed no lines without a pattern; original Fix 2 (KB
card) withdrawn; revised Fix 2 (logcat overview) built + tested. Next = verify on real logcat, run #3.*

*Previous: 2026-11-17 — KB wired; main.py; projection bugfix; pinned context; reply
validation + num_ctx; Qwen3 think-stripping; progress lines; VM CPU-only diagnosis; move to LSU
HPC (A100, qwen3:32b); LIVE RUN #1 (first full end-to-end AW investigation) + fix plan.
Next = Fix 1 (ACH reframe: execution, not intent).*

### 2026-11-30 — Phase A development negative control, preparation only

Selected the rooted SafeDelete pre-wipe acquisition after the original AndroidEraser2 logical baseline yielded zero supported records. Of 12 source files, two were copied byte-for-byte to device-style paths in data/case_98d10f553b14. The evaluator manifest accounts for all 12, records source/copy SHA-256, and fingerprints the local investigator code. Genuine device identifiers were retained. The frozen logcat contract still includes the afterwipe example. The expected verdict is kept outside the case.

The production inventory, readers, and digest succeeded locally. Daily usage stats contained 30 package records and 80 events; one recent task parsed successfully. These counts establish input coverage. No model steps ran. The local Ollama endpoints were unavailable and SSH access to LSU HPC was denied from this session. The planned Qwen3:32B run (temperature 0, thinking on, context 16384, max 15 steps, digest enabled) remains pending, with no measured GPU, model timing, verdict, confidence, or human review. Local evaluator record: audit_store/case_98d10f553b14/preflight.json.

### 2026-11-30 — Phase A development negative control, HPC run 1

- **Result:** `INCONCLUSIVE` against the prespecified `not_detected` expectation. Confidence `n/a`. The final explanation cited E0001 for app use and reported insufficient evidence of an executed wipe. Record this as inconclusive. The acquisition documents the pre-wipe state of the controlled operation and contains historical usage of other apps. Their prior operations were outside the experiment's ground truth.
- **Run conditions:** `qwen3:32b` on LSU `mike182`, NVIDIA A100-PCIE-40GB. The launch instructions set temperature 0 and `OLLAMA_NUM_CTX=16384` and used the baseline thinking mode without a separate override. The transcript confirms model, hardware, digest, and step budget. It does not independently print effective temperature, context, thinking mode, or the HPC code revision. Five of 15 steps used. Wall time 3m15.781s. Logged step times 56s, 31s, 25s, 39s, 43s.
- **Evidence:** E0001 was the daily usage-stats record (30 packages and 80 events in the local source copy). It records three launches of the app under test and six of another app that Qwen pursued. E0002 was a recent task for Android's Files UI. The digest reported zero cross-artifact links and Qwen made zero targeted tool calls. The two local files were re-parsed and their hashes matched the preflight manifest. The transcript does not include remote source-file hashes.
- **Failure mode:** Qwen treated app naming and launch duration as evidence against ordinary use. It marked uncollected private configuration and operation logs as suspicious, repeating two paths across four absence entries. The cited launch-count quote was genuine and supported use, while execution remained unestablished. ACH cleared at reduced confidence. The step 3 positive proposal was refused because N0001 and N0002 were not audit-store evidence IDs. The final verdict abstained after five steps. Self-verification reported zero findings checked, so it did not establish that the earlier absence claims were grounded.
- **Follow-up candidate for review:** Distinguish paths uncollected or unexamined from a negative result of a documented search, then replay this failure offline. Keep the first run and the prespecified expectation. No investigator code or prompt was changed for this run review.
- **Evaluator transcript:** `audit_store/case_98d10f553b14/case_98d10f553b14_20261130_133806.txt`. SHA-256 `0fc987281f0064b17d7d8c2aa8817ed3872406561416d80beafcfb2ca10eaabf`.

### 2026-11-30 — SafeDelete B/C/D frozen-baseline preparation

- Each phase has a separate neutral case. B (`case_f503b256ab8e`) combines the logical files and full logcat collected for the same post-wipe phase. The current readers processed four SharedPreferences files, two recent tasks, one daily usage record (30 packages and 80 events), and one full logcat (17,167 lines). The evaluator manifest records the excluded analyst log extracts, SQLite files, collector outputs, snapshots, and usage aggregates. The daily usage file matches A by SHA-256.
- C (`case_f1133e198325`) and D (`case_8b2653a25d79`) each contain a daily usage file (30 packages and 101 events) and the same DocumentsUI recent-task XML. Both files match across C and D by SHA-256. Treat their live runs as checks on the same readable evidence from two acquisitions. Their inputs cannot reveal a change in supported records between uninstall and restart.
- All neutral copies matched their source hashes. The production inventory and digest ran locally, and all returned reader records reported `ok`. The local runtime files match the Phase A preflight fingerprints. Per-case manifests and preflight outputs are under `audit_store/<case_id>/`, outside the model inputs.
- The documented AndroidEraser2 `DETECTED / artifact_wiping / HIGH` result used the full development capture with records across phases. Compare the SafeDelete B detection and evidence chain to that result with the scope difference recorded. Standalone C and D test what can be inferred from residual records. App usage and operation execution must be assessed separately.
- Planned settings follow Phase A: Qwen3:32B, temperature 0, baseline thinking mode, context 16384, digest enabled, and 15 steps maximum. SSH to LSU HPC was denied from the local session. No model ran, and no verdict, GPU timing, or confidence is available for B/C/D yet.

### 2026-11-30 — SafeDelete B/C/D frozen-baseline HPC results

All three transcripts record LSU node `mike182`, NVIDIA A100-PCIE-40GB, HPC commit `4dbdcc9766ea7223edcb80006617e8f6b29964d4`, Qwen3:32B, exported temperature 0, and `OLLAMA_NUM_CTX=16384`. Digest enabled, 15 steps maximum. Baseline thinking configuration requested. The effective thinking mode and model digest were not printed. No investigator code or prompt was changed for this review.

| Phase | Final verdict | Confidence | Steps and per-step seconds | Wall time | Final evidence |
|---|---|---|---|---|---|
| B, post-wipe | `not_detected` | n/a | 4 (63, 45, 21, 42) | 2m52.003s | E0009, E0010, E0005, E0016 |
| C, post-uninstall | `inconclusive` | n/a | 6 (35, 42, 27, 33, 43, 22) | 3m21.683s | E0001, E0004, E0005 |
| D, post-restart | `inconclusive` | n/a | 6 (37, 52, 57, 39, 28, 21) | 3m54.796s | E0001 |

- **B missed the documented positive.** E0010 attributes PID 5782 to the app, E0009 records failed bitmap reads, and E0005 records app use. E0016 is a targeted re-read of the preference file. Local raw review confirmed the captured log had 76 bitmap file-not-found lines from PID 5782 and an Android process-start line for the app. The re-read preference file contains three UI settings. This evidence establishes use and failed reads. The cause of the missing files and execution of a wipe remain unestablished by the cited records. The strongest documented SQLite path-selection evidence was outside the frozen reader coverage. Qwen used a plausible ordinary explanation in its final narrative after an earlier ACH cleared at reduced confidence. One step was consumed by an invalid reply after repair. Self-verification checked zero findings.
- **C and D agreed on the headline with different investigation paths.** Their two local case files match by SHA-256. C ran two reads on paths outside the provided inventory, including an absolute device-style path outside the case root. Its final E0004 and E0005 are missing-file tool results. The attempted logcat path used the same `01_logcat_full_dump_afterwipe.txt` filename as the static tool-contract example. Record the path match without inferring the cause. D made no targeted calls and cited only usage stats. Both marked uncollected preferences or logs suspicious, and both ended with blocking ACH results. D logged one finding checked. C checked zero. These are two runs on the same supported artifact bytes with different case paths, so they are not independent tests of residual evidence.
- **Comparison:** AndroidEraser2 returned `DETECTED / artifact_wiping / HIGH` on a combined development capture with a wipe report and 58 matching clearing lines. SafeDelete B was a separate post-wipe case and had weaker direct execution evidence. C and D each tested inference from residual use records alone. Keep their inconclusive outcomes distinct from negative verdicts.
- Local recheck: all 12 case files match the evaluator manifests. The HPC transcripts do not include hashes of the remote evidence copies. No additional model run was performed during review.
- Copied transcripts are under each case's `audit_store` directory with suffix `_20261130_141932.txt`. Transcript SHA-256: B `3438415fd7aa2bd041256e0b6fdf6483b1d4fa47a293678e37fbf22974d46b4d`, C `86454e16f854fbb4094df48ba87818ad3be0aac0a78cebb59d339c7e21872738`, D `3277adec5965bc2393774028ee7fed17add10647053c0336765a986e33ecfb3d`.

### 2026-12-01 — Shared case inventory and coverage

The researcher prioritized Phase A as the no-wipe control and Phase B as the known-execution case. New C/D work is deferred. The frozen runs remain the pre-change baseline.

- Box 3 now keeps one entry for each supplied file. Classification uses the capture-relative layout and checks for a logcat record format. The scanner keeps examiner exports and unsupported files visible to the human. The agent receives included source paths and aggregate coverage. This inventory describes the supplied copy. Device-level collection gaps still require acquisition documentation.
- Box 4B reports successful reads and failed attempts. In Boxes 5.4–5.6 the CLI uses the same inventory to authorize each file and reader, update coverage, and check the scope of an absence claim. Failed operations are retained in memory without evidence IDs. A content-absence claim in a successfully parsed file can still be proposed by the model and needs independent examination.
- All 27 offline scripts passed. The new `test_case_inventory.py` covers malformed XML, a file missing at read time, analyst exports and ordinary notes, the wrong reader, out-of-scope paths, and attempts to claim absent unexamined sources. It also checks scoped reads with the digest disabled. The live Ollama script and standalone real-artifact diagnostic were outside the offline suite.
- The neutral SafeDelete A/B copies passed CLI assembly and digest checks without a model. A parsed 2 of 2 supplied files and B parsed 8 of 8. Those copies already exclude sources outside the frozen reader coverage. Read-only digest checks of the original AndroidEraser2 folder gave A zero supported inputs (three unsupported database files and one excluded usage marker) and B five successful reads across the logical and logcat folders (18 unsupported files and five exclusions). The B digest still represented the cluster of 58 clearing lines.
- No live run was performed. This change provides coverage for later verdict checks. It does not establish a new experimental verdict for either phase.

### 2026-12-01 — Phase A minimum negative-verdict gate

- The loop previously accepted `not_detected` even when the audit held zero records or the cited IDs were invented. It now requires valid IDs and at least one cited result from a successful case-file reader. Digest and search results can supplement that citation. On refusal, the loop gives the reason and uses its remaining step budget for recovery. Exhaustion records `inconclusive` and the last negative-verdict refusal.
- All 27 offline scripts passed. The two extended regressions test an empty audit, missing citations, mixed valid and invented IDs, recovery with a valid read, and a digest from an unreadable-only case.
- Read-only scripted replays used the existing Phase A inputs. SafeDelete's neutral copy parsed usage stats and recent tasks. Direct reader IDs passed the minimum gate. An invented ID and the digest alone were refused. The original AndroidEraser2 A capture had zero readable inputs and the same invalid negative proposals returned `inconclusive`.
- These replays verify deterministic gate behavior. They do not measure Qwen's Phase A verdict or establish that usage stats and recent tasks cover wiping. No live run was performed. Ground truth and verdict labels retain their existing meaning.

### 2026-12-01 — Phase B binding between ACH and the execution verdict

- The model reply now supplies a `claim` when proposing `detected`. The bounded loop compares it to the exact claim of the latest valid Box 5.7 check, ignoring leading and trailing whitespace. A missing or changed claim is refused. The existing category, citation, ACH clearance, and self-verification checks still apply. The CLI displays the assessed claim alongside the verdict and records a refusal reason if the run exhausts its step budget.
- The confidence cap now tracks each claim and its evidence count. Assessing a side claim neither transfers its confidence to a different claim nor clears the prior limit when the agent returns to an earlier claim.
- All 27 offline scripts passed. Regressions cover an app-use check reused for a wiping verdict, a missing conclusion claim, an interleaved check that must preserve an earlier confidence cap, and positive digest quotation with a matching claim.
- Read-only scripted Phase B replays used AndroidEraser2's app report and the matching logcat activity and process-start records. The 58-file claim matched and the gate accepted it at reduced confidence for the scripted dispositions. A change to 59 files was refused. A SafeDelete replay that assessed app use then proposed wiping was also refused. These replays test the claim-binding logic with preserved evidence. Qwen's live Phase B result and a separate check of affirmative execution evidence remain open.

### 2026-12-01 — Initial Phase B execution-evidence check

- The provisional artifact-wiping gate now builds a match from the direct reader results cited in the verdict. A supported SharedPreferences operation report must record success, a recognized wiping method, an operation time window, and a successful target. A cited logcat search must return a file-action line for a matching target in that window. The code excludes failure and planning language and ambiguous basename matches. It uses no app identities or phase labels. Existing competing-explanation and claim-matching checks still apply.
- This is the first supported evidence combination for wiping. Cases with an unfamiliar report schema, missing or rotated logs, incompatible timestamps, or other execution artifacts may need a different evidence check. The match establishes a minimum operation-level link. Actor, exact method claims, comprehensive scope, and storage-level effects still require examination of the raw citations.
- All 28 offline scripts passed. Regressions cover launch-only evidence, settings, failed or planned file actions, wrong target and time, missing direct citations, unsuccessful reports, and ambiguous basenames. Generic ACH tests use a separate verdict category to exercise their original logic without invoking the new wiping gate. The existing digest tests still exercise a successful wiping verdict.
- Read-only scripted Phase B replays matched 58 AndroidEraser2 file paths from the report and logcat, and the gate accepted `detected / artifact_wiping / reduced` with the scripted ACH dispositions. The supported SafeDelete records did not contain a report-and-log pair, so the proposed wiping verdict ended `inconclusive`. No live Qwen run was performed.
