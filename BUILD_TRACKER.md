# BUILD TRACKER — Anti-Forensic Agent Engine

*Uju (Humz) | BiT Lab, LSU | Advisor: Dr. Baggili | Target: USENIX Security / IEEE S&P*
*Keep this open. Update it as you build. It is the single place that answers "where am I and what's left?"*

*Project lives at: `C:\Users\uokoye4\anti-forensic-agent` (your machine)*
*Live repo (source of truth): https://github.com/UjuEOkoye/anti-foresic-agent — VM clone `~/Uju/anti-foresic-agent`; LSU HPC (SuperMike-III) clone `/work/esther/anti-foresic-agent`*
*(An older repo URL, Mobile-Anti-Forensics-2026, appears in early notes; the live code is in anti-foresic-agent.)*

---

## THE RULE THAT GOVERNS EVERYTHING

1. **You write and understand the code.** Claude/Codex may assist and explain, but
   the whole thing is never auto-generated. One file at a time, explained first.
2. **No app-name list in the detection path.** The agent never sees a list of known
   anti-forensic apps. The ground-truth list lives ONLY in the evaluation harness.
   Tools are GENERIC forensic operations (`read_sharedprefs`), never named after an app.
3. **The agent only ever touches ALREADY-ACQUIRED files** (capture folders), never a
   live device. This is for forensic soundness + reproducibility (Model B).
4. **Every claim must trace to a logged tool call** (full-raw preserved in the audit
   store). This is the anti-hallucination + court-defensibility mechanism.
5. **A file is not done until it is committed and pushed.** (Lesson from a lost file, 2026-11.)

---

## DONE + TESTED ✅

| # | File | What it is | Status |
|---|------|-----------|--------|
| 1 | `engine/tool_schema.py` | The tool blueprint. `FieldType` enum, `FieldSpec`, `ToolSchema`. Foundation everything depends on. | ✅ tested |
| 2 | `engine/tool_catalog.py` | Allow-listed registry. `ToolCatalog` (register/get/is_allowed/names/describe_for_prompt). Raises `ToolNotAllowed`. | ✅ tested |
| 3 | `tools/read_sharedprefs.py` | First REAL tool. Reads all key-value pairs from an Android shared_prefs XML. Generic — no app knowledge. Pulled real AndroidEraser `savekey_reports`. | ✅ tested on real data |
| 4 | `tools/registry.py` | `build_catalog()` — single place for the allow-list. Registers the tools. | ✅ tested |
| 5 | `engine/validation_gate.py` | The "bouncer." `validate_call()` checks: allow-list membership, required args present, each arg obeys its FieldSpec. Caught VALID / MISSING / FAKE correctly. | ✅ tested |
| 6 | `engine/dual_output.py` | `AuditStore` (full-raw + evidence_id + SHA-256), `project()` (compact view: truncates long values to 300 chars with "see audit store" marker), `DualOutput.handle()`. **2026-11-14:** `project()` never returns an empty view (falls back to full view when requested fields don't exist) — fixed the "agent sees every file as empty" bug. | ✅ tested on real savekey_reports |
| 7 | `engine/case_memory.py` | Box 6.1 — the case notebook. Hypotheses (open/confirmed/refuted/dropped), grounded Findings (must cite an audit-store evidence_id), NegativeIndicators (absence/W1), never-erased timestamped log. Rejects ungrounded findings. | ✅ tested |
| 8 | `engine/bounded_loop.py` | **THE CORE (box 6).** ReAct loop (Reason → Act → Observe), pluggable `reasoner`, step budget (default 12). Ties 6.1/6.4/6.5 together. Runs 6.6/6.7/6.8 (items 15–17). **2026-11-12:** KB wired. **2026-11-14:** ignores guessed keep_fields; logs tool args; **pinned context** (case briefing + all gathered evidence + "not yet read" list in every prompt — fixed agent amnesia/looping). **2026-11-16:** live progress line per step. | ✅ tested (`test_pinned_context.py`) |
| 9 | `engine/correlation.py` (box 6.6) | Correlation + consistency + absence analysis ("missing ≠ deleted"). Corroboration/conflict across sources; expected-vs-present gaps, each with 4 candidate explanations. Deterministic, ablatable. | ✅ tested |
| 10 | `engine/ach.py` (box 6.7) | Alternative-Hypothesis Check (W6). The 4 innocent explanations each get ruled_out / plausible / cannot_exclude; gate = blocked / reduced / high. | ✅ tested (reframe = Fix 1, in progress) |
| 11 | `engine/self_verification.py` (box 6.8) | Final self-audit: every finding must cite real audit-store evidence (flags hallucinated cites); resolves hypotheses (auto-confirms supported, flags confirmed-without-support). | ✅ tested; VERIFIED=True on live run #1 |
| 12 | `tools/read_usagestats.py` (box 6.5, STEP 4) | Reads Android usage_stats XML (timeline). Per-package counters + ordered event/activity sequence. Generic, no interpretation. Validated on REAL full file: 18 packages, 24 events, androideraser launches=4 timeActive=10315. | ✅ tested on real data |
| 13 | `tools/read_logcat.py` (box 6.5, STEP 4) | Reads a logcat text dump. Agent-supplied search pattern + generic file-path extraction. **2026-11-17 (Fix 2):** no-pattern call returns a generic OVERVIEW (templates / file-path templates / tags with counts) so the log is never invisible. **Sniffs encoding (handles UTF-16 Windows dumps).** Validated on REAL full file: 44,002 lines, 58 `Clearing DocumentFile` matches, 91 paths. | ✅ tested on real data |
| 14 | `engine/llm_reasoner.py` (boxes 6.2 + 6.3) **STEP 5** | **The brain.** The real `Reasoner` (same `next_action(context)` seam). `_build_llm()` = langchain-ollama `ChatOllama` via env vars (OLLAMA_MODEL / OLLAMA_BASE_URL / OLLAMA_TEMPERATURE / **OLLAMA_NUM_CTX**, default 16384). Robust JSON extraction, `_render_tool_contract()`, maps model JSON → AgentAction. **2026-11-14:** `is_valid_action_doc()` (reply must be a real action, else repair; if repair fails → no-op ANALYZE + bad-reply snippet logged). **2026-11-16:** `strip_thinking()` removes Qwen3 `<think>` blocks. | ✅ offline-tested (`test_reply_validation.py`) + LIVE on VM + LIVE on LSU HPC (qwen3:32b) |
| 15 | **B1: box 6.8 wired into `bounded_loop.run()`** | Self-verification is the CONCLUDE GATE. **Structural guarantee: you cannot CONCLUDE on ungrounded evidence.** `test_selfverify_gate.py`. | ✅ tested |
| 16 | **B2a: box 6.6 wired via the `ANALYZE` move** | GATHER / ANALYZE / CONCLUDE. On ANALYZE the agent hands over observations + expected + present_locators; loop runs `run_correlation`. `test_correlation_wired.py`. | ✅ tested |
| 17 | **B2b: box 6.7 wired via the `ANALYZE` move** | Agent hands over `alt_check` {claim, assessments}; loop runs `run_ach_stage` → high/reduced/blocked. `test_ach_wired.py`. | ✅ tested |
| 18 | **box 6.2 — `knowledge_base/` built + WIRED** | `kb.py` (KnowledgeCard, keyword-weighted `retrieve()`), `cards.py` (SoK taxonomy: AW / TO=**Trail** Obfuscation / DH incl. encryption / PIA; AT+AAF out of scope; AW grounded in CleanerScope; NB + FP cards). No-app-name guardrail test. **Wired 2026-11-12:** top-3 cards per step appended as background. | ✅ tested (`test_knowledge_base.py`, `test_kb_wired.py`); cards visibly used in run #1 |
| 19 | `main.py` (STEP 7) | Entry point, rewritten. `scan_capture()` inventory (box 3 lite) seeds real paths; `--case --mode test|live --max-steps --verbose`; prints hypotheses/findings/absences/conclusion + full log; progress lines. | ✅ tested (`test_main_smoke.py`) |
| 20 | `diagnose_tools.py` | Calls each tool directly on a capture, prints a summary + raw snippet — confirms tools return real data before blaming the agent. | ✅ used on VM |

**MILESTONE (2026-11-10): STEP 5 + Half B complete.** Full cycle: gather → analyze (correlate + ACH) → conclude (grounded-only).

**MILESTONE (2026-11-17): LIVE RUN #1 — first complete end-to-end investigation** (AW case, AndroidEraser2, qwen3:32b, A100-40GB on LSU HPC). 12 steps, ~6 min, 19–46 s/step, 6 evidence records, 4 grounded findings, VERIFIED=True. Read all artifacts, extracted DoD5220_22_ME / 3 cycles, corroborated shared_prefs + usage_stats across phases, reasoned about timeline survival after uninstall. **But verdict = "inconclusive"** (ACH framing flaw) + 8 false logcat absences + duplicates. Details + numbers in PROJECT_LOG.

All tests green: test_reply_validation, test_pinned_context, test_llm_reasoner_offline, test_selfverify_gate, test_correlation_wired, test_ach_wired, test_knowledge_base, test_kb_wired, test_main_smoke.

---

## ✅ FINISH LINE FOR THE AW CAPTURE (AndroidEraser2) — agreed 2026-11-17
After F/G there are NO more code changes for this capture. Run it 3 times; DONE if all 3 meet ALL of:
1. verdict DETECTED, category artifact_wiping
2. verdict evidence spans ≥ 2 source types, incl. the logcat clearing lines
3. every "ruled_out" has a verbatim quote
4. no false conflicts in correlation
5. no absence claimed for an unread artifact
6. self-verification VERIFIED
Not blocking (log as limitations/later): absence wording, no hypotheses, duplicate findings, HIGH vs REDUCED.
Then: held-out set + second development capture (confirmation only).

**2026-11-19:** finish-line runs 1–3 → 2/3 formally passed but hollow (quote-checker bug). FINAL FIX built + tested (`test_final_fix.py`): JSON-view quotes accepted; REDUCED-clears note; AW-04 corrected + NB-04 lifecycle + FP-03 PID attribution cards; new `tools/read_recent_tasks.py`. ⏳ 3 finish-line runs again.

**2026-11-19 (late): BOX 5 EVIDENCE DIGEST built** (`engine/evidence_digest.py`, `test_digest.py`; `main.py --no-digest` ablation): every artifact read in full by code, cross-artifact links computed, compact digest pinned for the agent. On the real capture it computes the full ground truth (4 records success=True, 58 files = 58 PID-487 clearing lines, PID 487 = the app, matching time windows).

**2026-11-19 (evening): DIGEST RUNS 1–3 → ✅ 3/3 PASS the finish line** (DETECTED / artifact_wiping / REDUCED, 3 steps each; runs 2 = 3). REDUCED only because digest-line quotes cited source ids (E0001/E0009) instead of the digest id. ⏳ Provenance-aware quote check (accept a digest-line quote when the cited ids are that line's sources) + 1 confirm run; then neutral-name evaluation copies → next technique (manipulation / Trail Obfuscation).

**2026-11-23: PROVENANCE-AWARE QUOTE CHECK built + CONFIRM RUN → ✅ DETECTED / artifact_wiping / HIGH** (`engine/bounded_loop.py`, `test_digest_quote.py`; all 27 offline tests pass). Model's assessments identical to runs 2–3; only false quote rejections removed. **AW capture DONE.** ⏳ Phase A negative control (neutral names, expect not_detected) → neutral copies B/C/D → manipulation.

**Evaluation copies (neutral names) — planned:** one case per acquisition, random case ids, device-style paths (`data/data/<pkg>/shared_prefs/`, `data/system/usagestats/0/daily/`, `data/system_ce/0/recent_tasks/`, `logcat/logcat.txt`), answer key outside the agent's view; Phase A = clean negative.

## FIX SEQUENCE (history; one at a time; re-run AW on HPC after each)

| Fix | What | Why | Status |
|---|---|---|---|
| 1 | Reframe ACH: execution, not intent; ACH on the MAIN claim. | Run #1 "inconclusive" (motive question). | ✅ → run #2: detected (reduced) |
| 2 | `read_logcat` overview when no pattern (+ prefix lines, file names with spaces). Original KB-card idea withdrawn. | Run #2: logcat invisible without a pattern. | ✅ |
| 2b | **Primary artifacts only** — `main.py` excludes analyst-derived extracts by content (`test_primary_only.py`). | Hits file = copied lines → self-corroboration + analyst leakage. | ✅ → run #3 |
| 3 | **Binding ACH + structured conclusion** — model gives verdict (detected / not_detected / inconclusive) + category + evidence ids; the LOOP sets confidence from the latest ACH on the main claim and REFUSES "detected" if that ACH is blocked/missing. | Run #3: model wrote "high confidence" while every ACH was BLOCKED. | ✅ built + tested (`test_binding_ach.py`; + `unclassified` per box 7) → run #4: **DETECTED / AW / HIGH** (0 refusals) |
| A | **ACH auditability + no upgrade without new evidence** — log each assessment (category, disposition, rationale, evidence ids); a re-check of the same claim cannot raise confidence unless a tool call happened since the previous check. | Run #4: BLOCKED → HIGH at the next step with no new evidence; rationales invisible. | ✅ → run #5: reasons logged per alternative |
| B | **Logcat: overview always included + search with overview phrases, never app names** (was Fix 6). | Run #4: skipped overview, searched `com.cbinnovations.androideraser|wipe|erase`, missed 58 `Clearing DocumentFile` lines. | ✅ → run #5: overview read first, searched "Clearing DocumentFile", logcat in verdict |
| C | **KB consistency:** NB-02 (uninstall removes app-private data) already existed; AW-04 contradicted it by listing that absence as a wiping indicator → AW-04 reworded. | Run #4: N0001 marked SUSPICIOUS and cited in the explanation. | ✅ → run #5: no uninstall absence |
| D | **Correlation input verbatim, one fact per observation** (e.g. one per file name). | Run #5: agreement logged as CONFLICT because values were paraphrased; an ACH reason was false. | ✅ → run #6: reconstructed (non-verbatim) quote for the false 'only this app' reason → REDUCED, not HIGH |
| E | **Refuse an absence at a location that is an UNREAD inventory artifact.** | Run #5: N0001 claimed Phase-B usage_stats missing; it was never read. | ✅ → run #6: skip message made the agent read the file |
| F | **Fix `correlate()`**: a conflict only when DIFFERENT sources disagree; keep every value (not one per source). | Run #6: 'CONFLICT' from a single source (many file names under one key). Bug in our deterministic code. | ⏳ proposed NEXT |
| G | **`search_evidence` tool**: search inside a preserved evidence record (full raw), return matching snippets. | Run #6: report's file list is past the 300-char cut → can't be quoted → AW-03 corroboration lost. | ✅ built + tested (`tools/search_evidence.py`) |
| H | **Second development capture** (different wiping app) + fix the held-out set now. | All 6 runs/fixes driven by ONE capture → overfitting risk. | ⏳ after F/G |
| 4 | De-duplicate findings + absences. | Duplicates/overlaps in every run. | ⏳ |
| 5 | **6.2 hypotheses** actually used (propose, link findings, resolve). | HYPOTHESES empty in all 4 runs; diagram puts 6.2 at the heart of box 6. | ⏳ |
| 6 | Correlation independence by SOURCE TYPE, not evidence id. | Runs #1/#4 count usage_stats snapshots as separate sources. | ⏳ |
| 7 | Anti-repetition guard. | Run #1 only. | ⏳ (maybe unnecessary) |

**Runs so far (AW, AndroidEraser2, qwen3:32b, A100, num_ctx 16384):** #1 inconclusive (12 steps) → #2 detected/reduced (9) → #3 detected but confidence NOT backed by gate (11) → #4 DETECTED/AW/HIGH from the gate (11) — but HIGH not yet earned (see A/B/C) → #5 DETECTED/AW/HIGH in 6 steps (~2 min), logcat corroboration, auditable ACH (see D/E) → #6 DETECTED/AW/REDUCED (10 steps, all artifacts read; false reason no longer earns HIGH).

## STILL TO BUILD ⏳

| # | File | What it will do | Depends on |
|---|------|----------------|-----------|
| 21 | `engine/report_builder.py` (STEP 6) | Boxes 7–11 + 13: classification, attribution, integrity, timeline, explanation, report. Currently a stub. | case_memory, dual_output, Fix 4 |

*Note: a companion `PROJECT_LOG.md` (the lab notebook / narrative record for paper-writing) is kept alongside this tracker. Pipeline diagram: `PIPELINE_v6_diagram.md`.*

---

## HOW TO RUN ON LSU HPC (SuperMike-III) — cheat sheet

```bash
ssh esther@mike.hpc.lsu.edu                     # login node (no GPU)
cd /work/esther/anti-foresic-agent && git pull
salloc -A hpc_llm007 -p gpu -N 1 -n 16 --gres=gpu:1 -t 02:00:00   # get an A100 node
module load ollama/0.22.0
export OLLAMA_HOST=127.0.0.1:11500 OLLAMA_NOPRUNE=1
ollama serve > /work/esther/ollama_server.log 2>&1 &
sleep 10 && ollama list                          # qwen3:32b is in LSU's shared store
module load conda/23.11.0 && eval "$(conda shell.bash hook)"
conda activate /work/esther/envs/afagent
OLLAMA_BASE_URL=http://127.0.0.1:11500 OLLAMA_MODEL=qwen3:32b OLLAMA_NUM_CTX=16384 \
  python main.py --case /work/esther/AndroidEraser2 --mode live --verbose --max-steps 15
exit                                             # release the GPU (64 SUs/GPU-hour)
```
`/work` is scratch (may be purged) — keep the original capture on the laptop too.

---

## DEFERRED — DO NOT FORGET ⚠️ (decided to skip FOR NOW, must come back)

### Engineering / plumbing
- [ ] **Audit-store disk persistence.** `AuditStore` is IN-MEMORY only — vanishes when the program ends. For a real case, write it to disk (JSONL or SQLite) so the full evidence survives and is auditable.
- [ ] **`get_full_evidence(evidence_id, field)` — the "zoom-in" capability.** When the projected view truncates a long value, the agent needs a way to pull the FULL value back from the audit store on demand.
- [ ] **Agent-driven `keep_fields`.** Currently IGNORED by the loop (guessed names matched nothing → empty views). Re-enable once the agent is told each tool's output field names — **can borrow TRIAD's `relevant_field_selector` approach**. Efficiency win (RQ4).
- [ ] **LLM summarization fallback.** For values too big even to keep, summarize rather than hard-truncate. (Optional.)
- [ ] **Nested-JSON parsing.** `raw_value` can be a string OR an object; deep nested structures aren't fully parsed yet.
- [ ] **Box 5 evidence-distillation pre-pass** (pre-read all artifacts → compact summaries up front). Not needed for qwen3:32b now; revisit if weaker/faster models are required.
- [x] **logcat search-pattern guidance.** DONE via Fix 2 (overview on no-pattern calls).
- [ ] **Watch the 300-char per-value truncation** — if a long wipe report's key terms fall past the cut, the agent can't see them (relates to get_full_evidence).

### Wiring refinements (from Half B — small, noted so they're not forgotten)
- [x] **Make ACH hard-block a conclusion, not just advise.** DONE 2026-11-17 (Fix 3). v1 uses the LATEST ACH result; tie it to the verdict's specific claim later if needed.
- [ ] **Let the agent link a finding to the hypothesis it supports** (part of Fix 4).
- [ ] **Re-plan on a 6.8 flag instead of looping to budget** (needs finding-retraction).

### Security / robustness
- [ ] **Harden tool parsers against malicious evidence files.** Swap `xml.etree.ElementTree` → `defusedxml.ElementTree` + bound resource use. Ties to **RQ5**. Cite **ToFu** (Ananto et al.). **WHEN: tools-hardening pass right before the evaluation runs** (batched with audit-store persistence + get_full_evidence).

### Forensic / scientific features (the novelty)
- [x] **Absence-reasoning (W1)** — DONE + WIRED.
- [x] **Alternative-Hypothesis Check (W6 / ACH)** — DONE + WIRED (reframe = Fix 1).
- [ ] **Adaptive step budget.** Expand only when a finding justifies deeper probing (PROVSEEK-style).
- [ ] **Explicit `open_questions` in case memory.**
- [ ] **Static analysis for Tier-3** (APK → selector→method mappings for unknown tools).
- [ ] **CASE/UCO report output.**
- [ ] **Embeddings for KB retrieval** (v1 is keyword-based).
- [x] **LLM backend wiring.** DONE — VM (Ollama) + LSU HPC (own Ollama server in a GPU job).

### Infrastructure
- [ ] **Ask the VM admin to restart Ollama** — service on intelliV100 runs 100% CPU (`GPULayers:[]`) since 2026-10-27 while all 5 GPUs idle; 8–21 min per request.

---

## EVALUATION — the money experiments (from PROVSEEK / CyberSleuth)

- Detection accuracy on SEEN wiping apps.
- **HEADLINE: detection on HELD-OUT UNSEEN wiping apps** (unknown-tool generalization).
- Ablation: remove the follow-up loop / KB / verification — show each matters.
- Error analysis: categorize every failure (hallucination / benign-flagged-as-AF / missed / inconclusive).
- Metrics: precision / recall / F1 + MCC + faithfulness (grounded?) + tokens / cost / time.
- Three-tier dataset: Tier 1 positives, Tier 2 clean negatives, Tier 3 held-out unknowns.
- Two contribution axes: **efficiency** (tokens/time/GPU) + **effectiveness** (accuracy).
- **Baseline to beat: ForensicAF** (Baggili et al., ARES 2021) — point it at a renamed/moved/wiped case; its own eval says it finds nothing. Our agent detects it.
- **Independent external set (added 2026-11-08): the Digital Corpora images** (iOS 17 "thisisdfir" + Android 14 "Liz Dehner"). Role = Tier-2 clean-negative / specificity + external validity. Pre-use checks: build log for wiping activity; logcat absent in static images. Does NOT replace the held-out-unknown headline.
- **Name-neutralized variants (added 2026-11-17):** replace package names / prefs filenames with placeholders to prove detection is behavioural, not name recognition.
- **Model / setting comparisons (added 2026-11-17):** qwen3:32b thinking on vs off; qwen3-coder:30b; record num_ctx, GPU, steps, wall time per run. Run #1 baseline: qwen3:32b / 16384 / thinking on / A100-40GB → 12 steps, ~6 min.

---

## RELATED WORK TO CITE (growing)

- **ForensicAF** (Baggili et al., ARES 2021) = baseline/foil (known-artifact DB; fails on renamed/moved/missing).
- **PROVSEEK, CyberSleuth, Praxis, MARD, Moirae** (2025–26 preprints) = closest method neighbors; cite + differentiate (all assume honest/present evidence).
- **TRIAD** (Satter, Panta, Baggili; ACM FSE Companion '26) = labmate's PUBLISHED framework; source of our schema-gate + dual-output engineering; same model (qwen3:32b) now used for comparability; reference only, no code copied.
- **"Second Brain for a Digital Investigation"** (DTRAP submission, anonymized) = the knowledge-management neighbor; borrow its related-work citations + admissibility framing; position our detection/absence/ACH work AGAINST it. (Check whether it's a labmate/advisor paper → coordinate framing + co-cite.)

---

## STILL TO DO — research-side (not code)
- [ ] Take the 5 RQs to advisor + labmate to pressure-test.
- [x] GPU access: **LSU HPC allocation `hpc_llm007` in use** (SuperMike-III A100). Department VM is backup (needs Ollama restart).
- [ ] Advisor-defense framing (intro/related work): novelty = behavior-based detection of UNKNOWN tools + reasoning about absent/tampered evidence (not extraction). ForensicAF = baseline/foil. Proof = held-out-unknown experiment. **We detect execution, not intent.**
- [ ] Revisit TRIAD's code (after the build is complete) for engineering we can borrow to harden ours — keeping our reasoning novelty (W1/W6/adversarial threat model) distinct.

---

*Synced to Google Drive folder: "Anti-Forensic Agent — Project Tracking"*
*Last updated: 2026-11-23 — confirm run HIGH; AW done; next = Phase A negative control.*
*Earlier 2026-11-19 (evening) — digest runs 3/3 pass; next = provenance-aware quote check + confirm run.*
*Earlier 2026-11-19 (late) — box 5 digest built; next = 3 runs.*
*Earlier 2026-11-19 — final AW fix built + tested; next = 3 finish-line runs; then neutral-name evaluation copies.*
*Earlier (F/G + finish line) — F/G built + tested; next = 3 runs against the finish line.*
*Earlier (run #6) — next = F (correlation bug) + G (search_evidence) + H (second capture).*
*Earlier (D/E) — Fixes D/E built + tested; next = run #6.*
*Earlier (run #5) — run #5 done; next = D (verbatim correlation) + E (no absence of unread artifacts).*
*Earlier (night, A/B/C) — Fixes A/B/C built + tested; next = run #5.*
*Earlier (night, run #4) — run #4 DETECTED/AW/HIGH; next = A (ACH auditability), B (logcat), C (uninstall baseline).*
*Earlier (night) — Fix 3 (binding ACH + structured verdict) built + tested; next = run #4.*
*Earlier (late) — primary-only input + run #3; next = binding ACH + structured conclusion.*
*Earlier (evening) — Fix 1 done + run #2 (wipe detected, reduced confidence); Fix 2 revised (logcat overview) built + tested; original Fix 2 withdrawn. Next = verify overview on real logcat → run #3.*
*Previous: 2026-11-17 — KB wired; main.py; projection bugfix; pinned context; reply validation + num_ctx; Qwen3 think-stripping; progress lines; moved to LSU HPC (A100, qwen3:32b); LIVE RUN #1 complete (first end-to-end AW investigation) + 5-fix plan. Next = Fix 1 (ACH reframe).*

**2026-11-30 — Phase A negative-control preparation complete.** The neutral SafeDelete rooted baseline contains two hash-verified copies. The production digest processed daily usage stats (30 packages, 80 events) and one recent task. The live Qwen run is pending. No verdict is available.

**2026-11-30 — Phase A HPC run 1 complete.** Qwen3:32B on A100 returned `INCONCLUSIVE` in 5 of 15 steps (3m15.781s), against the expected `not_detected`. A proposed positive verdict was refused because absence IDs were cited as evidence. The final explanation cited usage evidence and acknowledged the execution gap. Preserve this run as the first development negative control. The lab notebook records conditions, coverage, and the uncollected-artifact failure mode.

**2026-11-30 — SafeDelete B/C/D prepared for frozen-baseline runs.** The current readers and digest processed eight supported files in B and two each in C and D. C and D have identical reader inputs by SHA-256. Live runs are pending. See the lab notebook for source coverage and comparison limits.

**2026-11-30 — SafeDelete B/C/D frozen-baseline runs complete.** B returned `not_detected` on the documented post-wipe acquisition. C and D returned `inconclusive` from byte-identical supported artifact inputs. B could attribute failed file reads to the app but could not establish why the files were missing. C exposed a case-scope gap by querying paths outside the supplied inventory. Findings and run conditions are recorded in the lab notebook.

**2026-12-01 — Shared case inventory and coverage complete for the CLI.** Boxes 3, 4B, and 5.4–5.6 now share the inventory. The digest reports reader failures, and guessed paths cannot yield evidence IDs or absence findings. All 27 offline scripts passed. Neutral SafeDelete A/B test-mode runs parsed 2/2 and 8/8 supplied files. Development is focused on A/B. Verdict grounding and coverage criteria are still open.

**2026-12-01 — Phase A minimum negative-verdict gate complete.** `not_detected` now requires valid audit citations and at least one direct result from a successfully examined case file. All 27 offline scripts passed. A scripted replay on the neutral SafeDelete A copy accepted direct reader citations and refused a digest-only citation or an invented ID. The original AndroidEraser2 A capture had zero successfully examined files and the scripted negative request was refused. Behavior-specific coverage criteria and live validation are open.

**2026-12-01 — Phase B claim binding complete.** A provisional `detected` verdict must carry the exact claim from the latest clearing Box 5.7 check. Confidence limits are tracked per claim. All 27 offline scripts passed. Scripted Phase B replays accepted the matching AndroidEraser2 claim, rejected a changed file count, and rejected a SafeDelete wiping verdict following an app-use check. Grounding the claim in affirmative execution findings remains open.

**2026-12-01 — Initial Phase B execution-evidence check complete.** The wiping verdict gate requires direct citations to a successful operation report and matching timed logcat file actions. All 28 offline scripts passed. Read-only scripted Phase B replays matched 58 AndroidEraser2 paths and refused a wiping verdict on the supported SafeDelete records. Live validation and other evidence combinations remain open.
