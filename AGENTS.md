# AGENTS.md — AI Mobile Anti-Forensic Investigator

## Project context and source-of-truth discipline

This is research software for **device-wide, evidence-grounded Android anti-forensic investigation**. It investigates already-acquired, preserved artifacts to discover whether a technique was executed, which app is attributable when evidence supports it, and the behavior class. It is not an app-name classifier.

Read these four documents before changing investigation behavior, prompts, tools, taxonomy, evaluation, or reporting:

1. `Doc/pipeline.txt` — primary intended architecture and research questions.
2. `Doc/pipeline_explained.md.txt` — plain-English walkthrough of stage responsibilities, evidence flow, and experiment design.
3. `BUILD_TRACKER.md` — implementation checklist and current milestone status.
4. `PROJECT_LOG.md` — dated lab notebook: design rationale, test evidence, live-run lessons, and paper-facing decisions.

The pipeline is a working research guide that may change as building and testing reveal what works. Use the current diagram and walkthrough for design intent, the latest dated tracker and log entries for milestones, and code and tests for implemented behavior. A diagram revision alone does not authorize implementation changes. Preserve historical run descriptions and flag material differences between design and code before changing taxonomy, evaluation criteria, or verdict behavior.

## Working pipeline and research questions (2026-11-25 revision)

- Boxes 1–3 cover human case scope, scripted acquisition and preservation, then broad collection and normalization. Box 3 supplies the same device-wide artifact collection to **both** scripted functions in Box 4. **4A triage** identifies candidates to prioritize. **4B distillation** processes every collected artifact within the design, including unflagged ones, and links compact facts to their sources. Record gaps in reader coverage when describing an actual run.
- The Agent Zone spans Boxes 5–10. Box 5 is the bounded investigation: 5.1 case memory, 5.2 hypothesis generation and revision (5W1H), 5.3 planning, 5.4 tool selection and schema validation, 5.5 targeted retrieval, 5.6 correlation and absence analysis, 5.7 competing explanations (ACH), and 5.8 self-verification. Insufficient evidence sends the investigation back to hypothesis revision or planning within the configured limits.
- Keep three resources distinct. Case memory (5.1) tracks this investigation. The domain KB/RAG supplies general knowledge directly to Box 5. At 5.5 the audit store preserves the complete tool output (FULL RAW), evidence ID and operation provenance. The linked PROJECTED view continues to 5.6. Verification must be able to follow a claim back to the preserved output or original artifact.
- After the loop come classification (6), attribution and synthesis (7), integrity and consistency assessment (8), timeline reconstruction (9), and evidence-grounded explanation (10). Distinguish direct observations, inferences, and conclusions. Report contradicting evidence and uncertainty, including when the behavior is supported but the actor is unknown. Outside the Agent Zone, a human reviews raw citations (11). A request for more evidence or a redirect returns to Box 5 with the history preserved. Explicit confirmation precedes the final report (12).
- The four working questions cover detection and classification (**RQ1**), evidence reconstruction across heterogeneous artifacts under concealment (**RQ2**), efficiency together with reliability, grounding and reproducibility (**RQ3**), and robustness to behaviors absent from the prior KB (**RQ4**). Earlier code and notebook entries use the former Box 5 for distillation, Box 6 for investigation, and a five-question scheme. Interpret older references in their original context.

## Non-negotiable research and forensic rules

- The human scopes a device/case, not a suspect application. App identity is an investigation output.
- The agent only reads already-acquired capture files. It must never operate on a live device, acquire evidence, modify evidence, or run arbitrary commands.
- Keep detection behavior-first. Known-app names and answer keys belong only in the evaluation harness; do not leak them into the KB, tools, prompts, capture labels, or detection path.
- Detect execution, not motive or intent. An innocent motive does not answer whether the technique was executed.
- Preserve first, reason second. Deterministic code performs acquisition/collection/parsing/normalization, tool validation, preservation, correlation mechanics, and gates. The AI proposes hypotheses, plans, interprets evidence, and explains under those controls.
- Reduce what the model sees, not what evidence retains. Full raw results, evidence IDs, hashes, source relationships, and derived-evidence provenance must remain available.
- Keep hypotheses distinct from findings. A finding needs real audit-store evidence; a missing or unreadable artifact is an acquisition limitation, not proof of a clean device or deletion.
- Correlate across independent artifact types and time. An expected-but-absent artifact is a question with alternatives, never an automatic wiping finding.
- Before a detected verdict, explicitly assess normal behavior, another application, system behavior, and acquisition limits. A plausible alternative blocks detection; `cannot_exclude` lowers confidence and must be disclosed.
- A deterministic gate, not model prose, sets the verdict confidence. Human verification of raw citations is required before a final forensic report.
- Preserve reproducibility through controlled model/run settings, bounded steps, logged operations, and regression coverage. These support the current efficiency and reliability question (RQ3).

## Current verified implementation status

### Completed in this repository

- Boxes 3, 4B, and 5.4–5.6 share a structured case inventory through `main.py`. Box 4B attempts included files, counts successful reads, reports failed reads, and builds a provenance-bearing digest. The scoped loop binds readers to listed paths and uses the same inventory for absence checks. Failed and rejected calls are retained as in-memory operation history without evidence IDs. The `--no-digest` ablation still uses the inventory.
- The provisional `not_detected` gate requires valid audit citations and at least one direct, successful case-file reader result. The gate checks minimum grounding. Behavior-specific coverage criteria remain open.
- A provisional `detected` verdict must carry the exact execution claim from the latest clearing Box 5.7 check. Confidence limits follow that claim across intervening checks. The match binds the assessment to the verdict. The execution claim still needs evidentiary support.
- For `artifact_wiping`, the provisional positive gate verifies a successful wiping operation report against cited logcat file actions on matching targets within the recorded operation window. The check uses raw reader results and reports source IDs and matched paths. Additional evidence combinations remain open.
- Box 5 loop: bounded ReAct execution with pinned briefing/evidence context, a pluggable offline fake reasoner or Ollama reasoner, typed tool contracts, JSON-reply repair, and conservative inconclusive exhaustion.
- Boxes 5.1 and 5.4–5.8: case memory; allow-listed/typed read-only tools; schema gate; dual raw/projected evidence; correlation and absence analysis; ACH; self-verification; and a binding structured conclusion gate.
- Generic readers: SharedPreferences (including embedded JSON summaries), usage stats, logcat (encoding sniffing and overview-first search), recent tasks, plus selective `search_evidence` over preserved full records.
- Provenance safeguards: primary-device-artifact filtering, verbatim evidence/quote checks, digest-line provenance checks, content-hash-based confidence-capping, unread-artifact absence refusal, and evidence-ID verification.
- KB v1 retrieves behavior classes, forensic principles, and normal baselines as labelled general knowledge. The revised design lists Artifact Wiping, Trail Obfuscation, Data Hiding (including encryption), Privacy-Invasive Applications (PIA), and Unclassified. AT and AAF are out of scope. **PIA differs in the current implementation:** `engine/bounded_loop.py`, `engine/llm_reasoner.py`, and `knowledge_base/cards.py` use `presence_installation`. Keep that meaning when interpreting existing output. Reconcile the definitions with the researcher before implementing or evaluating PIA.
- The AndroidEraser2 artifact-wiping development capture is closed. The latest log records a 2026-11-23 confirm run as `DETECTED / artifact_wiping / HIGH`, with all finish-line checks met. Do not reopen or tune code against that capture without explicit direction.

### Partial or intentionally deferred

- Human scope-setting, acquisition/preservation, rooted/non-rooted collection, and broad normalization are external CleanerScope/prior-work responsibilities; this repository contains only lite inventory over acquired folders. Do not represent them as implemented here.
- Recognized inventory/tool coverage is limited to SharedPreferences, usage stats, logcat, and recent tasks. SQLite/WAL/journals, MediaStore/EXIF, dumpsys, package state, filesystem metadata, DataStore, APK/JADX, and broader device-wide sources remain unimplemented.
- Hypotheses can be proposed and case memory can resolve linked hypotheses, but the current action schema does not attach a finding to its supporting hypothesis. Deduplication, explicit open questions, source-type independence, and repair/retraction after a 5.8 flag remain deferred.
- `AuditStore` is in-memory. Persistent chain-of-custody storage, acquisition-level hashes/metadata, parser hardening, and a tool manifest remain pre-evaluation hardening work.
- Box 4A has no standalone triage or candidate-event module. The loop emits a provisional category and explanation. Dedicated Boxes 6–10, a persisted human review decision (11), and final report output (12) remain to be built (`reporting/report_builder.py` is a stub).
- The formal evaluation harness, neutralized cases, Tier 2 negatives, Tier 3 held-out tools, metrics pipeline, and full ablations are not implemented under `evaluation/` or `data/`.

## Current research position and next task

Artifact Wiping (AW) is the only behavior class completed end-to-end against project ground truth. Other classes are architectural scope, not evidence of equivalent implementation or evaluation maturity.

The current development scope is **Phase A as the no-wipe control and Phase B as the known-execution case**. The frozen SafeDelete A–D runs are recorded in the lab notebook. Defer new C/D work while fixing and testing the evidence and verdict logic on A/B. Keep researcher-created labels, phase names, and the answer key on the evaluator side. Device-generated identifiers can support attribution. Record what the investigator could actually read when interpreting a negative. Run live experiments only when explicitly requested.

## Engineering and experiment protocol

1. Make narrow, explainable changes. The researcher must understand the code; work one file/decision at a time. Do not change model configuration, redesign the pipeline, or replace deterministic safeguards as incidental cleanup.
2. Keep tools generic, typed, read-only, and allow-listed. Every new tool needs a `ToolSchema`, `tools/registry.py` registration, schema-gate coverage, preservation through `DualOutput`, and tests for malformed, missing, and unreadable inputs.
3. Never let derived artifacts masquerade as independent device evidence. Preserve source IDs for digests, joins, summaries, and searches; exclude analyst-generated extracts from agent input while making exclusions visible to the human.
4. Never encode an app-specific rule to fix a case. Diagnose against raw artifacts first; put only general behavior, artifact-lifecycle, and normal-baseline knowledge in the KB.
5. Preserve current gates: allow-list/schema validation; primary-artifact-only filtering; verbatim observation and ACH quotes; provenance-aware digest quotes; no confidence increase without new distinct evidence; unread-artifact absence refusal; binding ACH conclusion gating; and self-verification.
6. For changes to evidence, gates, prompts, taxonomy, or tool registration, add a focused offline regression that replays the relevant failure mode. Keep live-model and real-capture checks opt-in and report their conditions separately.
7. For every experiment, record model, temperature/thinking mode, `OLLAMA_NUM_CTX`, hardware, max steps, steps used, wall/per-step time, evidence/provenance result, and limitations. Do not present temperature-0 repeats as independent samples.
8. Enforce evaluation separation: use development cases only for development; reserve held-out cases and answer keys; create neutral-name/device-style copies before evaluation; do not expose phase labels or researcher-made filenames to the agent.
9. After a substantive, approved change, update `BUILD_TRACKER.md` with status and `PROJECT_LOG.md` with the dated design rationale and test result. Do not overwrite historical entries. Commit/push only when the user explicitly authorizes it, even though normal project completion tracks both.

## Verification expectations

The repository has 30 root-level test scripts. The project log records the latest offline checks. Some scripts require a live Ollama service or local real-capture paths and are opt-in. Before claiming a change passes, run the relevant offline scripts in a usable Python environment, then perform approved real-capture or HPC validation separately. If execution is unavailable, report that fact rather than implying a pass.

When reporting status, distinguish: (1) code and tests inspected, (2) tests run in the present environment, and (3) historical live-run evidence recorded in the project log.
