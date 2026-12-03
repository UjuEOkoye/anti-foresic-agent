"""
engine/bounded_loop.py

Pipeline BOX 6 — the Bounded AI Investigation (the ReAct loop).

This is the engine that drives all the parts we built (6.1 case memory, 6.4 the
schema validation gate, 6.5 dual output + tools) around a cycle:

    REASON  -> ask the reasoner for the next action   (boxes 6.2 + 6.3)
    ACT     -> validate it (6.4), run the tool, dual-output it (6.5)
    OBSERVE -> write to case memory (6.1), feed the result back
    ... repeat until the agent CONCLUDES or the step budget runs out.

THE KEY DESIGN DECISION: the loop does NOT call an LLM directly. It calls a
pluggable `reasoner` with one method, `next_action(context) -> AgentAction`.
  - Today we plug in a scripted FakeReasoner, so the whole loop can be tested
    with NO LLM, NO GPU, NO cost.
  - Later we plug in an LLMReasoner with the same method; nothing else changes.

"Bounded" = the step budget. The loop can never run forever; when the budget is
spent it reports an honest "inconclusive" instead of guessing (forensically the
correct behavior).
"""

from __future__ import annotations
import json
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from engine.case_memory import CaseMemory, CaseMemoryError
from engine.case_inventory import CaseInventory, READERS
from engine.tool_catalog import ToolCatalog
from engine.validation_gate import validate_call
from engine.dual_output import DualOutput
from engine.execution_evidence import WipingMatch, find_wiping_support
from engine.self_verification import run_self_verification   # BOX 6.8
from engine.correlation import run_correlation, Observation, ExpectedArtifact   # BOX 6.6
from engine.ach import run_ach_stage, AltAssessment, AltCategory, Disposition   # BOX 6.7


# --- what the agent can decide to do on a given step -------------------------

class ActionKind(str, Enum):
    CALL_TOOL = "call_tool"   # GATHER: pull evidence with an allow-listed tool
    ANALYZE = "analyze"       # THINK: connect the dots on evidence already gathered (6.6/6.7)
    CONCLUDE = "conclude"     # FINISH: the agent is done; leave the loop


@dataclass
class AgentAction:
    """
    One move the reasoner makes in a step. `thought` + `kind` are always set;
    the rest are optional extras the reasoner may attach.
    """
    thought: str                                   # the agent's reasoning this step (6.2/6.3)
    kind: ActionKind

    # for kind == CALL_TOOL:
    tool_name: str = ""
    tool_args: dict = field(default_factory=dict)
    keep_fields: list[str] | None = None           # passed to dual output's projection

    # optional bookkeeping the reasoner can attach any step:
    propose: str = ""                              # a hypothesis to add (6.2)
    finding_statement: str = ""                    # a grounded finding to accept (6.5)
    finding_evidence_ids: list[str] = field(default_factory=list)
    absence: dict | None = None                    # {looked_for, location, suspicious, note} (6.6/W1)

    # for CORRELATION (box 6.6): facts the agent extracted + what it expected.
    observations: list[dict] | None = None         # each {source_id, claim_key, value}
    expected: list[dict] | None = None             # each {label, locator, reason}
    present_locators: list[str] | None = None      # locators actually present in the capture

    # for ACH (box 6.7 / W6): the claim + the agent's verdict on each innocent story.
    alt_check: dict | None = None                  # {claim, assessments:[{category,disposition,rationale,evidence_ids}]}

    # for kind == CONCLUDE:
    conclusion: str = ""                           # the model's own explanation (prose)
    verdict: str = ""                              # "detected" | "not_detected" | "inconclusive"
    category: str = ""                             # e.g. "artifact_wiping" (required for "detected")
    conclusion_evidence_ids: list[str] = field(default_factory=list)  # evidence the verdict rests on
    conclusion_claim: str = ""                     # the exact claim assessed by ACH


@dataclass
class InvestigationResult:
    """What the loop returns when it stops."""
    status: str            # "concluded" | "inconclusive"
    reason: str
    memory: CaseMemory     # the full case notebook (hypotheses, findings, absences, log)
    audit: Any             # the AuditStore holding every full-raw result
    steps_used: int
    # STRUCTURED VERDICT (Fix 3, 2026-11-17). Set by CODE, not by the model's prose:
    verdict: str = "inconclusive"        # detected | not_detected | inconclusive
    category: str = ""                   # PROVISIONAL SoK category when detected (box 7 finalises)
    confidence: str = "n/a"              # from the ACH gate (6.7): high | reduced | n/a
    evidence_ids: list = field(default_factory=list)
    ach_claim: str = ""                  # the claim whose ACH result set the confidence
    explanation: str = ""                # the model's own words (never sets the verdict)
    wiping_support: list[WipingMatch] = field(default_factory=list)


@dataclass
class GateState:
    """
    The EFFECTIVE result of the alternative-hypothesis check (6.7) that the
    conclusion gate uses. Normally a copy of the latest ACH result; but if a
    re-check tried to RAISE confidence without any new evidence, it keeps the
    earlier (lower) result instead (Fix A).
    """
    claim: str
    clears: bool
    confidence: str          # "blocked" | "reduced" | "high"
    summary: str

    def verdict(self) -> str:
        return self.summary


_CONFIDENCE_RANK = {"blocked": 0, "reduced": 1, "high": 2}


# Verdicts and categories the conclusion may use (SoK categories in scope).
VERDICTS = ("detected", "not_detected", "inconclusive")
DETECTION_CATEGORIES = {
    "artifact_wiping": "artifact_wiping", "aw": "artifact_wiping",
    "trail_obfuscation": "trail_obfuscation", "to": "trail_obfuscation",
    "data_hiding": "data_hiding", "dh": "data_hiding",
    "presence_installation": "presence_installation", "pia": "presence_installation",
    # Pipeline box 7 allows "other-supported / Unknown-Unclassified": an anti-forensic
    # behaviour the evidence supports but that fits no known category. Needed for
    # RQ3 (behaviours not in the knowledge base) — never force a known label.
    "unclassified": "unclassified", "unknown": "unclassified", "other": "unclassified",
}


# --- the reasoner seam -------------------------------------------------------

class Reasoner:
    """Interface. A real one wraps an LLM; the fake one replays a script."""
    def next_action(self, context: str) -> AgentAction:
        raise NotImplementedError


class FakeReasoner(Reasoner):
    """
    Replays a fixed list of AgentActions in order, ignoring the context. Lets us
    test the loop's control flow deterministically with no LLM. When the script
    is exhausted it concludes, so the loop can never hang.
    """
    def __init__(self, script: list[AgentAction]) -> None:
        self._script = list(script)
        self._i = 0

    def next_action(self, context: str) -> AgentAction:
        if self._i >= len(self._script):
            return AgentAction(thought="script exhausted", kind=ActionKind.CONCLUDE,
                               conclusion="no more scripted actions")
        action = self._script[self._i]
        self._i += 1
        return action


# --- the loop itself ---------------------------------------------------------

class BoundedInvestigationLoop:
    """Box 6. Drives 6.1-6.8 around the ReAct cycle with a step budget."""

    def __init__(self, reasoner: Reasoner, catalog: ToolCatalog,
                 max_steps: int = 12, memory: CaseMemory | None = None,
                 dual: DualOutput | None = None, knowledge_base: Any = None,
                 progress: bool = False, inventory: CaseInventory | None = None) -> None:
        self.reasoner = reasoner
        self.catalog = catalog
        self.max_steps = max_steps
        self.memory = memory or CaseMemory()
        self.dual = dual or DualOutput()
        self.kb = knowledge_base          # box 6.2 textbook (optional; None = no KB)
        self.progress = progress          # print one live line per step (so a slow run is visibly alive)
        self.inventory = inventory
        self._last_ach: GateState | None = None
        self._ach_by_claim: dict[str, tuple[GateState, int]] = {}
        # PINNED CONTEXT (fixes "agent amnesia"): before this, the agent only saw the
        # LAST observation, so the artifact list vanished after step 1 and each tool
        # result vanished after the next step. Now both stay visible every step.
        self._briefing: str = ""                       # task + artifact inventory
        self._evidence_views: list[tuple[str, str]] = []   # (header, compact view)
        self._read_paths: set[str] = set()             # artifact paths already read
        # Digest lines with the evidence ids each was computed from (provenance).
        self._digest_lines: list[tuple[frozenset[str], str]] = []

    # Each pinned evidence view is capped so the prompt cannot grow without limit.
    # (The FULL raw result is always in the audit store; this is only the agent's view.)
    MAX_VIEW_CHARS = 2500

    # ---- Fix D: verbatim checks against the raw evidence -------------------
    @staticmethod
    def _norm_text(text: str) -> str:
        # Whitespace/case-insensitive, and ignores JSON quoting (" and \\) so a quote
        # copied from the JSON view the agent sees matches the stored values.
        t = str(text).replace("\\", "").replace('"', "")
        return " ".join(t.split()).lower()

    def _evidence_texts(self, evidence_id: str) -> list[str]:
        """
        Every string/number value inside one raw evidence record (normalised), PLUS
        the record as JSON text. FINAL FIX (2026-11-19): the agent sees evidence as
        JSON and copies text like '"app_launch_count": 4' (field name + value). The
        Fix-D checker only compared against single values, so genuine quotes were
        rejected and almost every "ruled_out" was downgraded. Matching against the
        JSON form as well accepts what the agent really saw — still word-for-word.
        """
        try:
            raw = self.dual.audit.get(evidence_id)["raw"]
        except KeyError:
            return []
        out: list[str] = [self._norm_text(json.dumps(raw, default=str)),
                          self._norm_text(json.dumps(raw, default=str, ensure_ascii=False))]
        def walk(v: Any) -> None:
            if isinstance(v, dict):
                for k, x in v.items():
                    out.append(self._norm_text(k)); walk(x)
            elif isinstance(v, (list, tuple)):
                for x in v:
                    walk(x)
            elif v is not None:
                out.append(self._norm_text(v))
        walk(raw)
        return out

    def _appears_verbatim(self, text: str, evidence_ids: list[str]) -> bool:
        """True if `text` occurs word-for-word inside a value of any cited evidence."""
        needle = self._norm_text(text)
        if len(needle) < 3:
            return False
        if any(needle in hay for e in evidence_ids for hay in self._evidence_texts(e)):
            return True
        # PROVENANCE-AWARE QUOTE CHECK (2026-11-19, after digest runs 1-3): the agent
        # often quotes a CASE DIGEST line (e.g. "errors=0 (4/4)") but cites the source
        # records that line was computed from, not the digest id. Accept the quote only
        # if it appears word-for-word inside ONE digest line AND every evidence id that
        # line was built from is among the cited ids. A made-up quote, or a digest line
        # about other evidence, is still rejected.
        cited = {str(e) for e in evidence_ids}
        for sources, line in self._digest_lines:
            if sources and sources <= cited and needle in self._norm_text(line):
                self.memory.log("ach_detail", f"  quote matched a digest line computed from "
                                              f"[{', '.join(sorted(sources))}]")
                return True
        return False

    _DIGEST_ID_RE = re.compile(r"\[(E\d+)\]")

    def _index_digest(self, text: str) -> None:
        """
        Record, for every digest line, the evidence ids it was computed from. A line
        carries its own [Exxxx] ids; an indented line with no id belongs to the
        bullet ("- [Exxxx] ...") above it.
        """
        self._digest_lines = []
        parent: frozenset[str] = frozenset()
        for line in text.splitlines():
            ids = frozenset(self._DIGEST_ID_RE.findall(line))
            if line.startswith("- "):
                parent = ids
            elif not line.startswith(" "):
                parent = frozenset()                  # section header: no provenance
            own = ids if ids else (parent if line.startswith(" ") else frozenset())
            if own:
                self._digest_lines.append((own, line))

    # ---- Fix E: no "absence" for an artifact that has not been read ---------
    def _unread_match(self, location: str) -> str:
        """
        If `location` points at (or into a folder holding) an inventory artifact
        that has NOT been read yet, return that artifact's path; else "".
        """
        loc = str(location or "").strip()
        for cut in ("<", "*"):
            loc = loc.split(cut)[0]
        loc = loc.rstrip(". /") if loc.endswith("...") else loc.rstrip("/")
        if "/" not in loc or len(loc) < 4:
            return ""
        for path in self._inventory_paths():
            if path in self._read_paths:
                continue
            if path == loc or path.startswith(loc.rstrip("/") + "/") or path.startswith(loc):
                return path
        return ""

    def _distinct_evidence(self) -> int:
        """
        How many DISTINCT pieces of evidence have been gathered, counted by content
        hash. Re-reading the same file gives the same hash, so it is not 'new'
        evidence; a new file or a new search result is.
        """
        return len({rec["hash"] for rec in getattr(self.dual.audit, "_records", {}).values()})

    def _evidence_exists(self, evidence_id: str) -> bool:
        try:
            self.dual.audit.get(evidence_id)
            return True
        except KeyError:
            return False

    def _negative_verdict_problem(self, evidence_ids: list[str]) -> str:
        """Require valid citations and at least one direct, successful case read."""
        if not evidence_ids:
            return "no evidence IDs were given"
        unknown = [eid for eid in evidence_ids if not self._evidence_exists(eid)]
        if unknown:
            return f"evidence IDs absent from the audit store: {', '.join(unknown)}"

        for eid in evidence_ids:
            record = self.dual.audit.get(eid)
            raw = record["raw"]
            if record["tool"] not in READERS.values() or not isinstance(raw, dict):
                continue
            path = raw.get("artifact_path")
            if raw.get("status") != "ok" or not isinstance(path, str) or not path:
                continue
            if self.inventory is None:
                return ""
            entry = self.inventory.lookup(path)
            if entry and entry["status"] == "parsed" and READERS.get(entry["type"]) == record["tool"]:
                return ""
        return "no cited reader result documents a successfully examined case file"

    def _inventory_paths(self) -> list[str]:
        """Artifact paths listed in the briefing (lines that start with '/')."""
        return [ln.strip() for ln in self._briefing.splitlines() if ln.strip().startswith("/")]

    def _absence_limitation(self, location: str) -> str:
        """An eligible absence must refer to an examined capture file."""
        if self.inventory is None:
            unread = self._unread_match(location)
            return f"read the inventoried file first: {unread}" if unread else ""
        entry = self.inventory.lookup(location)
        if entry is None:
            return "path is outside the case inventory; coverage is unknown."
        if entry["status"] != "parsed":
            return f"the inventory marks the file {entry['status']}; no contents were verified."
        return ""

    def _pinned_block(self) -> str:
        """Briefing + every piece of evidence gathered so far + what is still unread."""
        if self.inventory is None and not self._briefing and not self._evidence_views:
            return ""
        parts: list[str] = []
        if self._briefing:
            parts.append("=== CASE BRIEFING (always available) ===\n" + self._briefing)
        parts.append(f"=== EVIDENCE GATHERED SO FAR ({len(self._evidence_views)}) ===")
        if self._evidence_views:
            for header, view in self._evidence_views:
                parts.append(header + "\n" + view)
        else:
            parts.append("(none yet)")
        if self.inventory is not None:
            parts.append(f"=== CAPTURE FILE COVERAGE: {self.inventory.coverage_summary()} ===")
            for entry in self.inventory.primary():
                if entry["status"] != "parsed":
                    parts.append(f"- {entry['status']}: {entry['path']}")
        elif self._briefing:
            unread = [p for p in self._inventory_paths() if p not in self._read_paths]
            parts.append("=== ARTIFACTS NOT YET READ (%d) ===" % len(unread))
            parts.append("\n".join(unread) if unread else
                         "(all listed artifacts have been read — analyze and conclude)")
        return "\n".join(parts)

    def _build_context(self, last_observation: Any) -> str:
        """What the reasoner sees each step (becomes the LLM prompt later)."""
        pinned = self._pinned_block()
        context = (
            self.memory.summary_for_prompt()
            + ("\n\n" + pinned if pinned else "")
            + "\n\nAvailable tools:\n" + self.catalog.describe_for_prompt()
            + "\n\nLast observation:\n" + str(last_observation)
        )
        if self._last_ach is not None:
            context += (f"\n\nLatest ACH claim: {self._last_ach.claim!r}\n"
                        f"Effective status: {self._last_ach.verdict()}")
        # BOX 6.2 KNOWLEDGE BASE: consult the general textbook. Build a query from
        # the agent's current open hypotheses + the last observation, retrieve the
        # few most relevant cards, and append them — clearly labelled as general
        # background, NOT case evidence. (No KB attached -> this block is skipped.)
        if self.kb is not None:
            query = " ".join(h.statement for h in self.memory.open_hypotheses())
            query = (query + " " + str(last_observation)).strip()
            cards = self.kb.retrieve(query, k=3) if query else []
            if cards:
                context += "\n\n" + self.kb.as_prompt_block(cards)
        return context

    def run(self, initial_observation: str | None = None, digest: Any = None) -> InvestigationResult:
        # main.py seeds this with the capture's artifact inventory (real paths) so
        # the agent does not have to invent paths. Default keeps old behaviour.
        last_observation: Any = initial_observation or "Investigation started. No evidence gathered yet."
        self._briefing = initial_observation or ""     # pin it for EVERY step
        # Pin the Box 4B digest and its successful reader results.
        if digest is not None:
            self._briefing = (self._briefing + "\n\n" + digest.text).strip()
            self._read_paths |= set(digest.read_paths)
            self._index_digest(digest.text)
            for eid, header in digest.evidence:
                self._evidence_views.append((f"[{eid}] {header}",
                    "(preserved Box 4B result; use search_evidence to inspect it)"))
            self.memory.log("note", f"Box 4B digest: {len(digest.read_paths)} files parsed, "
                                    f"{len(digest.evidence)} evidence records")
            last_observation = ("The CASE DIGEST above summarizes successful reads and coverage "
                                "limits. Use the evidence to assess competing explanations.")

        last_verdict_refusal = ""
        while self.memory.step < self.max_steps:
            step = self.memory.advance_step()

            # REASON (6.2 + 6.3)
            context = self._build_context(last_observation)
            t0 = time.time()
            if self.progress:
                print(f"[step {step}/{self.max_steps}] thinking... "
                      f"(prompt ~{len(context) // 4} tokens)", flush=True)
            action = self.reasoner.next_action(context)
            if self.progress:
                what = action.kind.value + (f" {action.tool_name}" if action.tool_name else "")
                print(f"[step {step}/{self.max_steps}] -> {what}  ({time.time() - t0:.0f}s)",
                      flush=True)
            self.memory.log("note", f"THOUGHT: {action.thought}")

            # optional: add a hypothesis (6.2)
            if action.propose:
                self.memory.propose_hypothesis(action.propose)

            # optional: accept a grounded finding (6.5 propose->verify->ACCEPT)
            if action.finding_statement:
                try:
                    self.memory.record_finding(action.finding_statement,
                                               action.finding_evidence_ids)
                except CaseMemoryError as exc:
                    # ungrounded finding refused -> tell the agent, re-plan
                    last_observation = f"FINDING REJECTED: {exc}"
                    continue

            # optional: record a suspicious absence (6.6 / W1)
            gate_notes: list[str] = []
            if action.absence:
                # FIX E (2026-11-17): live run #5 recorded "usage_stats ... not found" at a
                # Phase-B path whose file was in the inventory and simply never READ.
                # Absence must come from looking, not from not looking (W1).
                limitation = self._absence_limitation(action.absence.get("location", ""))
                if limitation:
                    msg = (f"ABSENCE REFUSED (W1): '{action.absence.get('looked_for', '')}' at "
                           f"{action.absence.get('location', '')}: {limitation}")
                    self.memory.log("note", msg)
                    gate_notes.append(msg)
                else:
                    self.memory.record_absence(**action.absence)

            # CORRELATION (BOX 6.6): if the agent handed us facts + expectations,
            # connect the dots (corroborations/conflicts) and compute absences
            # ("missing != deleted"). Deterministic; writes results into memory.
            analysis_note = " ".join(gate_notes)
            if action.observations or action.expected:
                # FIX D (2026-11-17): run #5 logged a FALSE CONFLICT because the agent
                # paraphrased the same fact two ways ("9 files listed" vs "Same 9 files
                # cleared"). The correlator compares values exactly, so every value must
                # be copied VERBATIM from its source. Values not found word-for-word in
                # the cited evidence are dropped (and logged), never compared.
                obs = []
                for o in (action.observations or []):
                    sid, val = str(o.get("source_id", "")), str(o.get("value", ""))
                    if not self._appears_verbatim(val, [sid]):
                        self.memory.log("note", f"OBSERVATION IGNORED (not verbatim in {sid}): "
                                                f"{o.get('claim_key', '')}={val[:80]!r}")
                        gate_notes.append(f"Observation '{o.get('claim_key', '')}' ignored: its value "
                                          f"is not copied word-for-word from {sid}.")
                        continue
                    obs.append(Observation(source_id=sid, claim_key=str(o.get("claim_key", "")),
                                           value=val))
                exp = []
                for e in (action.expected or []):
                    locator = str(e.get("locator", ""))
                    limitation = self._absence_limitation(locator)
                    if limitation:
                        msg = f"EXPECTED-ARTIFACT CHECK SKIPPED (W1): {e.get('label', '')}: {limitation}"
                        self.memory.log("note", msg)
                        gate_notes.append(msg)
                        continue
                    if self.inventory is not None:
                        locator = self.inventory.lookup(locator)["path"]
                    exp.append(ExpectedArtifact(label=str(e.get("label", "")),
                                                locator=locator,
                                                reason=str(e.get("reason", ""))))
                present = ({entry["path"] for entry in self.inventory} if self.inventory is not None
                           else set(action.present_locators or []))
                cresult = run_correlation(self.memory, obs, exp, present)
                analysis_note = (" ".join(gate_notes) + " " if gate_notes else "") + (
                    f"Correlation (6.6): {len(cresult.corroborations)} corroboration(s), "
                    f"{len(cresult.conflicts)} conflict(s), {len(cresult.absences)} absence(s) recorded."
                )

            # ACH (BOX 6.7 / W6): if the agent handed us a claim + its verdicts on
            # the four innocent explanations, run the devil's-advocate gate. It LOGS
            # a confidence (high / reduced / blocked) that flows to the report.
            proposed_check = action.alt_check or {}
            checked_claim = proposed_check.get("claim", "")
            checked_claim = checked_claim.strip() if isinstance(checked_claim, str) else ""
            proposed_assessments = proposed_check.get("assessments", [])
            if proposed_assessments and not checked_claim:
                msg = "ACH check requires a nonempty claim identifying the behavior being assessed."
                self.memory.log("note", msg)
                analysis_note = (analysis_note + " " + msg).strip()
            if proposed_assessments and checked_claim:
                _CAT = {
                    "normal": AltCategory.NORMAL, "normal_behavior": AltCategory.NORMAL,
                    "another_app": AltCategory.ANOTHER_APP, "another_application": AltCategory.ANOTHER_APP,
                    "system": AltCategory.SYSTEM_BEHAVIOR, "system_behavior": AltCategory.SYSTEM_BEHAVIOR,
                    "acquisition": AltCategory.ACQUISITION_LIMIT, "acquisition_limit": AltCategory.ACQUISITION_LIMIT,
                }
                _DISP = {
                    "ruled_out": Disposition.RULED_OUT,
                    "plausible": Disposition.PLAUSIBLE,
                    "cannot_exclude": Disposition.CANNOT_EXCLUDE, "cannot_tell": Disposition.CANNOT_EXCLUDE,
                }
                assessments = []
                for a in proposed_assessments:
                    cat = _CAT.get(str(a.get("category", "")).strip().lower())
                    disp = _DISP.get(str(a.get("disposition", "")).strip().lower())
                    if cat is None or disp is None:
                        continue   # skip an unrecognized category/disposition
                    ev = a.get("evidence_ids", [])
                    ev = [str(x) for x in ev] if isinstance(ev, list) else []
                    rationale = str(a.get("rationale", ""))
                    quote = str(a.get("quote", "") or "")
                    # FIX A (2026-11-17), rule 1: ruling out an alternative needs EVIDENCE.
                    # "ruled_out" citing no existing evidence id counts as "cannot_exclude".
                    if disp == Disposition.RULED_OUT and not any(self._evidence_exists(e) for e in ev):
                        self.memory.log("ach_detail", f"  {cat.value}: 'ruled_out' cites no existing "
                                                      f"evidence {ev} -> treated as cannot_exclude")
                        disp = Disposition.CANNOT_EXCLUDE
                    # FIX D, rule 2: and it must QUOTE that evidence word-for-word, so every
                    # reason can be checked against the source (run #5 stated a false reason).
                    elif disp == Disposition.RULED_OUT and not self._appears_verbatim(quote, ev):
                        self.memory.log("ach_detail", f"  {cat.value}: 'ruled_out' without a verbatim "
                                                      f"quote from {ev} (quote={quote[:60]!r}) "
                                                      f"-> treated as cannot_exclude")
                        disp = Disposition.CANNOT_EXCLUDE
                    # Audit trail (RQ5): every judgment, its reason and its evidence.
                    self.memory.log("ach_detail", f"  {cat.value}: {disp.value} "
                                                  f"[{', '.join(ev) or 'no evidence'}] — {rationale}"
                                                  + (f' | quote: "{quote}"' if quote else ""))
                    assessments.append(AltAssessment(category=cat, disposition=disp,
                                                     rationale=rationale, evidence_ids=ev))
                ach = run_ach_stage(self.memory, checked_claim, assessments)
                gate = GateState(ach.claim, ach.clears, ach.confidence, ach.verdict())
                # FIX A, rule 2: a re-check may LOWER confidence at any time, but may only
                # RAISE it if new evidence was gathered since the previous check. Run #4
                # went BLOCKED -> HIGH in one step with no tool call: only the opinion changed.
                seen_now = self._distinct_evidence()
                prev, previously_seen = self._ach_by_claim.get(checked_claim, (None, -1))
                if (prev is not None and seen_now == previously_seen
                        and _CONFIDENCE_RANK[gate.confidence] > _CONFIDENCE_RANK[prev.confidence]):
                    self.memory.log("ach", f"ACH CAPPED: confidence cannot rise from "
                                           f"{prev.confidence.upper()} to {gate.confidence.upper()} "
                                           f"without new evidence since the previous check -> stays "
                                           f"{prev.confidence.upper()}")
                    gate = GateState(ach.claim, prev.clears, prev.confidence,
                                     f"{prev.summary} [re-check without new evidence: capped]")
                self._ach_by_claim[checked_claim] = (gate, seen_now)
                self._last_ach = gate
                note = f"ACH for {gate.claim!r}: {gate.confidence.upper()} — {gate.verdict()}"
                if gate.clears and gate.confidence == "reduced":
                    # FINAL FIX: finish-line run 1 read "cannot_exclude" as blocking and
                    # concluded "inconclusive" after a CLEARING check.
                    note += (" REDUCED means the check CLEARS: a 'detected' verdict is allowed "
                             "(at reduced confidence).")
                if "capped" in gate.summary:
                    note += (" To raise confidence, gather NEW evidence (e.g. an artifact or "
                             "search not yet done) that addresses the remaining alternative.")
                analysis_note = (analysis_note + " " + note).strip() if analysis_note else note

            # THINK: ANALYZE -> a pure reasoning step. The bookkeeping above
            # (hypotheses/findings/absences/correlation) already ran; just loop on.
            if action.kind == ActionKind.ANALYZE:
                last_observation = analysis_note or (
                    "Analysis step recorded (no new evidence). Your gathered evidence is "
                    "listed above. If any artifacts are NOT YET READ, read one next.")
                continue

            # terminal: CONCLUDE -> (a) structured verdict + BINDING ACH gate, then (b) 6.8
            if action.kind == ActionKind.CONCLUDE:
                # (a) FIX 3 (2026-11-17). Live run #3: every ACH on the main claim was
                # BLOCKED, yet the model wrote "high confidence ... no plausible
                # alternatives remain". The model's prose must never set the verdict or
                # its confidence. The model STATES a verdict; this code decides whether
                # it may stand, and the confidence comes from the ACH gate alone.
                verdict = (action.verdict or "").strip().lower()
                if verdict not in VERDICTS:
                    self.memory.log("note", f"No valid verdict given ({action.verdict!r}) "
                                            f"-> recorded as 'inconclusive' (conservative default).")
                    verdict = "inconclusive"
                category = DETECTION_CATEGORIES.get((action.category or "").strip().lower(), "")
                ev_ids = [str(e) for e in (action.conclusion_evidence_ids or [])]
                confidence, ach_claim = "n/a", ""
                wiping_support: list[WipingMatch] = []

                if verdict == "detected":
                    problems: list[str] = []
                    ach = self._last_ach
                    claim = action.conclusion_claim
                    claim = claim.strip() if isinstance(claim, str) else ""
                    if not claim:
                        problems.append("no execution claim was given for the verdict")
                    if ach is None:
                        problems.append("no alt_check has been run on the main claim")
                    elif claim and claim != ach.claim:
                        problems.append(f"execution claim {claim!r} differs from the latest "
                                        f"checked claim {ach.claim!r}")
                    elif not ach.clears:
                        problems.append(f"the latest alt_check ('{ach.claim}') is {ach.verdict()}")
                    if not category:
                        problems.append(f"category {action.category!r} is not one of "
                                        f"artifact_wiping / trail_obfuscation / data_hiding / "
                                        f"presence_installation / unclassified")
                    if not ev_ids:
                        problems.append("no evidence_ids were given for the verdict")
                    unknown = [e for e in ev_ids if not self._evidence_exists(e)]
                    if unknown:
                        problems.append(f"evidence ids not in the audit store: {unknown}")
                    if category == "artifact_wiping" and not problems:
                        wiping_support = find_wiping_support(self.dual.audit, ev_ids)
                        if not wiping_support:
                            problems.append(
                                "the cited records contain no successful wiping report with a "
                                "matching file action in logcat during the reported operation window"
                            )
                    if problems:
                        msg = "; ".join(problems)
                        last_verdict_refusal = f"detected refused: {msg}"
                        self.memory.log("note", f"CONCLUSION REFUSED by positive verdict gate: {msg}")
                        last_observation = (
                            "CONCLUSION REFUSED. A 'detected' verdict needs the same "
                            "execution claim as the latest CLEARING alt_check, a valid category "
                            f"and supporting evidence. Problem(s): {msg}. Assess the intended "
                            "claim with evidence, retrieve missing sources, or conclude 'inconclusive'.")
                        continue
                    confidence, ach_claim = ach.confidence, ach.claim

                if verdict == "not_detected":
                    problem = self._negative_verdict_problem(ev_ids)
                    if problem:
                        last_verdict_refusal = f"not_detected refused: {problem}"
                        self.memory.log("note", f"CONCLUSION REFUSED: {last_verdict_refusal}")
                        last_observation = (
                            f"CONCLUSION REFUSED: {last_verdict_refusal}. "
                            "Cite a successful case-file read and explain the examined scope, "
                            "or conclude 'inconclusive' and explain the coverage limit."
                        )
                        continue

                # (b) BOX 6.8 self-verification GATE
                # 6.8: check every finding cites real evidence + resolve hypotheses.
                verification = run_self_verification(self.memory, self.dual.audit)
                if not verification.verified:
                    # A finding cites evidence that does not exist (hallucination),
                    # or a hypothesis is confirmed without grounded support. We do
                    # NOT allow a clean conclusion: feed the flags back and re-plan.
                    # (Bounded by the step budget -> ends 'inconclusive' if never fixed:
                    #  you can never CONCLUDE on ungrounded evidence. That is the guarantee.)
                    flags_txt = "; ".join(
                        f"{f.kind}[{f.subject_id}]: {f.detail}" for f in verification.flags
                    )
                    self.memory.log("note", f"CONCLUSION BLOCKED by self-verification (6.8): {flags_txt}")
                    last_observation = (
                        "CONCLUSION BLOCKED by self-verification (box 6.8). "
                        "Every finding must cite evidence that exists; fix or drop these "
                        f"before concluding -> {flags_txt}"
                    )
                    continue

                # The headline is BUILT BY CODE from the gated fields; the model's prose
                # is kept separately as its explanation.
                if verdict == "detected":
                    reason = (f"VERDICT: DETECTED — {category} | confidence: {confidence.upper()} "
                              f"(set by ACH 5.7 on: '{ach_claim}') | evidence: {', '.join(ev_ids)}")
                else:
                    reason = f"VERDICT: {verdict.upper()}" + (
                        f" | evidence: {', '.join(ev_ids)}" if ev_ids else "")
                self.memory.log("note", f"CONCLUDE: {reason}")
                for match in wiping_support:
                    self.memory.log(
                        "verification",
                        f"Wiping support: {match.report_id} and {match.log_id} "
                        f"matched {len(match.paths)} file path(s) within the recorded time windows.",
                    )
                self.memory.log("note", f"EXPLANATION (model): {action.conclusion}")
                return InvestigationResult("concluded", reason, self.memory, self.dual.audit, step,
                                           verdict=verdict, category=category if verdict == "detected" else "",
                                           confidence=confidence, evidence_ids=ev_ids,
                                           ach_claim=ach_claim, explanation=action.conclusion,
                                           wiping_support=wiping_support)

            # ACT: CALL_TOOL  (6.4 gate -> 6.5 execute + dual output)
            if action.kind == ActionKind.CALL_TOOL:
                check = validate_call(self.catalog, action.tool_name, action.tool_args)
                if not check.valid:
                    # 6.4: invalid -> structured error -> re-plan; tool NEVER runs
                    self.memory.log("tool_call", f"REJECTED {action.tool_name}: {check.errors}")
                    self.dual.audit.record_failure(action.tool_name, action.tool_args,
                                                   check.as_observation())
                    last_observation = f"TOOL CALL REJECTED: {check.as_observation()}"
                    continue

                path = action.tool_args.get("artifact_path")
                if path is not None and self.inventory is not None:
                    reason = self.inventory.authorize(action.tool_name, path)
                    if reason:
                        self.dual.audit.record_failure(action.tool_name, action.tool_args,
                                                       {"status": "rejected", "note": reason})
                        self.memory.log("tool_call", f"REJECTED {action.tool_name} on {path}: {reason}")
                        last_observation = f"TOOL CALL REJECTED: {reason}"
                        continue

                tool = self.catalog.get(action.tool_name)          # safe: gate passed
                raw = tool.handler(**action.tool_args)             # 6.5 run the tool
                status = raw.get("status", "ok")
                if path is not None and self.inventory is not None:
                    self.inventory.record_read(path, status)
                if status != "ok":
                    self.dual.audit.record_failure(action.tool_name, action.tool_args, raw)
                    self.memory.log("tool_call", f"FAILED {action.tool_name} on {path}: {status}")
                    last_observation = f"TOOL OPERATION FAILED ({status}). No evidence ID was assigned."
                    continue
                # v1: IGNORE the agent's guessed keep_fields. The agent is not told each
                # tool's OUTPUT field names, so its guesses match nothing and the view
                # comes back empty ("the file is empty"). Pass None -> the full view
                # (long values are still length-truncated). Agent-driven keep_fields
                # returns once we feed the agent each tool's output schema (deferred).
                bundle = self.dual.handle(action.tool_name, raw, keep_fields=None)
                ev_id = bundle["evidence"]["evidence_id"]
                self.memory.log("tool_call", f"{action.tool_name}({action.tool_args}) -> {ev_id}")
                # OBSERVE: feed back the compact view as readable JSON, tagged with its id
                view = json.dumps(bundle["projected"], default=str)
                if len(view) > self.MAX_VIEW_CHARS:
                    view = view[:self.MAX_VIEW_CHARS] + " ...[view truncated; full raw in audit store]"
                self._evidence_views.append((f"[{ev_id}] {action.tool_name} on {path or ''}", view))
                if path and self.inventory is None:
                    self._read_paths.add(path)
                last_observation = f"[{ev_id}] " + view
                continue

        # budget exhausted -> honest inconclusive (never guess)
        self.memory.log("note",
                        f"Step budget ({self.max_steps}) exhausted — result INCONCLUSIVE.")
        reason = f"step budget of {self.max_steps} exhausted"
        if last_verdict_refusal:
            reason += f". Last refused verdict: {last_verdict_refusal}"
        return InvestigationResult("inconclusive", reason,
                                   self.memory, self.dual.audit, self.memory.step)
