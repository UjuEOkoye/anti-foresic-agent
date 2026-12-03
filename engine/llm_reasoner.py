"""
engine/llm_reasoner.py

Pipeline boxes 6.2 (Hypothesis Generation) + 6.3 (Investigation Planning) —
the REASONER: the "brain" that decides what the loop does each step.

HOW THIS FITS
-------------
bounded_loop.py never calls an LLM itself. It calls a pluggable reasoner with
ONE method:

        reasoner.next_action(context) -> AgentAction

Until now that was FakeReasoner (replays a fixed script, no LLM). This file is
the REAL reasoner with the SAME one method. The loop cannot tell them apart, so
nothing in bounded_loop.py / case_memory.py / the tools has to change.

WHAT IT DOES EACH STEP
----------------------
1. Receives `context` (the loop's _build_context): the case-memory summary,
   the tool list, and the last observation.
2. Wraps it in a prompt: the investigator's job + the tool contract (arg
   names/types) + the exact JSON reply it must produce + the forensic rules.
3. Calls the local model on the VM (Ollama, via langchain-ollama's ChatOllama —
   the same convention as the lab's lang-graph-basic starter).
4. Parses the model's reply into ONE JSON object and TRANSLATES it into an
   AgentAction — the same dataclass FakeReasoner returns.

MODEL CONNECTION (matches lang-graph-basic)
-------------------------------------------
Reads the same environment variables as the lab's starter, so the whole group
points at the model server the same way:
    OLLAMA_MODEL        (e.g. qwen2.5:7b-instruct while building; qwen2.5-coder:32b for real runs)
    OLLAMA_BASE_URL     (default http://localhost:11434)
    OLLAMA_TEMPERATURE  (default 0 — deterministic, which we want for forensics)

NOVELTY GUARDRAILS (W1 / W6) LIVE IN THE PROMPT
-----------------------------------------------
The system prompt tells the model: stay neutral, NEVER assume or name a specific
app, a finding MUST cite an evidence id it actually sees, and "missing != deleted"
(an expected-but-absent artifact is an absence to RECORD, not proof of wiping).
The deterministic stages (correlation 6.6, ach 6.7, self_verification 6.8) then
ENFORCE this regardless of what the model says — the prompt asks, the code checks.
"""

from __future__ import annotations
import json
import re
import os
from typing import Any

from engine.bounded_loop import Reasoner, AgentAction, ActionKind
from engine.tool_catalog import ToolCatalog
from engine.ach import describe_alternatives_for_prompt


# --- model connection (same convention as the lab's lang-graph-basic) --------

def _build_llm(model: str | None = None,
               base_url: str | None = None,
               temperature: float | None = None):
    """
    Create a ChatOllama client. langchain_ollama is imported HERE (not at module
    top) so this file can be imported and unit-tested with no LLM installed —
    tests inject a fake client instead.
    """
    from langchain_ollama import ChatOllama  # local import on purpose
    model = model or os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct")
    base_url = base_url or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    if temperature is None:
        temperature = float(os.getenv("OLLAMA_TEMPERATURE", "0"))
    # CONTEXT WINDOW: Ollama's default window is small (2-4k tokens) and it SILENTLY
    # cuts the START of an over-long prompt — which is where our rules and the JSON
    # format live. Once the pinned evidence grew, the model lost its instructions and
    # replied with junk JSON. Ask for a window big enough for the whole prompt.
    num_ctx = int(os.getenv("OLLAMA_NUM_CTX", "16384"))
    return ChatOllama(model=model, base_url=base_url, temperature=temperature,
                      num_ctx=num_ctx)


# --- robust JSON extraction --------------------------------------------------

VALID_ACTIONS = ("call_tool", "analyze", "conclude")

_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def strip_thinking(text: str) -> str:
    """
    Reasoning models (e.g. Qwen3) may write their private reasoning inside
    <think> ... </think> BEFORE the answer. That reasoning can contain braces, so
    the JSON extractor could grab a half-formed {...} from inside it. Remove the
    block and keep only the answer. (An unclosed <think> = reply cut off -> keep
    whatever follows it, usually nothing, which triggers the repair retry.)
    """
    text = _THINK_BLOCK.sub("", text)
    if "<think>" in text.lower():
        text = text[text.lower().rfind("<think>") + len("<think>"):]
        text = text.split("</think>")[-1]
    return text.strip()


def is_valid_action_doc(doc: dict | None) -> bool:
    """
    A parsed reply only counts as an ACTION if it names one of our three moves,
    and a call_tool names a tool. This catches the model echoing some other JSON
    (e.g. a copy of a tool result) — which parses fine but is not an action.
    """
    if not isinstance(doc, dict):
        return False
    action = str(doc.get("action", "")).strip().lower()
    if action not in VALID_ACTIONS:
        return False
    if action == "call_tool" and not str(doc.get("tool_name", "") or "").strip():
        return False
    return True


def extract_first_json_object(text: str) -> dict | None:
    """
    Pull the FIRST balanced {...} object out of a text blob and parse it.

    Small models sometimes wrap JSON in prose or ```json fences; this scans for a
    brace-balanced object (ignoring braces inside strings) and parses it. Returns
    None if nothing parseable is found, so the caller can trigger a repair retry.
    """
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        candidate = text[start:i + 1]
                        try:
                            obj = json.loads(candidate)
                            if isinstance(obj, dict):
                                return obj
                        except json.JSONDecodeError:
                            pass  # not valid; fall through and try the next '{'
                        break
        start = text.find("{", start + 1)
    return None


# --- rendering the tool contract into the prompt -----------------------------

def _render_tool_contract(catalog: ToolCatalog) -> str:
    """
    Turn the catalog's ToolSchemas into a precise, readable block the model can
    follow — name, purpose, and each argument's name/type/required/allowed-set.
    Without this the model would guess argument names and the gate would reject
    every call. (This is the fix for describe_for_prompt() only listing
    name+purpose: we render the full arg list here, in the reasoner, so the
    tested tool_catalog.py stays untouched.)
    """
    lines: list[str] = []
    for tool in catalog.all_tools():
        arg_bits: list[str] = []
        for a in tool.args:
            flag = "required" if a.required else "optional"
            extra = f", one of {a.allowed_values}" if a.allowed_values is not None else ""
            arg_bits.append(f'"{a.name}" ({a.field_type.value}, {flag}{extra}) — {a.description}')
        args_text = "; ".join(arg_bits) if arg_bits else "no arguments"
        lines.append(f"- {tool.name}: {tool.purpose}\n    args: {args_text}")
    return "\n".join(lines)


# --- the system prompt -------------------------------------------------------

_RULES = """\
You are a neutral digital-forensics investigator examining ALREADY-ACQUIRED
Android artifacts from one device. You work ONE step at a time.

Your job each step: look at the case memory and the last observation, then
choose the single next action that best advances the investigation.

HARD RULES (follow exactly):
- Respond with ONE JSON object and NOTHING else. No prose, no markdown fences.
- Choose exactly ONE action per step: "call_tool" (gather evidence),
  "analyze" (connect the dots on evidence you already have), or "conclude".
- You may ONLY call a tool listed in TOOLS below, with its listed arguments.
- After gathering some evidence, use an "analyze" step to CORRELATE: list the
  facts you found as "observations", giving each a short shared "claim_key" (so
  the same fact seen in two sources lines up) and the evidence id it came from.
  The case inventory determines which files are present and which could be
  parsed. Treat an expected source outside examined coverage as a limitation.
- You detect whether an anti-forensic technique was EXECUTED on this device —
  NOT why. The user's motive or intent is OUT OF SCOPE (that is for the
  investigator). Never mark an alternative "plausible" because the user might
  have had a legitimate reason.
- Before you attribute anything to anti-forensic activity, run an "alt_check" on
  your MAIN claim, phrased as an execution claim, e.g. "a secure file-wiping
  operation was executed on this device". For each of the four alternatives
  (listed under ALTERNATIVE QUESTIONS below) answer that exact question with a
  disposition (ruled_out / plausible / cannot_exclude), a reason, and the
  evidence ids that support it. "plausible" means the EVIDENCE could really exist
  without the technique having run — if ANY stays plausible, do not call it
  anti-forensic. Run separate alt_checks on side observations (e.g. an absence)
  only if you intend to use them as evidence.
- When you conclude, give a "verdict" ("detected", "not_detected" or
  "inconclusive"), the "category" (artifact_wiping / trail_obfuscation /
  data_hiding / presence_installation, or "unclassified" if the evidence shows an
  anti-forensic behaviour that fits none of these) and the "evidence_ids" it
  rests on. Never force a known category onto behaviour that does not fit it.
  For "not_detected", cite at least one successful case-file reader result.
  Describe what you examined and the limits of that coverage. Use "inconclusive"
  if you could not examine the evidence needed to answer the question.
  For "detected", copy the exact execution claim from your latest "alt_check"
  into the conclusion's "claim" field. The explanation must describe that same
  claim. The system takes confidence from the latest matching check if it
  cleared. If the claim changed or the check was blocked, assess the intended
  claim with evidence or conclude "inconclusive".
- A "detected" verdict for artifact_wiping requires direct reader IDs for both
  a report of a successful wiping operation and logcat lines showing file
  actions on its targets during the reported time window. Look for an outcome,
  a wiping method, and individual target results in the operation report.
  Treat an app launch, a method setting, or file-not-found messages as
  context. Cite the report and the targeted logcat read even when you use a
  digest summary. Attribute the actor and method only as far as the cited
  records support them.
- If a CASE DIGEST is present, it summarizes successful reads and reports
  coverage limits. Use its counts, links and quotes to guide your investigation,
  cite the evidence IDs it shows and quote its
  exact text. You do not need to re-read those artifacts (use search_evidence
  only for a detail). Your job is to JUDGE: what the facts mean, whether each
  alternative explanation is ruled out by them, and the verdict.
- Logs: read a log file FIRST WITHOUT a pattern to get its overview, then search
  it with an EXACT phrase copied from one of the overview's templates. Search for
  BEHAVIOUR (what the lines say happened), never for an app or package name.
- Re-checking a claim cannot raise its confidence unless you gathered NEW
  evidence since the previous check. "ruled_out" must cite evidence ids AND give
  a "quote": exact text copied word-for-word from one of those evidence records
  that shows why. Your rationale must say only what that quote really shows.
- Observations for correlation: ONE fact per observation, with the value COPIED
  WORD-FOR-WORD from the evidence (e.g. one observation per file name). Never a
  summary or a count phrase — paraphrased values are ignored. Give the SAME
  claim_key to the same kind of fact in every source (e.g. "wiped_file" for every
  file name), so matching values from different sources line up.
- If a value in your view is cut off ("...[truncated"), do NOT copy the cut text:
  use search_evidence on that evidence id to find the exact text you need.
- Never call an artifact missing or absent if it is listed in the inventory and
  you have not read it yet. Read it first.
- Know the normal lifecycle: an app's PRIVATE data is removed on uninstall. The
  OS usage timeline survives uninstall and reboot (the most durable record);
  recent tasks may or may not survive an uninstall and are cleared by reboot.
  A system record surviving (or a recent task being gone) is NORMAL — survival
  proves the app ran; it is not itself a sign of anti-forensics.
- NEVER assume, guess, or name a specific application. Reason only from what the
  tools actually return. The identity of any tool is an OUTPUT, never an input.
- A "finding" is something a tool PROVED. It MUST cite at least one evidence id
  (like E0001) that you can actually see in the case memory or last observation.
  NEVER invent an evidence id. If you have no evidence id yet, do not claim a
  finding — call a tool first.
- Use "absence" for a specific result within an examined file. Give its exact
  inventory path and state what you looked for. Explain unavailable sources
  as coverage limits. Weigh competing explanations for any missing record.
- When the evidence is thin or absent, it is CORRECT to conclude "inconclusive".
  Do not overclaim.

REPLY SCHEMA (include only the keys you need):
{
  "thought": "one or two sentences of your reasoning this step",
  "action": "call_tool" | "analyze" | "conclude",

  // when action == "call_tool":
  "tool_name": "<one of the TOOLS names>",
  "tool_args": { ...arguments for that tool... },
  "keep_fields": ["optional", "list of output fields to keep in full"],

  // when action == "analyze" (correlation, box 6.6):
  "observations": [ {"source_id": "E0001", "claim_key": "wiped_file", "value": "report.pdf"} ],
  "expected": [ {"label": "usage_stats for the app", "locator": "<path>", "reason": "why expected"} ],
  "present_locators": ["<path actually present>", "<another>"],

  // when action == "analyze" and you are evaluating an execution claim (ACH, Box 5.7):
  "alt_check": {
    "claim": "an EXECUTION claim, e.g. a secure file-wiping operation was executed on this device",
    "assessments": [
      {"category": "normal",      "disposition": "ruled_out|plausible|cannot_exclude", "rationale": "...", "evidence_ids": ["E0001"], "quote": "exact text from E0001"},
      {"category": "another_app", "disposition": "ruled_out|plausible|cannot_exclude", "rationale": "..."},
      {"category": "system",      "disposition": "ruled_out|plausible|cannot_exclude", "rationale": "..."},
      {"category": "acquisition", "disposition": "ruled_out|plausible|cannot_exclude", "rationale": "..."}
    ]
  },

  // optional bookkeeping you may attach on ANY step:
  "propose_hypothesis": "a theory to track (unproven)",
  "finding": { "statement": "what was proven", "evidence_ids": ["E0001"] },
  "absence": { "looked_for": "...", "location": "...", "suspicious": true,
               "note": "..." },

  // when action == "conclude":
  "verdict": "detected" | "not_detected" | "inconclusive",
  "claim": "exact text from the latest alt_check.claim, required for detected",
  "category": "artifact_wiping" | "trail_obfuscation" | "data_hiding" | "presence_installation" | "unclassified",
  "evidence_ids": ["E0001", "E0002"],
  "conclusion": "a short explanation in your own words (the verdict fields above are what count)"
}
"""


class LLMReasoner(Reasoner):
    """
    The real reasoner. Same interface as FakeReasoner — one next_action(context).

    Construction:
        catalog      : the ToolCatalog (so the prompt can list real tool args)
        model/base_url/temperature : optional overrides; otherwise env vars
        llm          : an optional pre-built client (tests inject a fake here;
                       in production leave it None and it builds ChatOllama lazily)
        max_repairs  : how many times to re-ask when the reply isn't valid JSON
    """

    def __init__(self, catalog: ToolCatalog, *,
                 model: str | None = None,
                 base_url: str | None = None,
                 temperature: float | None = None,
                 llm: Any = None,
                 max_repairs: int = 1) -> None:
        self.catalog = catalog
        self._model = model
        self._base_url = base_url
        self._temperature = temperature
        self._llm = llm                      # None until first use (or injected)
        self.max_repairs = max_repairs
        self._tool_contract = _render_tool_contract(catalog)
        self.last_raw_reply = ""             # kept for debugging / token accounting

    # -- the model client (built lazily so import/tests need no LLM) ----------

    @property
    def llm(self):
        if self._llm is None:
            self._llm = _build_llm(self._model, self._base_url, self._temperature)
        return self._llm

    def _ask(self, prompt: str) -> str:
        """Send one prompt, return the reply text (with any <think> block removed)."""
        reply = self.llm.invoke(prompt)
        content = getattr(reply, "content", reply)
        text = content if isinstance(content, str) else str(content)
        return strip_thinking(text)

    # -- the prompt -----------------------------------------------------------

    def _system_prompt(self) -> str:
        return (f"{_RULES}\n\nALTERNATIVE QUESTIONS (for alt_check — about the evidence, "
                f"never about intent):\n{describe_alternatives_for_prompt()}"
                f"\n\nTOOLS (the only tools you may call):\n{self._tool_contract}")

    # -- the one method the loop calls ----------------------------------------

    def next_action(self, context: str) -> AgentAction:
        prompt = (
            self._system_prompt()
            + "\n\n=== CURRENT CASE STATE ===\n" + context
            + "\n\nReturn ONE JSON object now:"
        )

        text = self._ask(prompt)
        self.last_raw_reply = text
        doc = extract_first_json_object(text)
        if not is_valid_action_doc(doc):
            doc = None          # parsed JSON that is not an action -> repair it

        tries = 0
        while doc is None and tries < self.max_repairs:
            tries += 1
            repair = (
                prompt
                + "\n\nYour previous reply was NOT a valid action:\n"
                + text[:1000]
                + '\n\nReturn ONLY one JSON object whose "action" is one of '
                + '"call_tool" (with a "tool_name"), "analyze", or "conclude". '
                + "No prose, no markdown fences, do not copy evidence JSON."
            )
            text = self._ask(repair)
            self.last_raw_reply = text
            doc = extract_first_json_object(text)
            if not is_valid_action_doc(doc):
                doc = None

        if doc is None:
            # Still no valid action after the repair. Do NOT end the investigation
            # (one bad reply used to stop the whole run). Return a no-op ANALYZE so
            # the loop re-plans on the next step; the step budget still bounds it.
            # A snippet of the bad reply goes into the log so failures are diagnosable.
            snippet = " ".join(text.split())[:200]
            return AgentAction(
                thought=f"INVALID REPLY (no valid action after repair): {snippet}",
                kind=ActionKind.ANALYZE,
            )

        return self._action_from_doc(doc)

    # -- translate the model's JSON into an AgentAction -----------------------

    def _action_from_doc(self, doc: dict) -> AgentAction:
        thought = str(doc.get("thought", "")).strip()
        action = str(doc.get("action", "")).strip().lower()

        # shared optional bookkeeping (the model may attach these on any step)
        propose = str(doc.get("propose_hypothesis", "") or "").strip()

        finding_statement = ""
        finding_evidence_ids: list[str] = []
        finding = doc.get("finding")
        if isinstance(finding, dict):
            finding_statement = str(finding.get("statement", "") or "").strip()
            ids = finding.get("evidence_ids", [])
            if isinstance(ids, list):
                finding_evidence_ids = [str(x) for x in ids]

        absence = None
        raw_absence = doc.get("absence")
        if isinstance(raw_absence, dict) and raw_absence.get("looked_for"):
            # keep ONLY the keys record_absence() accepts
            absence = {
                "looked_for": str(raw_absence.get("looked_for", "")),
                "location": str(raw_absence.get("location", "")),
                "suspicious": bool(raw_absence.get("suspicious", False)),
                "note": str(raw_absence.get("note", "")),
            }

        # correlation inputs (box 6.6): sanitize each dict to only the keys we use
        observations = None
        raw_obs = doc.get("observations")
        if isinstance(raw_obs, list):
            observations = [
                {"source_id": str(o.get("source_id", "")),
                 "claim_key": str(o.get("claim_key", "")),
                 "value": str(o.get("value", ""))}
                for o in raw_obs if isinstance(o, dict)
            ]

        expected = None
        raw_exp = doc.get("expected")
        if isinstance(raw_exp, list):
            expected = [
                {"label": str(e.get("label", "")),
                 "locator": str(e.get("locator", "")),
                 "reason": str(e.get("reason", ""))}
                for e in raw_exp if isinstance(e, dict)
            ]

        present_locators = None
        raw_pres = doc.get("present_locators")
        if isinstance(raw_pres, list):
            present_locators = [str(x) for x in raw_pres]

        # ACH input (box 6.7): a claim + the agent's verdict on each innocent story.
        alt_check = None
        raw_ach = doc.get("alt_check")
        if isinstance(raw_ach, dict) and isinstance(raw_ach.get("assessments"), list):
            assessments = []
            for a in raw_ach["assessments"]:
                if not isinstance(a, dict):
                    continue
                ev = a.get("evidence_ids", [])
                ev = [str(x) for x in ev] if isinstance(ev, list) else []
                assessments.append({
                    "category": str(a.get("category", "")),
                    "disposition": str(a.get("disposition", "")),
                    "rationale": str(a.get("rationale", "")),
                    "evidence_ids": ev,
                    "quote": str(a.get("quote", "") or ""),   # Fix D: verbatim support
                })
            claim = raw_ach.get("claim")
            alt_check = {"claim": claim if isinstance(claim, str) else "", "assessments": assessments}

        # map the action word to a kind: analyze / conclude / (default) call_tool
        if action == "conclude":
            claim = doc.get("claim")
            return AgentAction(
                thought=thought,
                kind=ActionKind.CONCLUDE,
                conclusion=str(doc.get("conclusion", "") or "").strip(),
                verdict=str(doc.get("verdict", "") or "").strip().lower(),
                category=str(doc.get("category", "") or "").strip().lower(),
                conclusion_claim=claim if isinstance(claim, str) else "",
                conclusion_evidence_ids=([str(x) for x in doc.get("evidence_ids", [])]
                                         if isinstance(doc.get("evidence_ids"), list) else []),
                propose=propose,
                finding_statement=finding_statement,
                finding_evidence_ids=finding_evidence_ids,
                absence=absence,
                observations=observations,
                expected=expected,
                present_locators=present_locators,
                alt_check=alt_check,
            )

        if action == "analyze":
            return AgentAction(
                thought=thought,
                kind=ActionKind.ANALYZE,
                propose=propose,
                finding_statement=finding_statement,
                finding_evidence_ids=finding_evidence_ids,
                absence=absence,
                observations=observations,
                expected=expected,
                present_locators=present_locators,
                alt_check=alt_check,
            )

        # Default to CALL_TOOL. If the model gave a bad/missing action or an
        # unknown tool, we still return CALL_TOOL — the validation gate will
        # reject it and the loop re-plans (bounded by the step budget).
        tool_name = str(doc.get("tool_name", "") or "").strip()
        tool_args = doc.get("tool_args", {})
        if not isinstance(tool_args, dict):
            tool_args = {}

        keep_fields = doc.get("keep_fields")
        if isinstance(keep_fields, list):
            keep_fields = [str(x) for x in keep_fields]
        else:
            keep_fields = None

        return AgentAction(
            thought=thought,
            kind=ActionKind.CALL_TOOL,
            tool_name=tool_name,
            tool_args=tool_args,
            keep_fields=keep_fields,
            propose=propose,
            finding_statement=finding_statement,
            finding_evidence_ids=finding_evidence_ids,
            absence=absence,
            observations=observations,
            expected=expected,
            present_locators=present_locators,
            alt_check=alt_check,
        )
