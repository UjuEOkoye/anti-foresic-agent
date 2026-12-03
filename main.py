"""
main.py — the entry point. Assembles everything and runs ONE investigation on
ONE preserved Android capture folder.

Two modes:
  test  (default) — a fake, scripted reasoner. No GPU, no model. Proves the whole
                    system assembles and runs end-to-end. Runs on your laptop.
  live            — the real LLM reasoner (Qwen via Ollama on the VM). This is the
                    real investigation. Needs OLLAMA_* env vars + a reachable model.

Examples:
  python main.py --case "C:\\path\\to\\a\\capture\\folder"
  python main.py --case "/home/.../capture" --mode live
  OLLAMA_MODEL=qwen2.5:7b-instruct python main.py --case ./some_capture --mode live
"""
from __future__ import annotations
import argparse
import os
import re
from pathlib import Path

from engine.bounded_loop import (
    BoundedInvestigationLoop, FakeReasoner, AgentAction, ActionKind,
)
from engine.case_memory import CaseMemory
from engine.case_inventory import CaseInventory
from engine.dual_output import DualOutput
from tools.registry import build_catalog
from tools.read_logcat import _BRIEF_RE, _THREADTIME_RE, _decode_log_bytes
from tools.search_evidence import make_search_evidence_tool
from engine.evidence_digest import build_digest
from knowledge_base import build_knowledge_base


# ---- box 3 (lite): scan the capture folder for recognised artifacts ----------

# ---- primary artifacts only (2026-11-17) --------------------------------------
# A capture folder can also hold files an ANALYST made from the evidence — e.g. a
# "hits" file of lines copied out of the logcat dump by a search tool. Such a file
# is not device evidence: (1) the agent would treat the copied lines as a second,
# independent source and "corroborate" a fact with itself; (2) it reveals what a
# human already chose to search for. Rule: the agent receives only PRIMARY artifacts
# the device produced. Detected by CONTENT, not by file name: a search-tool export
# prefixes each copied line with "<source file>:<line number>:" (or "<line number>:").
_COPIED_LINE_RE = re.compile(
    r"^(?:.{0,400}?[\\/][^\\/:]+\.[A-Za-z0-9]{1,6}:\d+:|\d+:)\s*\d\d-\d\d\s+\d\d:\d\d:\d\d"
)


def derived_reason(sample: list[str]) -> str:
    """Identify analyst exports by their copied-line prefixes."""
    if not sample:
        return ""
    copied = sum(1 for ln in sample if _COPIED_LINE_RE.match(ln))
    if copied / len(sample) >= 0.5:
        return (f"analyst-derived extract: {copied}/{len(sample)} sampled lines carry a "
                f"'<source file>:<line>:' copy prefix (not device-produced)")
    return ""


def scan_capture(folder: str) -> CaseInventory:
    """
    Inventory supplied files, including those the current readers cannot examine.
    Use capture-relative layout and log record format to identify supported files.
    """
    root = Path(folder).resolve()
    inventory: list[dict] = []
    if not root.is_dir():
        raise NotADirectoryError(root)
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        parents = {part.lower() for part in p.relative_to(root).parts[:-1]}
        name = p.name.lower()
        kind = None
        excluded = ""
        if p.resolve() != p:
            excluded = "linked file does not resolve to its listed path"
        elif parents & {"shared_prefs", "app_private_shared_prefs"} and name.endswith(".xml"):
            kind = "shared_prefs"
        elif "recent_tasks" in parents and name.endswith(".xml"):
            kind = "recent_tasks"
        elif parents & {"usage_stats", "usagestats"} and (
            name.isdecimal() or name.endswith(".xml") or name == "version"
        ):
            kind = "usage_stats"
            if name == "version" or p.parent.name.lower() in {"weekly", "monthly", "yearly"}:
                excluded = "usage statistics version marker or aggregate bucket"
        elif p.suffix.lower() in {".txt", ".log"} and (
            "logcat" in name or root.name.lower() in {"logs", "logcat"}
            or any(part in {"logs", "logcat"} or part.endswith("_logcat") for part in parents)
        ):
            try:
                with p.open("rb") as file:
                    text = _decode_log_bytes(file.read(256 * 1024))
                sample = [line for line in text.splitlines() if line.strip()][:50]
                excluded = derived_reason(sample)
                if any(_THREADTIME_RE.match(line) or _BRIEF_RE.match(line) for line in sample):
                    kind = "logcat"
            except OSError:
                # A log candidate that cannot be opened gets a reader attempt.
                kind = "logcat"
            if excluded:
                kind = "logcat"
        status = "excluded" if excluded else "pending" if kind else "unsupported"
        item = {"type": kind, "path": str(p), "status": status}
        if excluded:
            item["excluded"] = excluded
        inventory.append(item)
    return CaseInventory(inventory)


def format_excluded(inventory: CaseInventory) -> str:
    """The files left out of the agent's input, with why (shown to the human only)."""
    excl = [i for i in inventory if i["status"] in {"excluded", "unsupported"}]
    if not excl:
        return "(none)"
    return "\n".join(
        f"- {i['path']}\n    reason: {i.get('excluded', 'no supported artifact format identified')}"
        for i in excl
    )


def format_inventory(inventory: CaseInventory) -> str:
    """The PRIMARY artifacts given to the agent (excluded files are left out)."""
    primary = inventory.primary()
    if not primary:
        return "(no recognised artifacts found in the capture folder)"
    by_type: dict[str, list[str]] = {}
    for item in primary:
        by_type.setdefault(item["type"], []).append(item["path"])
    lines: list[str] = []
    for kind, paths in by_type.items():
        lines.append(f"- {kind} ({len(paths)} file(s)):")
        for path in paths[:10]:
            lines.append(f"    {path}")
        if len(paths) > 10:
            lines.append(f"    ...and {len(paths) - 10} more")
    return "\n".join(lines)


# ---- pick the brain ----------------------------------------------------------

def build_reasoner(mode: str, catalog):
    if mode == "live":
        from engine.llm_reasoner import LLMReasoner      # imported only when needed
        return LLMReasoner(catalog)
    # test mode: a minimal scripted reasoner — just proves the system runs.
    return FakeReasoner([
        AgentAction(thought="test mode: assembly smoke check, then conclude",
                    kind=ActionKind.CONCLUDE,
                    conclusion="assembly smoke test — the full pipeline ran end-to-end "
                               "(use --mode live for a real investigation)"),
    ])


# ---- readable report of the result ------------------------------------------

def print_result(res, verbose: bool = False) -> None:
    line = "=" * 72
    print("\n" + line)
    print("INVESTIGATION RESULT")
    print(line)
    print(f"status     : {res.status}")
    print(f"reason     : {res.reason}")
    print(f"steps used : {res.steps_used}")
    print(f"audit recs : {len(res.audit)}  (full-raw evidence preserved, hash-stamped)")
    print(f"failed ops : {len(res.audit.failed_operations)}  (operation history)")

    print("\nHYPOTHESES:")
    hyps = res.memory.all_hypotheses()
    for h in hyps:
        print(f"  {h.hyp_id} [{h.status.value}]: {h.statement}")
    if not hyps:
        print("  (none)")

    print("\nGROUNDED FINDINGS:")
    findings = res.memory.findings_list()
    for f in findings:
        print(f"  {f.finding_id}: {f.statement}   [evidence: {', '.join(f.evidence_ids)}]")
    if not findings:
        print("  (none)")

    print("\nSUSPICIOUS ABSENCES (W1):")
    absences = res.memory.negative_indicators()
    for n in absences:
        print(f"  {n.neg_id}: {n.looked_for}  (suspicious={n.suspicious})")
    if not absences:
        print("  (none)")

    print("\nCONCLUSION (verdict + confidence set by the gates, not by the model):")
    print(f"  verdict    : {getattr(res, 'verdict', 'inconclusive')}")
    if getattr(res, "category", ""):
        print(f"  category   : {res.category}")
    if getattr(res, "ach_claim", ""):
        print(f"  claim      : {res.ach_claim}")
    print(f"  confidence : {getattr(res, 'confidence', 'n/a')}")
    if getattr(res, "evidence_ids", None):
        print(f"  evidence   : {', '.join(res.evidence_ids)}")
    for match in res.wiping_support:
        print(f"  wipe support: {match.report_id} + {match.log_id} "
              f"({len(match.paths)} matched file path(s) in the reported time windows)")
    if getattr(res, "explanation", ""):
        print(f"  explanation (model's words): {res.explanation}")

    if verbose:
        print("\n" + "-" * 72)
        print("FULL INVESTIGATION LOG (every step, in order)")
        print("-" * 72)
        for e in res.memory.full_log():
            print(f"  [step {e.step:>2} | {e.kind:<10}] {e.text}")
        for operation in res.audit.failed_operations:
            print(f"  [failed operation] {operation}")

    print(line + "\n")


# ---- entry point -------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Run one anti-forensic investigation on a capture folder.")
    parser.add_argument("--case", required=True, help="path to ONE preserved capture folder")
    parser.add_argument("--mode", choices=["test", "live"], default="test",
                        help="test = fake reasoner (no GPU); live = real LLM on the VM")
    parser.add_argument("--max-steps", type=int, default=12, help="investigation step budget")
    parser.add_argument("--verbose", action="store_true",
                        help="print the full step-by-step investigation log (for diagnosing a run)")
    parser.add_argument("--no-digest", action="store_true",
                        help="ablation: skip Box 4B distillation (agent reads artifacts one by one)")
    args = parser.parse_args()

    print(f"Mode        : {args.mode}")
    print(f"Capture     : {args.case}")
    if args.mode == "live":
        print(f"Model       : {os.getenv('OLLAMA_MODEL', 'qwen2.5:7b-instruct')} "
              f"@ {os.getenv('OLLAMA_BASE_URL', 'http://localhost:11434')}")

    # assemble the pieces
    catalog = build_catalog()
    knowledge_base = build_knowledge_base()
    memory = CaseMemory()
    dual = DualOutput()

    # box 3 (lite): what artifacts are actually here?
    try:
        inventory = scan_capture(args.case)
    except NotADirectoryError:
        parser.error("--case must point to a capture directory")
    print("\nArtifact inventory (primary artifacts given to the agent):")
    print(format_inventory(inventory))
    print("\nExcluded or unsupported files:")
    print(format_excluded(inventory))

    initial_observation = (
        "You are investigating ONE preserved Android capture for possible anti-forensic "
        "activity. Examine the artifacts listed below using the forensic tools. Call tools "
        "with these EXACT paths; do NOT invent paths.\n\n"
        "Available artifacts:\n" + format_inventory(inventory)
    )

    # Fix G: let the agent search inside evidence it has already collected (full raw
    # record in the audit store), so long values cut off in its view stay reachable.
    catalog.register(make_search_evidence_tool(dual.audit))

    # Box 4B attempts each supported, included source before the agent reasons.
    digest = None
    if not args.no_digest:
        digest = build_digest(inventory, catalog, dual)
        print("\n" + digest.text)

    reasoner = build_reasoner(args.mode, catalog)
    loop = BoundedInvestigationLoop(reasoner, catalog, max_steps=args.max_steps,
                                    memory=memory, dual=dual, knowledge_base=knowledge_base,
                                    progress=True, inventory=inventory)
    result = loop.run(initial_observation=initial_observation, digest=digest)
    print(f"\nCapture file coverage: {inventory.coverage_summary()}")
    print_result(result, verbose=args.verbose)


if __name__ == "__main__":
    main()
