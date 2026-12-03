"""
Test — Fix 3: the ACH gate is BINDING and the verdict is structured.

Live run #3 (2026-11-17): every ACH on the main claim was BLOCKED, yet the model
concluded "high confidence ... no plausible alternative explanations remain".
The model's prose set the verdict and the confidence; the gate was only advisory.

Proves, with NO LLM (real LLMReasoner + real loop, scripted model replies):
  1. REPLAY OF RUN #3: ACH blocked, then "detected" -> REFUSED; the agent is told
     why; if it never fixes it, the run ends INCONCLUSIVE (never "detected").
  2. "detected" with NO alt_check at all -> REFUSED.
  3. after a blocked ACH, the agent re-checks with evidence, it CLEARS, then
     "detected" is accepted — and the confidence comes from the GATE ("reduced"),
     NOT from the model, even though the model's prose claims "high".
  4. "detected" with an invented evidence id or an unknown category -> REFUSED.
  5. "not_detected" needs a successful reader citation; "inconclusive" can
     express uncertainty without evidence or ACH.
  6. A detected verdict must repeat the claim actually evaluated by ACH.
  7. Checking another claim cannot reset a previous confidence limit.
"""
import json
from engine.llm_reasoner import LLMReasoner
from engine.bounded_loop import BoundedInvestigationLoop
from engine.tool_catalog import ToolCatalog
from engine.tool_schema import ToolSchema, FieldSpec, FieldType

TOOL = ToolSchema(name="read_sharedprefs", purpose="Read shared_prefs.",
                  args=[FieldSpec("artifact_path", FieldType.STRING, "p", required=True)],
                  output=[FieldSpec("entries", FieldType.OBJECT, "kv")],
                  handler=lambda artifact_path: {"status": "ok", "artifact_path": artifact_path,
                                                 "entries": {"method": "3-pass overwrite"}})
USAGE = ToolSchema(name="read_usagestats", purpose="Read usage stats.",
                   args=[FieldSpec("artifact_path", FieldType.STRING, "p", required=True)],
                   output=[FieldSpec("packages", FieldType.LIST, "packages")],
                   handler=lambda artifact_path: {"status": "ok", "artifact_path": artifact_path,
                                                  "packages": [{"app_launch_count": 4}]})
def cat():
    c = ToolCatalog(); c.register(TOOL); c.register(USAGE); return c

class R:
    def __init__(self, c): self.content = c
class FakeLLM:
    def __init__(self, s): self.s = list(s)
    def invoke(self, p):
        return R(self.s.pop(0) if self.s else
                 '{"thought":"still sure","action":"conclude","verdict":"detected",'
                 '"claim":"device records were deliberately altered",'
                 '"category":"trail_obfuscation","evidence_ids":["E0001"],"conclusion":"high confidence"}')

READ = '{"thought":"read","action":"call_tool","tool_name":"read_sharedprefs","tool_args":{"artifact_path":"/p.xml"}}'
READ2 = '{"thought":"new source","action":"call_tool","tool_name":"read_sharedprefs","tool_args":{"artifact_path":"/q.xml"}}'
CLAIM = "device records were deliberately altered"
WIPE_CLAIM = "a secure file-wiping operation was executed on this device"
READ_USAGE = json.dumps({"thought": "read", "action": "call_tool", "tool_name": "read_usagestats",
                         "tool_args": {"artifact_path": "/usage.xml"}})
USE_CLAIM = "the app was launched"

def ach(dispositions, claim=CLAIM, quote=""):
    cats = ["normal", "another_app", "system", "acquisition"]
    return json.dumps({"thought": "check main claim", "action": "analyze", "alt_check": {
        "claim": claim, "assessments": [
            {"category": c, "disposition": d, "rationale": "r", "evidence_ids": ["E0001"],
             "quote": quote}
            for c, d in zip(cats, dispositions)]}})

def conclude(verdict="detected", category="trail_obfuscation", ids=("E0001",),
             prose="high confidence, nothing else possible", claim=CLAIM):
    d = {"thought": "conclude", "action": "conclude", "conclusion": prose}
    if verdict is not None:
        d.update(verdict=verdict, category=category, evidence_ids=list(ids), claim=claim)
    return json.dumps(d)

def run(script, steps=6):
    c = cat()
    return BoundedInvestigationLoop(LLMReasoner(c, llm=FakeLLM(script)), c, max_steps=steps).run()

def refusals(res):
    return [e.text for e in res.memory.full_log() if "CONCLUSION REFUSED" in e.text]


print("TEST 1 — replay of run #3: ACH BLOCKED, model says 'detected, high confidence'")
res = run([READ, ach(["ruled_out", "ruled_out", "plausible", "ruled_out"]), conclude()], steps=5)
print("  status:", res.status, "| verdict:", res.verdict, "| refusals:", len(refusals(res)))
print("  first refusal:", refusals(res)[0][:120], "...")
assert refusals(res) and "BLOCKED" in refusals(res)[0]
assert res.verdict == "inconclusive" and res.status == "inconclusive"
print("  OK — the model can no longer write a detection over a blocked gate")

print("TEST 2 — 'detected' with no alt_check at all -> refused")
res = run([READ, conclude()], steps=3)
assert refusals(res) and "no alt_check" in refusals(res)[0]
assert res.verdict == "inconclusive"
print("  OK")

print("TEST 3 — blocked, NEW evidence, re-check clears; confidence from the GATE")
res = run([READ,
           ach(["ruled_out", "ruled_out", "plausible", "ruled_out"]),        # blocked
           READ2,                                                            # NEW evidence (Fix A)
           ach(["ruled_out", "ruled_out", "ruled_out", "cannot_exclude"]),   # clears, reduced
           conclude(prose="HIGH confidence")])
print("  status:", res.status, "| verdict:", res.verdict, "| confidence:", res.confidence)
print("  reason:", res.reason)
assert res.status == "concluded" and res.verdict == "detected"
assert res.category == "trail_obfuscation" and res.evidence_ids == ["E0001"]
assert res.confidence == "reduced"            # the model said HIGH; the gate says reduced
assert "reduced" in res.reason.lower() and res.explanation == "HIGH confidence"
print("  OK")

print("TEST 4 — invented evidence id / unknown category -> refused")
res = run([READ, ach(["ruled_out"] * 4), conclude(ids=("E0099",))], steps=4)
assert refusals(res) and "E0099" in refusals(res)[0]
res = run([READ, ach(["ruled_out"] * 4), conclude(category="magic")], steps=4)
assert refusals(res) and "category" in refusals(res)[0]
print("  OK")

print("TEST 4b — 'unclassified' is a valid category (pipeline box 7: Unknown/Unclassified)")
res = run([READ, ach(["ruled_out"] * 4), conclude(category="unclassified")], steps=4)
assert res.verdict == "detected" and res.category == "unclassified" and not refusals(res)
print("  OK")

print("TEST 5 — a negative verdict needs successful reader evidence")
res = run([READ, conclude(verdict="inconclusive", ids=())])
assert res.status == "concluded" and res.verdict == "inconclusive" and not refusals(res)
res = run([conclude(verdict="not_detected", ids=("E9999",))], steps=1)
assert res.verdict == "inconclusive" and len(res.audit) == 0
assert "E9999" in res.reason
res = run([READ, conclude(verdict="not_detected", ids=())], steps=2)
assert res.verdict == "inconclusive" and "no evidence IDs" in res.reason
res = run([READ, conclude(verdict="not_detected", ids=("E0001", "E9999"))], steps=2)
assert res.verdict == "inconclusive" and "E9999" in res.reason
res = run([conclude(verdict="not_detected", ids=()), READ,
           conclude(verdict="not_detected", ids=("E0001",))], steps=3)
assert res.verdict == "not_detected" and res.evidence_ids == ["E0001"]
res = run([READ, conclude(verdict=None, prose="definitely a wipe, high confidence")])
assert res.verdict == "inconclusive" and res.confidence == "n/a"
print("  OK")

print("TEST 6 — a clearing app-use check cannot authorize a wiping claim")
res = run([READ_USAGE, ach(["ruled_out"] * 4, claim=USE_CLAIM, quote='"app_launch_count": 4'),
           conclude(category="artifact_wiping", claim=WIPE_CLAIM)], steps=3)
assert any("HIGH" in event.text for event in res.memory.full_log() if event.kind == "ach")
assert res.verdict == "inconclusive" and "differs from" in refusals(res)[-1]
assert WIPE_CLAIM in refusals(res)[-1] and USE_CLAIM in refusals(res)[-1]
res = run([READ, ach(["ruled_out"] * 4), conclude(claim=None)], steps=3)
assert res.verdict == "inconclusive" and "no execution claim" in refusals(res)[-1]
print("  OK")

print("TEST 7 — a different claim cannot reset the prior confidence limit")
res = run([READ, ach(["plausible"] * 4),
           ach(["ruled_out"] * 4, claim=USE_CLAIM, quote="3-pass overwrite"),
           ach(["ruled_out"] * 4, quote="3-pass overwrite"), conclude()], steps=5)
assert any("CAPPED" in event.text for event in res.memory.full_log() if event.kind == "ach")
assert res.verdict == "inconclusive" and "BLOCKED" in refusals(res)[-1]
print("  OK")

print("\nALL FIX-3 (BINDING ACH + STRUCTURED VERDICT) TESTS PASSED")
