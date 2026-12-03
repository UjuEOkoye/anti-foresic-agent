"""Offline checks of affirmative execution evidence at the wiping verdict gate."""

from engine.bounded_loop import ActionKind, AgentAction, BoundedInvestigationLoop, FakeReasoner
from engine.dual_output import DualOutput
from tools.registry import build_catalog


CLAIM = "A secure wiping operation was executed against a file"
TARGET = "/storage/emulated/0/Documents/paper draft.pdf"


def report(**changes):
    operation = {
        "startTime": "2026-05-13 10:00:00",
        "endTime": "2026-05-13 10:01:00",
        "success": True,
        "method": {"name": "multi-pass overwrite"},
        "targets": [{"name": "paper draft.pdf", "success": True}],
    }
    operation.update(changes)
    return "read_sharedprefs", {"status": "ok", "decoded_json": {"operations": [operation]}}


def log(message, time="10:00:15"):
    return "read_logcat", {"status": "ok", "matches": [
        {"line": 4, "text": f"05-13 {time}.123  777  888 I Files: {message}"}
    ]}


def run(*reader_results, cite=None):
    dual = DualOutput()
    evidence_ids = [dual.handle(tool, result)["evidence"]["evidence_id"]
                    for tool, result in reader_results]
    if cite is not None:
        evidence_ids = [evidence_ids[index] for index in cite]
    assessments = [{"category": category, "disposition": "cannot_exclude"}
                   for category in ("normal", "another_app", "system", "acquisition")]
    script = [
        AgentAction("Assess execution", ActionKind.ANALYZE,
                    alt_check={"claim": CLAIM, "assessments": assessments}),
        AgentAction("Report execution", ActionKind.CONCLUDE, verdict="detected",
                    category="artifact_wiping", conclusion_claim=CLAIM,
                    conclusion_evidence_ids=evidence_ids),
    ]
    return BoundedInvestigationLoop(FakeReasoner(script), build_catalog(), dual=dual,
                                    max_steps=len(script)).run()


action = log(f"Clearing file: {TARGET}")
matched = run(report(), action)
assert matched.verdict == "detected" and matched.confidence == "reduced"
assert len(matched.wiping_support) == 1 and matched.wiping_support[0].paths == (TARGET,)

usage = "read_usagestats", {"status": "ok", "packages": [{"app_launch_count": 4}]}
setting = "read_sharedprefs", {"status": "ok", "entries": {"method": "multi-pass overwrite"}}
only_digest = "box5_digest", {"digest": "operation succeeded", "sources": ["E0001", "E0002"]}
rejected = [
    run(usage),
    run(setting, action),
    run(report(), log(f"Unable to open {TARGET}: file not found")),
    run(report(), log(f"Clearing file: {TARGET} failed")),
    run(report(), log(f"Clearing file: {TARGET} was not performed")),
    run(report(), action, cite=[0]),
    run(report(), action, only_digest, cite=[2]),
    run(report(), log(f"Clearing file: {TARGET}", time="11:00:00")),
    run(report(), log("Clearing file: /storage/emulated/0/Documents/different.pdf")),
    run(report(success=False), action),
    run(report(method={"name": "simulated multi-pass overwrite"}), action),
    run(report(targets=[{"name": "paper draft.pdf", "success": False}]), action),
    run(report(), action, log("Removing file: /storage/emulated/0/Download/paper draft.pdf")),
]
for result in rejected:
    assert result.verdict == "inconclusive" and not result.wiping_support
    assert "no successful wiping report with a matching file action" in result.reason

print("WIPING EXECUTION EVIDENCE TESTS PASSED")
