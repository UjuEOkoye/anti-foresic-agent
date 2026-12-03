"""Offline regression for coverage and case-scoped retrieval."""

from pathlib import Path
from tempfile import TemporaryDirectory

from engine.bounded_loop import ActionKind, AgentAction, BoundedInvestigationLoop, FakeReasoner
from engine.dual_output import DualOutput
from engine.evidence_digest import build_digest
from main import format_inventory, scan_capture
from tools.registry import build_catalog


def read(path: Path, tool: str = "read_sharedprefs") -> AgentAction:
    return AgentAction("Inspect a source", ActionKind.CALL_TOOL,
                       tool_name=tool, tool_args={"artifact_path": str(path)})


def absence(path: Path) -> AgentAction:
    return AgentAction("Check coverage", ActionKind.ANALYZE,
                       absence={"looked_for": "a wipe report", "location": str(path), "suspicious": True},
                       expected=[{"label": "preferences", "locator": str(path), "reason": "app was used"}],
                       present_locators=[])


def negative(*evidence_ids: str) -> AgentAction:
    return AgentAction("Finish the scope check", ActionKind.CONCLUDE, verdict="not_detected",
                       conclusion_evidence_ids=list(evidence_ids))


with TemporaryDirectory() as folder:
    root = Path(folder).resolve() / "Baseline_LogicalRun"
    corrupt = root / "shared_prefs" / "broken.xml"
    corrupt.parent.mkdir(parents=True)
    corrupt.write_text("<map>", encoding="utf-8")
    notes = root / "operator_notes.txt"
    notes.write_text("Examiner notes", encoding="utf-8")
    database = root / "example.db"
    database.write_bytes(b"fixture")
    logfile = root / "logcat.txt"
    entry = "05-13 10:28:16.904  2022  2086 I ActivityManager: Started"
    logfile.write_text(entry, encoding="utf-8")
    extract = root / "logcat_hits.txt"
    extract.write_text(f"1:{entry}", encoding="utf-8")
    outside = root.parent / "other.xml"
    outside.write_text("<map><string name='outside'>unrelated</string></map>", encoding="utf-8")
    healthy = corrupt.parent / "healthy.xml"
    healthy.write_text("<map><string name='theme'>light</string></map>", encoding="utf-8")
    missing_at_read = corrupt.parent / "moved.xml"
    missing_at_read.write_text("<map/>", encoding="utf-8")
    inventory = scan_capture(str(root))
    missing_at_read.unlink()
    catalog = build_catalog()
    dual = DualOutput()
    digest = build_digest(inventory, catalog, dual)

    # A failed parse or missing-at-read artifact yields no evidence record.
    assert digest.read_paths == {str(healthy), str(logfile)}
    assert "2/4 included files parsed" in digest.text
    assert f"{corrupt}: unreadable" in digest.text
    assert f"{missing_at_read}: not_found" in digest.text
    derived = dual.audit.get(digest.evidence[-1][0])["raw"]["digest"]
    assert str(corrupt) not in derived
    assert str(missing_at_read) not in derived
    assert all(p["path"] != str(corrupt) for p in digest.facts["prefs"])
    assert inventory.lookup(str(notes))["status"] == "unsupported"
    assert inventory.lookup(str(database))["status"] == "unsupported"
    assert inventory.lookup(str(extract))["status"] == "excluded"
    assert notes.name not in format_inventory(inventory)
    assert extract.name not in format_inventory(inventory)
    assert {op["result"]["status"] for op in dual.audit.failed_operations} == {"unreadable", "not_found"}

    # Both forms of absence use the same inventory as the digest. The model's
    # empty present_locators does not make a real file absent.
    guessed = root / "shared_prefs" / "guessed.xml"
    script = [read(outside), read(extract, "read_logcat"), read(guessed),
              read(healthy, "read_logcat"), read(corrupt), absence(guessed),
              absence(corrupt), absence(extract), absence(database),
              AgentAction("Check a present file", ActionKind.ANALYZE,
                          expected=[{"label": "prefs", "locator": str(healthy), "reason": "fixture"}],
                          present_locators=[])]
    evidence_count = len(dual.audit)
    loop = BoundedInvestigationLoop(FakeReasoner(script), catalog, max_steps=len(script),
                                    inventory=inventory, dual=dual)
    result = loop.run(initial_observation=format_inventory(inventory), digest=digest)
    assert len(result.audit) == evidence_count
    assert len(result.audit.failed_operations) == 7
    assert not result.memory.negative_indicators()
    assert inventory.lookup(str(corrupt))["status"] == "unreadable"

    # With the digest disabled, only a successful scoped read advances coverage.
    fresh = scan_capture(str(root))
    script = [absence(healthy), read(healthy), absence(healthy), negative("E0001")]
    loop = BoundedInvestigationLoop(FakeReasoner(script), catalog, max_steps=len(script), inventory=fresh)
    result = loop.run(initial_observation="Test uses the inventory, independent of briefing text.")
    assert fresh.lookup(str(healthy))["status"] == "parsed"
    assert len(result.audit) == 1
    assert len(result.memory.negative_indicators()) == 1
    assert result.verdict == "not_detected"

    # An unreadable-only case still creates an audited digest. That summary
    # cannot substitute for a successful reader citation.
    failed_root = root.parent / "unreadable_only"
    broken = failed_root / "shared_prefs" / "broken.xml"
    broken.parent.mkdir(parents=True)
    broken.write_text("<map>", encoding="utf-8")
    failed_inventory = scan_capture(str(failed_root))
    failed_dual = DualOutput()
    failed_digest = build_digest(failed_inventory, catalog, failed_dual)
    digest_id = failed_digest.evidence[-1][0]
    assert not failed_digest.read_paths and len(failed_dual.audit) == 1
    result = BoundedInvestigationLoop(FakeReasoner([negative(digest_id)]), catalog,
                                      max_steps=1, inventory=failed_inventory,
                                      dual=failed_dual).run(digest=failed_digest)
    assert result.verdict == "inconclusive"
    assert "no cited reader result" in result.reason

print("CASE INVENTORY REGRESSION PASSED")
