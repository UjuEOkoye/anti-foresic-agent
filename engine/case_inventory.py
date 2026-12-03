"""The supplied capture files and their examination status for one run."""

from pathlib import Path


READERS = {
    "shared_prefs": "read_sharedprefs",
    "usage_stats": "read_usagestats",
    "recent_tasks": "read_recent_tasks",
    "logcat": "read_logcat",
}


class CaseInventory:
    def __init__(self, entries: list[dict]) -> None:
        self._entries = {Path(entry["path"]): entry for entry in entries}

    def __iter__(self):
        return iter(self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def lookup(self, path: str) -> dict | None:
        # Look up the supplied path before resolving it. An unlisted alias is
        # outside scope even when it points to a listed file.
        return self._entries.get(Path(path))

    def authorize(self, tool: str, path: str) -> str:
        """Return a rejection reason, or an empty string for an approved read."""
        entry = self.lookup(path)
        if entry is None or entry.get("excluded") or READERS.get(entry["type"]) != tool:
            return "Use the exact path of a supported, included file with its listed reader."
        listed_path = Path(entry["path"])
        try:
            if listed_path.resolve() == listed_path:
                return ""
        except (OSError, RuntimeError, ValueError):
            pass
        return "The inventoried path cannot be resolved to its original location."

    def record_read(self, path: str, status: str) -> None:
        entry = self._entries[Path(path)]
        entry["status"] = "parsed" if status == "ok" else status

    def primary(self) -> list[dict]:
        return [entry for entry in self if entry["type"] in READERS and not entry.get("excluded")]

    def coverage_summary(self) -> str:
        counts = {}
        for entry in self:
            status = entry["status"]
            counts[status] = counts.get(status, 0) + 1
        return ", ".join(f"{count} {status}" for status, count in sorted(counts.items())) or "no files"
