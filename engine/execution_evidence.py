"""Verify affirmative artifact-wiping evidence from cited reader results."""

from dataclasses import dataclass
import re
from collections import defaultdict

from engine.evidence_digest import _norm_time, _walk
from tools.read_logcat import _PATH_RE, _TEMPLATE_PATH_RE, _split_tag


_WIPE_METHOD = re.compile(
    r"\b(?:secure[ _-]+delet(?:e|ion)|overwrit(?:e|ing)|wip(?:e|ing)|"
    r"multi[ _-]+pass|dod[ _-]*5220)\b",
    re.IGNORECASE,
)
_FILE_ACTION = re.compile(
    r"^(?:securely\s+)?(?:wip(?:e[ds]?|ing)|eras(?:e[ds]?|ing)|"
    r"overwrit(?:e[ns]?|ing)|shred(?:ded|ding|s)?|clear(?:ed|ing|s)?|"
    r"delet(?:e[ds]?|ing)|remov(?:e[ds]?|ing))\b",
    re.IGNORECASE,
)
_NON_EXECUTION = re.compile(
    r"\b(?:attempt\w*|would|will|simulat\w*|dry[ -]run|queued|requested|"
    r"plan\w*|preview\w*|pending|skip\w*|fail\w*|errors?|unable|cannot|not|no such file)\b",
    re.IGNORECASE,
)
_LOG_TIME = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d)\.\d+\s+\d+\s+\d+\s+[VDIWEF]\s")


@dataclass(frozen=True)
class WipingMatch:
    report_id: str
    log_id: str
    paths: tuple[str, ...]


def _operation_reports(raw: dict):
    for records in raw.get("decoded_json", {}).values():
        for record in records:
            if not isinstance(record, dict) or record.get("success") is not True:
                continue
            start = _norm_time(record.get("startTime", record.get("start_time", "")))
            end = _norm_time(record.get("endTime", record.get("end_time", "")))
            if not start or not end or start > end:
                continue
            method_labels = (value.replace("_", " ") for _, value in _walk(record.get("method"))
                             if isinstance(value, str))
            if not any(_WIPE_METHOD.search(label) and not _NON_EXECUTION.search(label)
                       for label in method_labels):
                continue
            targets = set()
            for items in record.values():
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, dict) and item.get("success", item.get("ok")) is True:
                        target = item.get("path") or item.get("name") or item.get("filename")
                        if isinstance(target, str) and target.strip():
                            targets.add(target.strip())
            if targets:
                yield start, end, targets


def _operation_log(raw: dict):
    for match in raw.get("matches", []):
        line = match["text"].strip()
        time = _LOG_TIME.match(line)
        _, message = _split_tag(line)
        if not time or not _FILE_ACTION.match(message):
            continue
        path = _TEMPLATE_PATH_RE.search(message) or _PATH_RE.search(message)
        if path and not _NON_EXECUTION.search(message[:path.start()] + " " + message[path.end():]):
            yield time.group(1), path.group().rstrip("/")


def find_wiping_support(audit, evidence_ids: list[str]) -> list[WipingMatch]:
    """Match successful wipe-report targets with timed file actions in cited log lines."""
    reports = []
    logs = []
    for eid in dict.fromkeys(evidence_ids):
        record = audit.get(eid)
        raw = record["raw"]
        if not isinstance(raw, dict) or raw.get("status") != "ok":
            continue
        if record["tool"] == "read_sharedprefs":
            reports.append((eid, list(_operation_reports(raw))))
        elif record["tool"] == "read_logcat":
            logs.append((eid, list(_operation_log(raw))))

    matches = []
    for report_id, operations in reports:
        linked_paths: dict[str, set[str]] = defaultdict(set)
        for start, end, targets in operations:
            for target in targets:
                candidates = {(log_id, path) for log_id, events in logs for timestamp, path in events
                              if start <= timestamp <= end and
                              (target == path or target == path.rsplit("/", 1)[-1])}
                # A report that stores only a basename cannot distinguish two
                # different files with that name in the same time window.
                if len({path for _, path in candidates}) == 1:
                    for log_id, path in candidates:
                        linked_paths[log_id].add(path)
        for log_id, paths in sorted(linked_paths.items()):
            matches.append(WipingMatch(report_id, log_id, tuple(sorted(paths))))
    return matches
