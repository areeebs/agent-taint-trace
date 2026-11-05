from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def analyze(events: list[dict[str, Any]]) -> dict[str, Any]:
    ids: dict[str, dict[str, Any]] = {}
    findings: list[dict[str, str]] = []
    for index, event in enumerate(events):
        if not isinstance(event, dict) or not isinstance(event.get("id"), str):
            findings.append({"severity": "error", "code": "invalid_event", "subject": str(index)})
            continue
        if event["id"] in ids:
            findings.append({"severity": "error", "code": "duplicate_event_id", "subject": event["id"]})
        ids[event["id"]] = event
    tainted: set[str] = {
        event_id for event_id, event in ids.items()
        if event.get("kind") == "source" and event.get("trust") == "untrusted"
    }
    changed = True
    while changed:
        changed = False
        for event_id, event in ids.items():
            parents = event.get("parents", [])
            if not isinstance(parents, list):
                findings.append({"severity": "error", "code": "invalid_parent_list", "subject": event_id})
                continue
            for parent in parents:
                if parent not in ids:
                    findings.append({"severity": "medium", "code": "missing_parent", "subject": f"{event_id}:{parent}"})
                elif parent in tainted and event_id not in tainted:
                    tainted.add(event_id)
                    changed = True
    for event_id, event in ids.items():
        if event.get("kind") != "tool_call":
            continue
        if event.get("side_effect") is True and event_id in tainted and not event.get("approval_id"):
            findings.append({"severity": "high", "code": "tainted_data_to_side_effect_without_approval", "subject": event_id})
        if event.get("tool_allowed") is False:
            findings.append({"severity": "high", "code": "tool_not_in_allowlist", "subject": event_id})
    return {"events": len(ids), "tainted_events": sorted(tainted), "findings": findings,
            "pass": not any(x["severity"] in {"high", "error"} for x in findings)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a local JSON trace export for tainted flows.")
    parser.add_argument("trace", type=Path)
    args = parser.parse_args()
    try:
        events = [json.loads(line) for line in args.trace.read_text(encoding="utf-8").splitlines() if line.strip()]
        report = analyze(events)
        print(json.dumps(report, indent=2))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 2
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
