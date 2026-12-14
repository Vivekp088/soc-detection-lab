"""Offline validation of normalized synthetic process events. Never executes event data."""
from pathlib import Path
from collections import Counter
import json

ROOT = Path(__file__).resolve().parent


def classify(row):
    if not isinstance(row.get("event"), int):
        return "unknown"
    if row["event"] != 1:
        return "clear"
    image = row.get("image")
    if not isinstance(image, str) or not image.strip():
        return "unknown"
    if image.strip().casefold() not in {"powershell.exe", "pwsh.exe"}:
        return "clear"
    return {"encoded": "review", "plain": "clear"}.get(row.get("argument_kind"), "unknown")


def run(rows, rule=classify):
    results = {}
    for row in rows:
        key = row["id"]
        if key in results:
            raise ValueError("Duplicate fixture ID")
        results[key] = dict(expected=row["expected"], actual=rule(row))
    if not results:
        raise ValueError("No fixtures supplied")
    return dict(cases=results, counts=dict(Counter(x["actual"] for x in results.values())),
                mismatches=[k for k,v in results.items() if v["actual"] != v["expected"]])


def fixtures():
    return [json.loads(line) for line in (ROOT / "events.jsonl").read_text().splitlines()]


if __name__ == "__main__":
    report = run(fixtures())
    print(json.dumps(report, indent=2))
    raise SystemExit(bool(report["mismatches"]))
