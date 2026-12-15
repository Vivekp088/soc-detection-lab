"""Deterministic offline benchmark of actual normalization, detection and SQLite build."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import platform
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import tracemalloc

from pipeline import build, MAX_BYTES, MAX_EVENTS


def generate(groups):
    if not 1 <= groups <= MAX_EVENTS // 4:
        raise ValueError("Groups outside supported bound")
    anchor = datetime(2026, 1, 1, tzinfo=timezone.utc)
    expected = 0
    rows = []
    for group in range(groups):
        # Four independent case types: triggering pattern, short failure sequence
        # on a separate account, outside-window sequence, missing correlation key.
        case = group % 4
        if case == 0:
            expected += 1
        for i in range(4):
            seconds = i * (180 if case == 2 else 60)
            rows.append(dict(id=f"e{group}-{i}", time=(anchor+timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                source="windows", host=f"h{group}", account=None if case==3 and i==1 else ("other" if case==1 and i==1 else "a"),
                kind="auth_success" if i==3 else "auth_failure", image=None, argument_kind=None))
    return rows, expected, sum(group % 4 == 3 for group in range(groups))


def measure(groups):
    rows, expected, quality = generate(groups)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src, db = root/"events.jsonl", root/"soc.sqlite"
        data = "".join(json.dumps(row,separators=(",",":"))+"\n" for row in reversed(rows)).encode("ascii")
        if len(data)>MAX_BYTES:
            raise ValueError("Generated data exceeds ingestion limit")
        src.write_bytes(data)
        tracemalloc.start()
        start = time.perf_counter()
        try:
            result = build(src, db)
            seconds = time.perf_counter()-start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        if (result["events"], result["alerts"], result["quality"], result["duplicates"]) != (len(rows), expected, quality, 0):
            raise AssertionError("Benchmark correctness failed")
        with sqlite3.connect(db) as conn:
            links = conn.execute("SELECT count(*) FROM alert_evidence").fetchone()[0]
        conn.close()
        if links != expected*4:
            raise AssertionError("Unexpected evidence linkage")
        return dict(events=len(rows), input_bytes=len(data), alerts=expected, quality=quality, evidence_links=links,
                    seconds=seconds, python_peak_bytes=peak, database_bytes=db.stat().st_size, source_sha256=result["source_sha256"])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--groups", type=int, nargs="+", default=[25,250,2000])
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    report=dict(provenance="synthetic",python=sys.version,platform=platform.platform(),sqlite=sqlite3.sqlite_version,
                measurement="Wall time for build() with tracemalloc enabled; peak traced Python allocations, not RSS. Input generation excluded. Single run per scale.",
                results=[measure(g) for g in args.groups])
    data=json.dumps(report,indent=2)+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            f.write(data)
    print(data,end="")


if __name__=="__main__":
    main()
