"""Offline security evidence pipeline. Never executes telemetry or contacts devices."""
import argparse
import hashlib
import json
import re
import sqlite3
from collections import Counter, defaultdict, deque
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from validate import classify

ROOT = Path(__file__).resolve().parent
FIELDS = {"id","time","source","host","account","kind","image","argument_kind"}
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,80}\Z")
IMAGE = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
MAX_BYTES = 2 * 1024 * 1024
MAX_EVENTS = 10000

def timestamp(s):
    if not isinstance(s,str) or len(s)>40:
        raise ValueError("Invalid timestamp")
    dt=datetime.fromisoformat(s.replace("Z","+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Explicit timezone required")
    return dt.astimezone(timezone.utc)

def normalize(r):
    if not isinstance(r,dict) or set(r)!=FIELDS:
        raise ValueError("Expected exactly the documented normalized fields")
    for field in ("id","host","account"):
        v=r[field]
        if field=="account" and v is None:
            continue
        if not isinstance(v,str) or not TOKEN.fullmatch(v):
            raise ValueError("Invalid pseudonymous token")
    if r["source"] not in ("windows","linux","sysmon"):
        raise ValueError("Unsupported source")
    if r["kind"] not in ("auth_failure","auth_success","process"):
        raise ValueError("Unsupported kind")
    if (r["source"]=="sysmon") != (r["kind"]=="process"):
        raise ValueError("Source and event kind disagree")
    if r["image"] is not None and (not isinstance(r["image"],str) or not IMAGE.fullmatch(r["image"])):
        raise ValueError("Executable basename required")
    if r["argument_kind"] not in (None,"encoded","plain","other"):
        raise ValueError("Unsupported argument category")
    if r["kind"]!="process" and (r["image"] is not None or r["argument_kind"] is not None):
        raise ValueError("Authentication events cannot carry process metadata")
    if r["kind"]=="process" and r["account"] is not None:
        raise ValueError("Process account is outside the public contract")
    return {**r,"time":timestamp(r["time"]).isoformat(timespec="microseconds").replace("+00:00","Z")}

def read_evidence(path):
    with Path(path).open("rb") as f:
        raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise ValueError("Evidence exceeds size limit")
    rows={}
    duplicates=0
    for n,line in enumerate(raw.decode("utf-8-sig").splitlines(),1):
        if not line.strip(): continue
        try:
            r=normalize(json.loads(line))
        except (ValueError,TypeError,RecursionError) as exc:
            raise ValueError(f"Invalid normalized event at line {n}") from exc
        if r["id"] in rows:
            if r!=rows[r["id"]]:
                raise ValueError(f"Conflicting event ID at line {n}")
            duplicates+=1
        else:
            rows[r["id"]]=r
        if len(rows)>MAX_EVENTS:
            raise ValueError("Too many events")
    if not rows:
        raise ValueError("No evidence")
    return sorted(rows.values(),key=lambda r:(r["time"],r["id"])),duplicates,hashlib.sha256(raw).hexdigest()

def detect(rows):
    """Review signals, not verdicts. Group authentication by source, host and account."""
    alerts=[]
    quality=[]
    failures=defaultdict(deque)
    # Only a bounded recent history is kept per entity; one review per success.
    for r in rows:
        if r["kind"]=="process":
            result=classify({"event":1,"image":r["image"],"argument_kind":r["argument_kind"]})
            if result=="review":
                alerts.append({"rule":"SOC-PROC-001","host":r["host"],"time":r["time"],
                               "evidence":[r["id"]],"reason":"Process category requires review"})
            elif result=="unknown":
                quality.append({"id":r["id"],"reason":"Incomplete process metadata"})
            continue
        if r["account"] is None:
            quality.append({"id":r["id"],"reason":"Missing account correlation key"})
            continue
        key=(r["source"],r["host"],r["account"])
        q=failures[key]
        now=timestamp(r["time"])
        while q and now-timestamp(q[0]["time"])>timedelta(minutes=5):
            q.popleft()
        if r["kind"]=="auth_failure":
            q.append(r)
        else:
            earlier=[x for x in q if x["time"] < r["time"]]
            if len(earlier)>=3:
                alerts.append({"rule":"SOC-AUTH-001","host":r["host"],"time":r["time"],
                               "evidence":[x["id"] for x in earlier]+[r["id"]],
                               "reason":"Repeated failures followed by success; verify context"})
            q.clear()
    return alerts,quality

SCHEMA = """
CREATE TABLE evidence(event_id TEXT PRIMARY KEY,utc_time TEXT NOT NULL,source TEXT NOT NULL,
 host TEXT NOT NULL,account TEXT,kind TEXT NOT NULL,image TEXT,argument_kind TEXT);
CREATE INDEX ix_evidence_entity_time ON evidence(host,account,utc_time);
CREATE TABLE alert(alert_id INTEGER PRIMARY KEY,rule TEXT NOT NULL,host TEXT NOT NULL,
 utc_time TEXT NOT NULL,reason TEXT NOT NULL);
CREATE TABLE alert_evidence(alert_id INTEGER REFERENCES alert(alert_id),
 event_id TEXT REFERENCES evidence(event_id),PRIMARY KEY(alert_id,event_id));
CREATE TABLE quality(event_id TEXT PRIMARY KEY REFERENCES evidence(event_id),reason TEXT NOT NULL);
CREATE TABLE provenance(source_sha256 TEXT NOT NULL,source_kind TEXT NOT NULL,duplicates INTEGER NOT NULL);
"""
def build(source,destination,source_kind="synthetic"):
    if source_kind not in ("synthetic","authorized-sanitized","public-sanitized"):
        raise ValueError("Select documented provenance category")
    rows,duplicates,digest=read_evidence(source)
    alerts,quality=detect(rows)
    dest=Path(destination)
    with dest.open("xb"): pass
    try:
        with closing(sqlite3.connect(dest)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.executescript(SCHEMA)
            with db:
                db.executemany("INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?)",
                    [tuple(r[k] for k in ("id","time","source","host","account","kind","image","argument_kind")) for r in rows])
                for i,a in enumerate(alerts,1):
                    db.execute("INSERT INTO alert VALUES (?,?,?,?,?)",(i,a["rule"],a["host"],a["time"],a["reason"]))
                    db.executemany("INSERT INTO alert_evidence VALUES (?,?)",[(i,e) for e in a["evidence"]])
                db.executemany("INSERT INTO quality VALUES (?,?)",[(x["id"],x["reason"]) for x in quality])
                db.execute("INSERT INTO provenance VALUES (?,?,?)",(digest,source_kind,duplicates))
            if db.execute("PRAGMA integrity_check").fetchone()!=("ok",) or db.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("Database integrity check failed")
    except Exception:
        dest.unlink()
        raise
    return {"events":len(rows),"duplicates":duplicates,"alerts":len(alerts),"quality":len(quality),"source_sha256":digest,"source_kind":source_kind}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",default=str(ROOT/"datasets/training.jsonl"))
    p.add_argument("--database",default="soc.sqlite")
    p.add_argument("--source-kind",choices=["synthetic","authorized-sanitized","public-sanitized"],default="synthetic")
    a=p.parse_args()
    print(json.dumps(build(a.input,a.database,a.source_kind),indent=2))

if __name__=="__main__": main()
