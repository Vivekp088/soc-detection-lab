"""Read-only investigation report with evidence linkage and integrity checks."""
import argparse
from contextlib import closing
import hashlib
import html
import json
from pathlib import Path
import sqlite3

def report(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Database integrity check failed")
        def query(sql,params=()):
            return [dict(r) for r in db.execute(sql,params)]
        alerts=query("SELECT * FROM alert ORDER BY utc_time,alert_id")
        for a in alerts:
            a["evidence"]=query("SELECT e.* FROM evidence e JOIN alert_evidence x ON e.event_id=x.event_id WHERE x.alert_id=? ORDER BY e.utc_time,e.event_id",(a["alert_id"],))
        return {"schema":1,"provenance":query("SELECT * FROM provenance")[0],
          "events":query("SELECT source,kind,COUNT(*) AS count FROM evidence GROUP BY source,kind ORDER BY source,kind"),
          "alerts":alerts,"quality":query("SELECT * FROM quality ORDER BY event_id"),
          "scope":"Review signals only; not confirmed incidents. Source hash is not a signature."}

def render(r):
    def esc(x): return html.escape(str(x))
    cards=[]
    for a in r["alerts"]:
        timeline="".join("<li>"+esc(e["utc_time"])+" · "+esc(e["event_id"])+" · "+esc(e["kind"])+"</li>" for e in a["evidence"])
        cards.append("<section><h2>"+esc(a["rule"])+" / "+esc(a["host"])+"</h2><p>"+esc(a["reason"])+"</p><ol>"+timeline+"</ol><p>Next: verify authorized activity, collection scope and independent evidence.</p></section>")
    issues="".join("<li>"+esc(x["event_id"])+" · "+esc(x["reason"])+"</li>" for x in r["quality"])
    source="".join("<li>"+esc(x["source"])+" / "+esc(x["kind"])+" : "+esc(x["count"])+"</li>" for x in r["events"])
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline'"><title>SOC evidence review</title><style>body{background:#101a2b;color:#e8eef7;font:16px/1.6 system-ui;margin:0}main{max-width:900px;margin:auto;padding:24px}header,section{background:#1b2a40;padding:20px;border:1px solid #3c5067;border-radius:12px;margin:16px 0}h1{font-size:clamp(2rem,5vw,3.4rem);line-height:1.1}h2{color:#83ddd2}code{overflow-wrap:anywhere}small{color:#b5c8dc}@media print{body{background:white;color:black}header,section{background:white;border-color:#999}h2{color:black}small{color:black}}</style></head><body><main><header><small>VIVEK PATEL / SOC ENGINEERING</small><h1>Investigation evidence</h1><p>"""+esc(r["scope"])+"</p><p>Provenance: "+esc(r["provenance"]["source_kind"])+"</p><code>"+esc(r["provenance"]["source_sha256"])+"</code></header><section><h2>Collection overview</h2><ul>"+source+"</ul></section>"+"".join(cards)+"<section><h2>Data quality</h2><ul>"+issues+"</ul></section></main></body></html>"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("database")
    p.add_argument("--output",default="soc-report")
    a=p.parse_args()
    r=report(a.database)
    target=Path(a.output)
    target.mkdir(parents=True,exist_ok=False)
    for name,data in (("report.json",json.dumps(r,indent=2)),("report.html",render(r))):
        (target/name).write_text(data,encoding="utf-8")
    print(f"Created {target}; {len(r['alerts'])} review signals, {len(r['quality'])} quality findings")

if __name__=="__main__": main()
