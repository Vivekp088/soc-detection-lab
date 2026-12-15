import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from pipeline import ROOT,build,read_evidence,detect,normalize
from investigate import report,render

class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name)
        self.source=ROOT/"datasets/training.jsonl"
    def write(self,rows):
        p=self.dir/"input.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in rows),encoding="utf-8")
        return p
    def test_reference(self):
        db=self.dir/"soc.sqlite"
        result=build(self.source,db)
        self.assertEqual((result["events"],result["alerts"],result["quality"]),(13,2,2))
        r=report(db)
        self.assertEqual({a["rule"] for a in r["alerts"]},{"SOC-AUTH-001","SOC-PROC-001"})
        self.assertEqual(len(r["alerts"][0]["evidence"]),4)
        self.assertIn("Investigation evidence",render(r))
        with self.assertRaises(FileExistsError): build(self.source,db)
    def test_duplicates_and_order(self):
        rows,_,_=read_evidence(self.source)
        p=self.write(list(reversed(rows))+[rows[0]])
        actual,n,_=read_evidence(p)
        self.assertEqual(n,1)
        self.assertEqual(actual,rows)
        self.assertEqual(detect(actual),detect(rows))
    def test_conflicting_id(self):
        rows,_,_=read_evidence(self.source)
        p=self.write(rows+[dict(rows[0],host="different")])
        with self.assertRaisesRegex(ValueError,"Conflicting"):
            read_evidence(p)
    def test_invalid_fields(self):
        rows,_,_=read_evidence(self.source)
        for changes in ({"time":"2026-01-01T00:00:00"},{"host":"real host"},{"source":"other"},{"extra":"secret"}):
            with self.subTest(changes=changes),self.assertRaises(ValueError): normalize(dict(rows[0],**changes))
    def test_host_isolation_and_window(self):
        rows,_,_=read_evidence(self.source)
        a,_=detect(rows)
        self.assertEqual(sum(x["rule"]=="SOC-AUTH-001" for x in a),1)
        shifted=[dict(x,host="host-z") if x["id"]=="W02" else x for x in rows]
        a,_=detect(shifted)
        self.assertFalse(any(x["rule"]=="SOC-AUTH-001" for x in a))
    def test_sql_and_escaping(self):
        db=self.dir/"soc.sqlite";build(self.source,db)
        with closing(sqlite3.connect(db)) as conn:
            for statement in (ROOT/"sql/investigation.sql").read_text().split(";"):
                if statement.strip(): conn.execute(statement).fetchall()
        r=report(db);r["alerts"][0]["reason"]="<script>bad</script>"
        self.assertNotIn("<script>",render(r))
        self.assertIn("&lt;script&gt;",render(r))
