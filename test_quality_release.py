import json,subprocess,shutil,unittest,tempfile
from pathlib import Path
from pipeline import ROOT,read_evidence,detect
class TimestampOrdering(unittest.TestCase):
    def test_equal_timestamp_not_proof_of_sequence(self):
        records=[json.loads(x) for x in (ROOT/"datasets/training.jsonl").read_text().splitlines()]
        rows=[x for x in records if x["id"] in ("W01","W02","W03","W04")]
        for r in rows:r["time"]="2026-01-12T10:00:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"equal.jsonl";p.write_text("\n".join(map(json.dumps,rows)),encoding="utf-8")
            self.assertEqual(detect(read_evidence(p)[0])[0],[])
        if shutil.which("node"):
            script="const s=require('./site/engine.js');const r=s.importJSONL(require('fs').readFileSync(0,'utf8'));console.log(r.alerts.length)"
            self.assertEqual(subprocess.check_output(["node","-e",script],input="\n".join(map(json.dumps,rows)),cwd=ROOT,encoding="utf-8").strip(),"0")
