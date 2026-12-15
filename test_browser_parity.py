"""Verify actual Python pipeline against every public browser scenario."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from pipeline import ROOT,read_evidence,detect

@unittest.skipUnless(shutil.which("node"),"Node is required")
class BrowserParity(unittest.TestCase):
    def test_all_scenarios(self):
        js="const s=require('./site/engine.js'); console.log(JSON.stringify(s.scenarios.map(name=>{try{return {name,input:s.input(name),result:s.analyze(name)}}catch(e){return {name,input:s.input(name),error:e.message}}})))"
        cases=json.loads(subprocess.check_output(["node","-e",js],cwd=ROOT,text=True))
        self.assertEqual(len(cases),6)
        original=[json.loads(x) for x in (ROOT/"datasets/training.jsonl").read_text().splitlines()]
        self.assertEqual(cases[0]["input"],original)
        with tempfile.TemporaryDirectory() as d:
            for c in cases:
                with self.subTest(scenario=c["name"]):
                    p=Path(d)/"input.jsonl"
                    p.write_text("\n".join(json.dumps(r) for r in c["input"]),encoding="utf-8")
                    if "error" in c:
                        with self.assertRaisesRegex(ValueError,"Conflicting"):read_evidence(p)
                    else:
                        rows,n,_=read_evidence(p);a,q=detect(rows)
                        for x in a:x["time"]=x["time"].replace(".000000Z","Z")
                        self.assertEqual(n,c["result"]["duplicates"])
                        self.assertEqual(len(rows),len(c["result"]["rows"]))
                        self.assertEqual(a,c["result"]["alerts"])
                        self.assertEqual(q,c["result"]["quality"])
