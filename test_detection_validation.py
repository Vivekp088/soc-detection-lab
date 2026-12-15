"""Boundary and benign-context checks, plus public evidence integrity."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from benchmark import generate, measure
from pipeline import ROOT, read_evidence, detect, normalize


class DetectionValidation(unittest.TestCase):
    def test_public_evidence(self):
        source=ROOT/"datasets/loghub-openssh.jsonl"
        manifest=json.loads((ROOT/"datasets/loghub-openssh.provenance.json").read_text())
        rows, duplicates, digest=read_evidence(source)
        self.assertEqual(digest,manifest["normalized_sha256"])
        self.assertEqual((len(rows), duplicates),(518,0))
        self.assertEqual(sum(r["kind"]=="auth_failure" for r in rows),517)
        self.assertEqual(sum(r["kind"]=="auth_success" for r in rows),1)
        for r in rows:
            self.assertRegex(r["host"],r"^host-\d+$")
            self.assertRegex(r["account"],r"^account-\d+$")
            self.assertIsNone(r["image"])
            self.assertIsNone(r["argument_kind"])
        self.assertTrue((ROOT/"datasets/LICENSE.loghub.txt").is_file())

    def test_boundary_and_context(self):
        rows,_,_=generate(1)
        def alerts(changes):
            data=[normalize(dict(r,**changes.get(i,{}))) for i,r in enumerate(rows)]
            return detect(sorted(data,key=lambda r:(r["time"],r["id"])))[0]
        # A benign operator retry has the same observable pattern as a suspicious login.
        # Detection intentionally returns review, not a verdict of compromise.
        self.assertEqual(len(alerts({})),1)
        self.assertEqual(len(alerts({3:{"time":"2026-01-01T00:05:00Z"}})),1)
        self.assertEqual(len(alerts({3:{"time":"2026-01-01T00:05:00.000001Z"}})),0)
        self.assertEqual(len(alerts({1:{"account":"different"}})),0)
        self.assertEqual(len(alerts({1:{"source":"linux"}})),0)
        self.assertEqual(len(alerts({1:{"host":"different"}})),0)
        self.assertEqual(len(alerts({1:{"account":None}})),0)

    def test_benchmark_correctness(self):
        result=measure(8)
        self.assertEqual((result["events"],result["alerts"],result["quality"],result["evidence_links"]),(32,2,2,8))

    @unittest.skipUnless(shutil.which("node"),"Node required")
    def test_public_browser_parity(self):
        path=ROOT/"datasets/loghub-openssh.jsonl"
        rows,_,_=read_evidence(path)
        expected=detect(rows)
        js="const s=require('./site/engine.js');const r=s.importJSONL(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify([r.alerts,r.quality]));"
        actual=json.loads(subprocess.check_output(["node","-e",js],cwd=ROOT,input=path.read_text(encoding="utf-8"),encoding="utf-8"))
        # Browser normalizes to six fractional digits for imported evidence.
        self.assertEqual(actual,[expected[0],expected[1]])
