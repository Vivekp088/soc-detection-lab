import unittest
import json
from validate import ROOT, classify, run, fixtures


class Lab(unittest.TestCase):
    def test_contract(self):
        report = run(fixtures())
        self.assertEqual(report["mismatches"], [])
        self.assertEqual(report["counts"], {"review":2, "clear":3, "unknown":3})
        self.assertEqual(report, json.loads((ROOT / "results.json").read_text()))

    def test_bad_inputs(self):
        self.assertEqual(classify({}), "unknown")
        with self.assertRaises(ValueError):
            run([])
        with self.assertRaises(ValueError):
            run(fixtures()*2)

    def test_baseline(self):
        # Deliberately incomplete comparator for measuring false positives.
        simple = run(fixtures(), lambda r: "review" if r["argument_kind"] == "encoded" else "clear")
        self.assertEqual(simple["mismatches"], ["A04","A05","A06","A07","A08"])
