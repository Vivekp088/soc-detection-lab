import tempfile
import unittest
from pathlib import Path

from standalone import build


class StandaloneTests(unittest.TestCase):
    def test_navigation_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "public"
            build(root)
            self.assertEqual((root / "index.html").read_bytes(), (root / "operations.html").read_bytes())
            self.assertIn('href="lessons.html"', (root / "index.html").read_text(encoding="utf-8"))
            self.assertIn('href="operations.html"', (root / "lessons.html").read_text(encoding="utf-8"))
            for page in root.glob("*.html"):
                html = page.read_text(encoding="utf-8")
                self.assertEqual(html.count('id="labMenu"'), 1)
                self.assertEqual(html.count('id="launcher"'), 1)
                self.assertIn('href="lessons.html"', html)
                self.assertIn('src="launcher.js"', html)
                self.assertEqual(html.count('id="dock"'), 1)
                self.assertEqual(html.count('id="labSearch"'), 1)
                if page.name not in ("index.html", "operations.html"):
                    self.assertIn('aria-current="page" href="' + page.name + '"', html)
                    self.assertIn('href="operations.html#email"', html)
                    self.assertIn('href="operations.html#reportsView"', html)
                    self.assertEqual(html.count('<header'), 1)
            datasets = (root / "datasets.html").read_text(encoding="utf-8")
            for sample in ("starter", "practice", "large"):
                self.assertIn('href="workspace.html?sample=' + sample + '"', datasets)
            self.assertFalse(list(root.rglob("*.py")))
            with self.assertRaises(FileExistsError):
                build(root)
