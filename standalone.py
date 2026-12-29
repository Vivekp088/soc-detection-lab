"""Build an independent static SOC site without changing the portfolio mirror."""
from pathlib import Path
import shutil
import sys


def build(destination):
    root = Path(__file__).resolve().parent / "site"
    destination = Path(destination).resolve()
    if destination == root or root in destination.parents:
        raise ValueError("Choose a new directory outside site/")
    if destination.exists():
        raise FileExistsError("Choose an unused directory")
    shutil.copytree(root, destination, ignore=shutil.ignore_patterns("*.tsx"))
    (destination / "index.html").rename(destination / "lessons.html")
    for page in destination.glob("*.html"):
        html = page.read_text(encoding="utf-8").replace('href="index.html"', 'href="lessons.html"')
        html = html.replace('href="index.html?sample=', 'href="workspace.html?sample=')
        html = html.replace("All examples are fictional. ", "")
        if page.name != "operations.html":
            html = html.replace("</header>", '<a href="operations.html">Incident queue</a></header>', 1)
        page.write_text(html, encoding="utf-8")
    shutil.copyfile(destination / "operations.html", destination / "index.html")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "soc-public")
