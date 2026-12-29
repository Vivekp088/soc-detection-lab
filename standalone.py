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
    shell = (destination / "operations.html").read_text(encoding="utf-8")
    menu = shell[shell.index('<dialog id="launcher"'):shell.index("</dialog>") + 9]
    menu = menu.replace('href="#', 'href="operations.html#').replace('href="index.html"', 'href="lessons.html"')
    tools = ('<div id="socBar"><a href="operations.html">← Dashboard</a>'
             '<button id="labMenu" data-icon="grid" aria-haspopup="dialog">All tools</button></div>')
    for page in destination.glob("*.html"):
        html = page.read_text(encoding="utf-8").replace('href="index.html"', 'href="lessons.html"')
        html = html.replace('href="index.html?sample=', 'href="workspace.html?sample=')
        html = html.replace("All examples are fictional. ", "")
        if page.name != "operations.html":
            html = html.replace("</head>", '<link rel="stylesheet" href="launcher.css">'
                                '<script defer src="launcher.js"></script></head>', 1)
            start = html.index(">", html.index("<body")) + 1
            html = html[:start] + tools + menu + html[start:]
        page.write_text(html, encoding="utf-8")
    shutil.copyfile(destination / "operations.html", destination / "index.html")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "soc-public")
