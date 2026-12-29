"""Build an independent static SOC site without changing the portfolio mirror."""
from pathlib import Path
import re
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
    tools = shell[shell.index('<header class="top">'):shell.index('</header>') + 9]
    tools = tools.replace('href="#', 'href="operations.html#')
    tools = tools.replace('href="operations.html#overview"', 'href="operations.html"', 1)
    groups = re.findall(r'<div><strong>(Engineering|Practice)</strong>(.*?)</div>', menu, re.S)
    for page in destination.glob("*.html"):
        html = page.read_text(encoding="utf-8").replace('href="index.html"', 'href="lessons.html"')
        html = html.replace('href="index.html?sample=', 'href="workspace.html?sample=')
        html = html.replace("All examples are fictional. ", "")
        if page.name != "operations.html":
            html = html.replace("</head>", '<link rel="stylesheet" href="launcher.css">'
                                '<script defer src="launcher.js"></script></head>', 1)
            # Keep the same primary routes, then show related tools and current location.
            group, links = next((name, links) for name, links in groups if f'href="{page.name}"' in links)
            links = links.replace(f'href="{page.name}"', f'aria-current="page" href="{page.name}"')
            local = f'<nav class="siblings" aria-label="{group}"><strong>{group}</strong>{links}</nav>'
            if page.name == "lessons.html":
                html = re.sub(r'<nav class="tracks".*?</nav>', "", html, flags=re.S)
                local = local.replace("</nav>", '<a href="shift.html#bench">Engineer track</a></nav>')
            if page.name == "desk.html":
                local = local.replace("</nav>", '<a href="operations.html#email">Email triage</a></nav>')
            tag = "nav" if page.name == "case.html" else "header"
            start = html.index("<" + tag)
            end = html.index("</" + tag + ">", start) + len(tag) + 3
            html = html[:start] + tools + menu + local + html[end:]
            html = html.replace("<body", '<body data-tool="' + page.stem + '"', 1)
        page.write_text(html, encoding="utf-8")
    shutil.copyfile(destination / "operations.html", destination / "index.html")


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "soc-public")
