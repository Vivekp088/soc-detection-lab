"""Local, offline SOC review workbench for normalized synthetic events."""
import argparse
import json
import re
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from validate import classify

ROOT = Path(__file__).resolve().parent
MAX_BYTES = 256 * 1024
MAX_ROWS = 1000
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
LABELS = {"review", "clear", "unknown"}
FIELDS = {"id", "event", "image", "argument_kind", "expected"}

def parse_events(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Input must be text under 256 KiB")
    rows, seen = [], set()
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        if len(rows) >= MAX_ROWS:
            raise ValueError("At most 1000 events")
        try:
            row = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"Line {number}: invalid JSON") from exc
        if not isinstance(row, dict) or set(row) - FIELDS:
            raise ValueError(f"Line {number}: unsupported fields or record")
        key = row.get("id")
        if not isinstance(key, str) or not ID.fullmatch(key) or key in seen:
            raise ValueError(f"Line {number}: missing, invalid or duplicate ID")
        event = row.get("event")
        if event is not None and (type(event) is not int or not 0 <= event <= 65535):
            raise ValueError(f"Line {number}: event must be an integer or null")
        for field in ("image", "argument_kind"):
            value = row.get(field)
            if value is not None and (not isinstance(value, str) or len(value) > 120):
                raise ValueError(f"Line {number}: invalid {field}")
        image = row.get("image")
        if image and any(c in image for c in "/\\:"):
            raise ValueError(f"Line {number}: use executable basename only")
        expected = row.get("expected")
        if expected is not None and (not isinstance(expected, str) or expected not in LABELS):
            raise ValueError(f"Line {number}: invalid expected label")
        seen.add(key)
        rows.append(row)
    if not rows:
        raise ValueError("Supply at least one event")
    return rows

def reason(row):
    if row.get("event") is None:
        return "Missing event type"
    if row["event"] != 1:
        return "Outside process creation scope"
    image = row.get("image")
    if not image or not image.strip():
        return "Missing executable basename"
    if image.strip().casefold() not in {"powershell.exe", "pwsh.exe"}:
        return "Outside monitored executable scope"
    return {"encoded": "Review argument category", "plain": "Known plain category"}.get(
        row.get("argument_kind"), "Missing or unsupported argument category")

def analyze(raw):
    rows = parse_events(raw)
    cases = []
    for row in rows:
        actual = classify(row)
        cases.append({**row, "actual": actual, "reason": reason(row),
                      "baseline": "review" if row.get("argument_kind") == "encoded" else "clear"})
    labeled = [x for x in cases if x.get("expected") is not None]
    return {"schema": 1, "cases": cases,
            "counts": {key: sum(x["actual"] == key for x in cases) for key in sorted(LABELS)},
            "validation": {"labeled": len(labeled),
                "matches": sum(x["actual"] == x["expected"] for x in labeled),
                "baseline_matches": sum(x["baseline"] == x["expected"] for x in labeled)}}

class Handler(BaseHTTPRequestHandler):
    def send_bytes(self, status, data, mime):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, status, obj):
        self.send_bytes(status, json.dumps(obj).encode(), "application/json; charset=utf-8")

    def allowed_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def do_GET(self):
        if not self.allowed_host():
            return self.send_json(403, {"error": "Local host required"})
        path = urlsplit(self.path).path
        assets = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                  "/style.css": ("style.css", "text/css")}
        if path == "/api/sample":
            return self.send_json(200, analyze((ROOT / "events.jsonl").read_text(encoding="utf-8")))
        if path in assets:
            name, mime = assets[path]
            return self.send_bytes(200, (ROOT / "web" / name).read_bytes(), mime + "; charset=utf-8")
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not self.allowed_host():
            return self.send_json(403, {"error": "Local host required"})
        if self.path != "/api/analyze":
            return self.send_json(404, {"error": "Not found"})
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + self.headers["Host"]:
            return self.send_json(403, {"error": "Cross-origin request refused"})
        if self.headers.get_content_type() != "application/json":
            return self.send_json(415, {"error": "JSON required"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if not 0 < size <= MAX_BYTES * 6 + 32:
            return self.send_json(413, {"error": "Request too large or empty"})
        try:
            self.connection.settimeout(5)
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict) or set(body) != {"jsonl"}:
                raise ValueError("Expected a JSON object with jsonl text")
            result = analyze(body["jsonl"])
        except (ValueError, UnicodeError, RecursionError, TimeoutError) as exc:
            return self.send_json(400, {"error": str(exc)[:200]})
        self.send_json(200, result)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"SOC Workbench: http://127.0.0.1:{server.server_port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
