"""Reproduce the published sanitized Loghub research excerpt; never execute logs."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "datasets/loghub-openssh.provenance.json"
PATTERN = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) sshd\[\d+\]: (Failed password|Accepted password|Accepted publickey) for (?:invalid user )?(\S+) from \S+ port \d+ ssh2(?:.*)$")


def convert(raw):
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if hashlib.sha256(raw).hexdigest() != manifest["source_sha256"]:
        raise ValueError("Source SHA-256 mismatch")
    blob = b"blob " + str(len(raw)).encode() + b"\0" + raw
    if hashlib.sha1(blob).hexdigest() != manifest["source_git_blob"]:
        raise ValueError("Source Git blob mismatch")
    hosts, accounts, rows = {}, {}, []
    first, previous = None, -1
    anchor = datetime(2000, 1, 1, tzinfo=timezone.utc)
    lines = [line for line in raw.decode("latin-1").splitlines() if line]
    for number, line in enumerate(lines, 1):
        match = PATTERN.fullmatch(line)
        if not match:
            continue
        month, day, clock, host, action, account = match.groups()
        if (month, day) != ("Dec", "10"):
            raise ValueError("Unexpected source date")
        h, m, s = map(int, clock.split(":"))
        t = h * 3600 + m * 60 + s
        if t < previous:
            raise ValueError("Nonmonotonic source clock")
        previous = t
        if first is None:
            first = t
        host_alias = hosts.setdefault(host, f"host-{len(hosts)+1}")
        account_alias = accounts.setdefault((host, account), f"account-{len(accounts)+1}")
        rows.append(dict(id=f"ssh-{number}", time=(anchor+timedelta(seconds=t-first)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         source="linux", host=host_alias, account=account_alias,
                         kind="auth_failure" if action == "Failed password" else "auth_success",
                         image=None, argument_kind=None))
    result = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows).encode("ascii")
    if len(lines) != manifest["source_lines"] or len(rows) != manifest["retained"] or hashlib.sha256(result).hexdigest() != manifest["normalized_sha256"]:
        raise ValueError("Transformed evidence differs from manifest")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.source.open("rb") as f:
        raw = f.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:
        raise ValueError("Source exceeds bound")
    data = convert(raw)
    with args.output.open("xb") as f:
        f.write(data)
    print(f"Reproduced {len(data.splitlines())} sanitized records; SHA-256 verified")


if __name__ == "__main__":
    main()
