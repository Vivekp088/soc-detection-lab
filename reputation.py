"""Optional analyst-side lookup. No scanning, file submission or URL visits."""
import datetime
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def classify(value):
    if re.fullmatch("[0-9a-f]{64}", value):
        return "files"
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        parts = value.split(".")
        if (len(value) <= 253 and len(parts) > 1 and
                re.fullmatch("[a-z]{2,63}", parts[-1]) and
                parts[-1] not in {"local", "lan", "test", "invalid", "example",
                                  "localhost", "internal", "home", "arpa", "onion"} and
                all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
                    for p in parts)):
            return "domains"
    else:
        if ip.version == 4 and ip.is_global and not ip.is_multicast and not ip.is_reserved:
            return "ip_addresses"
    raise ValueError("Use only an authorized public domain, public IPv4 or SHA-256.")


def request(url, headers, fields=None):
    data = urllib.parse.urlencode(fields).encode() if fields else None
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.build_opener(NoRedirect).open(req, timeout=10) as response:
        return json.loads(response.read(2_000_000))


def verdict(number):
    if type(number) is not int or number < 0:
        return "unknown"
    return "flagged" if number else "no flags"


def lookup(name, key, value, kind, context):
    if name == "VirusTotal":
        try:
            response = request("https://www.virustotal.com/api/v3/" + kind + "/" + value,
                               {"x-apikey": key})
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return "unknown"
            raise
        record = response["data"]
        if record["id"].lower() != value:
            return "unknown"
        attrs = record["attributes"]
        if kind == "ip_addresses":
            context.update(country=attrs.get("country"), network=attrs.get("as_owner"),
                           asn=attrs.get("asn"))
        stats = attrs["last_analysis_stats"]
        counts = [stats.get(k) for k in ("malicious", "suspicious", "harmless", "undetected")]
        if any(type(n) is not int or n < 0 for n in counts) or not sum(counts):
            return "unknown"
        context.update(detections=sum(counts[:2]), assessed=sum(counts))
        return verdict(sum(counts[:2]))
    if name == "AbuseIPDB":
        result = request("https://api.abuseipdb.com/api/v2/check?ipAddress=" + value +
                         "&maxAgeInDays=90", {"Key": key, "Accept": "application/json"})["data"]
        if result["ipAddress"] != value:
            return "unknown"
        context.update(country=result.get("countryCode"), network=result.get("isp"),
                       reports=result.get("totalReports"), score=result.get("abuseConfidenceScore"))
        if not result["totalReports"]:
            return "unknown"
        return verdict(result["abuseConfidenceScore"])
    resource, field = ("payload", "sha256_hash") if kind == "files" else ("host", "host")
    result = request("https://urlhaus-api.abuse.ch/v1/" + resource + "/",
                     {"Auth-Key": key}, {field: value})
    if result["query_status"] == "no_results":
        return "unknown"
    if result["query_status"] != "ok":
        return "unavailable"
    # A historical association is a review signal, not a current infection.
    return "flagged" if result[field].lower() == value else "unknown"


def collect(value, credentials):
    kind = classify(value)
    rows = []
    for name, key in credentials.items():
        if not key or (name == "AbuseIPDB" and kind != "ip_addresses"):
            continue
        context = {}
        try:
            state = lookup(name, key, value, kind, context)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            state = "unavailable"
        rows.append({"name": name, "status": state, "context": {
            k: v for k, v in context.items()
            if (type(v) is int and v >= 0) or (isinstance(v, str) and len(v) <= 100)}})
    return {"indicator": value, "checked": datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds"), "sources": rows}


def main():
    if not sys.stdin.isatty():
        sys.exit("Run interactively. No lookup sent.")
    print("Public indicator only. It will appear in the report. Never enter keys or URLs.",
          file=sys.stderr)
    value = input("Public host, IPv4 or SHA-256: ").strip().lower()
    try:
        kind = classify(value)
    except ValueError as error:
        sys.exit(str(error))
    keys = {"VirusTotal": os.getenv("VT_API_KEY"), "URLhaus": os.getenv("URLHAUS_AUTH_KEY")}
    if kind == "ip_addresses":
        keys["AbuseIPDB"] = os.getenv("ABUSEIPDB_API_KEY")
    names = [name for name, key in keys.items() if key]
    if not names:
        sys.exit("No applicable provider configured. No lookup sent.")
    print("This discloses the indicator to " + ", ".join(names) +
          ". Confirm it is public, authorized and within your plan. Type SHARE:", file=sys.stderr)
    if input() != "SHARE":
        sys.exit("Cancelled.")
    report = collect(value, keys)
    try:
        fd = os.open("report.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        sys.exit("Move your existing report.json first. No file overwritten.")
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
    print("Saved report.json in the working directory.", file=sys.stderr)


if __name__ == "__main__":
    main()
