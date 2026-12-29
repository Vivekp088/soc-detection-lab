# SOC Detection & Response Lab | Analyst desk

## Run without accounts

From the repository root, run `python standalone.py` and then
`python -m http.server 8765 --bind 127.0.0.1 --directory soc-public`.
Open http://127.0.0.1:8765/. The output directory must be new. Only static files from
`site/` belong on a static host. Never serve the repository root, private reports,
credentials or event stores. For development serve `site/` on loopback and open
`/desk.html`. The original portfolio lesson entry point remains unchanged.

1. Select SOC-AUTH-001 to see four linked synthetic events. Inspect the gaps separately.
2. Switch to Email, use the example and analyze. Check the reported DMARC failure and
   sender mismatch. They are leads, not authentication proof. Verify with the receiving
   mail system. This parser reads literal links and plain headers, not encoded MIME.
3. Choose a disposition, explain the next step and download the JSON handoff.
   The selected event and indicator are linked only by your decision. Changing alert
   resets notes. Reset demo to start a new case. No case database or background sync.
4. For separate investigations try a URL, a bare domain or one file (25 MiB max).
   SHA-256 identifies bytes only. No sample is run. JSONL imports accept the existing
   lab schema, not raw Sysmon or arbitrary Wazuh logs.

## Optional private reputation checks

The static page has no network permission for fetch requests. Run `python reputation.py > report.json`
in a private terminal outside the served directory, with credentials already available
in the local environment. Use a new output filename for each report. Never commit reports.
The prompt accepts a single public domain, public IPv4 or SHA-256, never a full URL,
email address or file. Review each indicator for sensitive information **before** entry.
A hash or host can disclose activity. Type SHARE only if authorized and provider terms and
quotas permit. No keys are needed for the desk or automated tests.

| Environment variable | Source | Signal |
| --- | --- | --- |
| VT_API_KEY | [VirusTotal](https://docs.virustotal.com/reference/file-info) | Any malicious or suspicious engine result in last analysis |
| URLHAUS_AUTH_KEY | [URLhaus](https://urlhaus.abuse.ch/api/) | Historical host or payload association |
| ABUSEIPDB_API_KEY | [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint) | Nonzero confidence score with reports in 90 days, IPv4 only |

Import the resulting file under Compare reputation reports. Only configured sources
are queried. A missing record is unknown. Transport, schema and access errors may show
as unavailable. Positive results stay visible alongside disagreement. No vote proves safety.
Snapshots must be less than a day old at import. The timestamp records retrieval, not
the age of the upstream observation. Reports are unsigned and can be fabricated.
Reports replace prior results for the same indicator. Never make automatic enforcement
decisions from these signals. No AI, live SIEM connection or YARA scan is enabled.

## Verification

Run `python -m unittest test_reputation` for offline provider tests. With the development
site served on port 8765 and Playwright installed, run `node tests/desk.cjs`. CI also
checks the desk on Firefox and WebKit and includes it in the accessibility sweep.
