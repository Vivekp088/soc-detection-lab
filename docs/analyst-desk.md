# SOC Detection & Response Lab | Analyst desk

## Investigate a shift

### Optional hosted checks

The private staging deployment uses a server module. For an equivalent build in
an empty directory, copy bundle.mjs and enrich.mjs there, run standalone.py with
that directory's public subfolder as the destination and run node bundle.mjs
in that directory. The resulting dist/server/index.js requires an authenticated
owner-only host with HTTP fetch support. Never expose the endpoint publicly.
The standalone static build alone has local analysis and report imports only.

Paste a public indicator into the dashboard. Local extraction runs first. A manual
request shares selected public hosts, IPv4 addresses or SHA-256 values with applicable enabled providers listed under Integrations. The tab opt-in applies to individual pasted indicators. Existing urlscan results supply historical context, including TLS details when available. No new scan is submitted. Settings → Integrations can turn individual providers off. Optional
providers need existing server secrets and explicit enablement in this browser.
VirusTotal uses VT_API_KEY, AbuseIPDB uses ABUSEIPDB_API_KEY, URLhaus uses
URLHAUS_AUTH_KEY, ThreatFox uses THREATFOX_AUTH_KEY and MalwareBazaar uses
MALWAREBAZAAR_AUTH_KEY. Verify authorization, licensing and quotas first.
Only the IDs of available connectors are returned to the browser. Each provider
gets an independent request. An enabled connector may still report an error.
Single-indicator samples also use enabled sources when auto-check is on.
Email requires a separate action for the selected indicators. The provider
may log the indicator. Do not use internal data. Neither registration nor DNS
resolution is a reputation verdict. No URL path analysis or file detonation occurs.
Use the built-in examples under Investigate to check the expected behavior.

### Analyst workflow

Open Investigate. Drop an .eml into the file picker in Email mode or paste raw headers and body. Check reported authentication against the receiving mail system. MIME inspection is bounded at 8 MiB, 40 parts and depth five. File checks include signatures and SHA-256. Document mode inspects literal PDF markers and a bounded subset of Office XML. Encrypted, compressed and malformed content can hide findings. Never execute an attachment to validate the report.

Image mode loads pinned jsQR and Tesseract.js English reader assets through the private host on demand. The static build without reader routes reports these checks unavailable. OCR can misread text. The transcript stays out of exports. Review extracted values manually, especially private hostnames.

Bulk accepts logs or CSV and starts with no shared values. Select up to five values in Indicators and choose Check public sources in Intelligence. Use Test the detection rules for local labeled trials. These measure warning rules only. Reports stores cases only after Create incident. Search, bookmark and compare records there. Review indicators again starts a new local batch and does not restore the original input. Treat exports as sensitive. Analyst notes, attachment names, display names and indicators may identify individuals.

### Comparing sources

Try Email domain, select the domain in Intelligence, then choose Check public sources. A bare address or From and Reply-To
headers enable domain-only checks for disposable addresses, MX, SPF, DMARC,
MTA-STS and TLS-RPT. Embedded website links only receive host checks. At most
five public indicators may be selected. DNS policy presence is not verification
of a mailbox, user, sender, message or TLS configuration. Exact-name checks
do not walk parent domains or fetch policy files.

Provider cards show collection time. Related checks from Google, Cloudflare or
RIPEstat count once per source group. Different providers may share upstream
data. DNS discrepancies can reflect filtering or regional differences.
IP geolocation is approximate. Compare estimates separately from the registry
address and review historical reports in context. Source counts are coverage
metrics, not a score or a majority verdict. Inspect the exported report before
sharing. Use Settings → Integrations to review data recipients.

Open the standalone home page. Use Overview to replay the morning or select an asset.
In Incidents, check two clues and open Trace. Record a classification, confidence
and reasoning before selecting a response. Grading checks the action and classification.
It does not evaluate the quality of free text. Reports includes an example and a
timestamped log. Draft KB copies the reviewed clues and notes into an editable article.
Save the article and export as text for a portable copy. Records are browser-local,
not synchronized. Reset shift clears case data but keeps articles.

Investigate accepts indicators and files locally. The three collector integrations
below use existing credentials. Import matching JSON snapshots from one or more
providers. The newest collection per indicator and provider wins in Investigate.
Talos, OTX, GreyNoise, additional RDAP data and urlscan require conversion
to the displayed schema by the analyst. No provider result is independently authenticated.
Log lab accepts a locally extracted Kaggle AWS Honeypot Attack Data CSV. Only a prefix
is read. It skips unsupported rows and cannot parse multiline quoted fields. Imported
IP context is historical and isolated from the five shift narratives.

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

The static page has no network permission for fetch requests. Run `python reputation.py`
in a private terminal outside the served directory, with credentials already available
in the local environment. Move the generated report.json before another lookup. Never commit reports.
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

## Email triage and navigation

In the standalone build, open All tools → Email triage or use Review email.
In Gmail on a computer, choose More → Download message. Drop a single .eml
or .txt file (up to 8 MiB) on the dashboard or Investigate. Use Bulk for
text logs. Plain text may lack the headers needed for authentication review.
Email files start with no public indicators selected. Select only approved
indicators before requesting any public checks. Clear resets the current
analysis. It does not delete saved incidents or exported copies.

Local points are a triage aid, not an estimated probability. Each reason
counts once. A score of 50 or more prompts a phishing hold, 20–49 prompts
review, and lower scores can still require review for individual warnings.
Reported authentication labels can be forged. Verify against the receiving
gateway. Static extraction can miss links, unsupported encodings, encrypted
archives and nested messages. Check the inspection warnings. Reports can
contain sensitive file names, sender display names, domains and hashes.
Use JSON for structured findings or Print / PDF for a readable handoff.

Run `node --test tests/mail-review.cjs` for offline message fixtures and
`python -m unittest test_standalone` for navigation checks.

## Investigation workspace

Start with Overview for the local assessment and coverage gaps. Findings
explains warnings. Technical shows a transient plain-text preview for mail
and file metadata where available. Relationships and Timeline connect
observations. Response tracks manual steps. Report previews the chosen scope.
The offline domain list includes private suffixes and can age between updates.
Legacy file digests support comparisons only. Use SHA-256 as the primary identifier.

Cases default to memory and disappear on reload. To retain one, choose
1, 7 or 30 days before creating it. This stores findings in local browser
storage, accessible to anyone using the same browser profile. Expired cases
are removed when the page next runs and periodically while open. Downloaded
reports and training records are separate. Use Add evidence to group items
and Save decision to record a disposition. Closing requires a conclusion.
Practice items have separate matching and comparison rules.

Bulk review processes up to 10,000 rows and 5,000 unique indicators. Review
the coverage counts before using results. In Benchmarks, the message suite
uses 64 hand-written phrases with four variants each. It exercises wording
rules only. It cannot establish detection accuracy on real messages.
