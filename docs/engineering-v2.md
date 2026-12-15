# Engineering edition: learning path

## 1. Foundations
Read the [Microsoft logon auditing guide](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-logon), [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), and [MITRE ATT&CK](https://attack.mitre.org/). Distinguish telemetry, a review signal and a confirmed incident.

## 2. Run the offline pipeline
```sh
python pipeline.py
python investigate.py soc.sqlite
python -m unittest -v
```
Open soc-report/report.html. Expected fixture result: 13 unique events, 2 review signals, 2 quality findings. Inspect report.json for the source SHA-256 and linked evidence. These are expected fixture counts, not measured production detection performance.

```mermaid
flowchart LR
 A[Authorized sanitized JSONL] --> B[Schema and UTC normalization]
 B --> C[Deduplicate and order]
 C --> D[Defensive review signals]
 C --> E[Data quality]
 D --> F[SQLite evidence and links]
 E --> F
 F --> G[SQL / notebook]
 F --> H[HTML / JSON report]
```

## 3. Investigate
Read the reference authentication timeline; compare a success following earlier failures with a separate host and a sequence outside the time window. A mistyped password is a benign possible explanation. Inspect missing account and process metadata; never convert missing evidence to a clean verdict. Run SQL exercises in DB Browser for SQLite or the SQLite shell.

## 4. Capture authorized observations
On your own Windows lab host with permission to read Security logs:
```powershell
./collectors/Export-AuthEvidence.ps1 -Output ./private-evidence.jsonl
python pipeline.py --input private-evidence.jsonl --database private.sqlite --source-kind authorized-sanitized
python investigate.py private.sqlite --output private-report
```
Do not upload these files without reviewing them. Access denied or no matching events means collection is unavailable, not zero suspicious behavior. Do not change organizational auditing or generate artificial login failures on production systems. Collector execution requires separate Windows acceptance on an authorized endpoint.

## 5. Wazuh and Sigma lab
Use the [official Wazuh Docker deployment guide](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) in an isolated VM. Follow the release-specific guide and change default credentials before use; do not expose ports publicly. The included XML is an experimental custom rule for normalized JSON; check the ID is unused and test via the official [custom rules / wazuh-logtest guide](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html). Use a single synthetic line from the dataset for the test, confirm decoded fields and expected low-level review. The [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) defines the separate Windows event observation rule. The Sigma rule is an individual event observation, not equivalent to the Python correlation rule. Backend conversion, Wazuh execution and deployment are not verified here.

## 6. Failure experiments
- Duplicate an identical record: event count remains stable and duplicate count increases.
- Reuse an ID with different fields: the entire import rejects, without creating a DB.
- Remove timezone: validation rejects ambiguous time.
- Remove account key: quality finding, not a correlation match.
- Separate host identities: no cross-host sequence match.
- Reorder input: the result stays deterministic after UTC sorting.
- Inspect source hash: modifying evidence changes digest, but hash alone does not establish authenticity.

## 7. Engineering and interview questions
Why use a composite correlation key? Why keep expected labels out of detection logic? How does a hash differ from a signature? Why is a failed logon not necessarily malicious? What can a source outage hide? How would you validate an adapter with independent reference events?

Skills: Windows event logs, defensive detection, data contracts, Python, SQLite, SQL joins/windows, evidence provenance, correlation, test design, HTML reporting, CI and security documentation.
