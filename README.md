<div align="center">

# SOC Detection & Response Lab

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/repository-banner-dark.svg"><img src="docs/assets/repository-banner-light.svg" alt="SOC Detection &amp; Response Lab — Alert correlation • Detection validation • Investigation" width="760"></picture>

[**Illustrated case study**](docs/case-study/README.md) · [Contributing](CONTRIBUTING.md) · [Open demo](https://vivekp088.github.io/work/soc/shift.html)

**[Standalone analyst desk](docs/analyst-desk.md)** · Run `python standalone.py` and `python -m http.server 8765 --bind 127.0.0.1 --directory soc-public`. Inspect links, email and file hashes locally, compare optional reputation reports, and export a case.

Correlate an alert, test a detection rule and hand an incident to the next analyst.

[Work an incident](https://vivekp088.github.io/work/soc/shift.html) · [Local exercise](https://vivekp088.github.io/work/soc/shift.html#bench)

**From telemetry to a defensible decision.**

Analyst triage · Incident response · Detection engineering

Windows event analysis · Detection engineering · Analyst workflow

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-standard%20library-2ea44f)
[![Checks](https://github.com/Vivekp088/soc-detection-lab/actions/workflows/checks.yml/badge.svg)](https://github.com/Vivekp088/soc-detection-lab/actions/workflows/checks.yml)

[Guided demo](docs/demo.md) · [Architecture](docs/architecture.md) · [Reference evidence](events.jsonl)


Investigate a sign-in sequence and decide whether the available evidence supports escalation.

[Open interactive demo](https://vivekp088.github.io/work/soc/) · [Getting started](https://vivekp088.github.io/work/soc/guide.html) · [FAQ](https://vivekp088.github.io/work/soc/guide.html#faq)

</div>

### Run locally

The browser app ships in `site/` with its own data, styles and scripts. From the repository root, run `python -m http.server 8080 --bind 127.0.0.1 --directory site` and open [localhost:8080](http://127.0.0.1:8080/). Use `python3` if needed. No account, cloud service or build is required. Stop the server with Ctrl+C. Work stays in the tab, so export before refreshing.

Choose **Investigation brief · TXT** to download a dated plain-text snapshot of the current view. Review the evidence before escalating. The disposition and rationale include unsaved edits. Check the file for sensitive details before sharing.

## Abstract

SOC Detection & Response Lab is an offline security operations and detection engineering laboratory for analyzing endpoint and authentication telemetry. I built this project to explore how raw observations become actionable review signals through event normalization, correlation, detection validation and structured investigation. The platform combines a browser-based analyst workbench, a Python evidence pipeline, SQLite, PowerShell collection utilities and Jupyter analytics to examine detection logic, trace findings back to supporting evidence and document data-quality limitations. Its purpose is to develop practical SOC investigation skills while making security analysis reproducible, explainable and grounded in evidence. The included training scenarios use synthetic data; live collection and SIEM integration are separate validation exercises.

## Browser workflow

The [investigation console](site/workspace.html) opens directly into investigations. Import authorized normalized JSONL, inspect full normalized fields, preserve per-alert drafts and export reviews. [Field notes](site/guide.html) separate the engineering story from the tool. Browser imports require explicit UTC Z timestamps with up to six fractional digits; provenance is unverified. The original v1 Python web workbench remains a separate legacy exercise. Run it locally with:

```sh
python -m http.server 8080 --bind 127.0.0.1 --directory site
```

Visit http://127.0.0.1:8080. The browser engine is tested against the Python pipeline. The portfolio website mirror is published separately after release verification.

## Components and design

| Surface | Implementation |
| --- | --- |
| [Analyst browser workbench](workbench.py) | Original interactive decision validation |
| [Evidence pipeline](pipeline.py) | Multi-source normalized JSONL, UTC ordering, deduplication and correlation |
| [Investigation report](investigate.py) | SQLite evidence links, JSON and printable HTML |
| [Windows collector](collectors/Export-AuthEvidence.ps1) | Authorized read-only logon metadata, per-export pseudonyms |
| [SQL exercises](sql/investigation.sql) | Aggregation, joins and window functions |
| [Jupyter notebook](notebooks/security_analytics.ipynb) | pandas visualization and security analytics |
| [Sigma](rules/sigma/windows_failed_logon.yml) / [Wazuh](rules/wazuh/local_rules.example.xml) | Experimental individual-event observations |
| [Learning guide](docs/engineering-v2.md) | Architecture, exercises, tools, deployment references and troubleshooting |
| [Engineering journal](docs/failure-journal.md) | Verified v1 failure, fix and test evidence |

```sh
python pipeline.py
python investigate.py soc.sqlite
python -m unittest -v
```

Open soc-report/report.html. The fictional training scenario expects 13 unique events, 2 review signals and 2 data-quality findings. The [public OpenSSH research excerpt](docs/public-evidence.md) has distinct provenance. [Isolated Wazuh acceptance](docs/wazuh-acceptance.md) is tracked by the workflow; native endpoint export remains a separate exercise. The browser workbench below remains separate from the v2 pipeline. See [provenance and privacy](datasets/README.md) and [security guidance](SECURITY.md).

## Run the application

Clone the repository and use Python 3.10 or later. No packages, admin rights or external services are required.

```sh
git clone https://github.com/Vivekp088/soc-detection-lab.git
cd soc-detection-lab
python workbench.py
```

Open **http://127.0.0.1:8765**. Use the reference scenario or import an example JSONL file. Stop the local server with Ctrl+C. Use `--port 8766` if needed.

## What the workbench does

| Capability | Engineering purpose |
| --- | --- |
| Evidence import | Reject malformed, oversized or duplicate normalized records |
| Three-state classification | Keep unknown telemetry distinct from clear results |
| Baseline comparison | Evaluate both policies against optional hand-labeled expectations |
| Investigation queue | Filter cases, inspect reasons and record analyst dispositions |
| Review export | Preserve machine decisions and human notes separately |
| Local HTTP API | Reuse Python logic through a browser without external services |

## Architecture

```mermaid
flowchart LR
  A[JSONL evidence] --> B[Schema validation]
  B --> C[Detection rule]
  B --> D[Baseline]
  C --> E[Report]
  D --> E
  E --> F[Analyst dashboard]
  F --> G[Review export]
```

Read the [full architecture and API contract](docs/architecture.md) for boundaries and design choices.

## Reproducible engineering case study

The original reference set contains eight invented records. A baseline that looks only at the argument category disagrees with five of the eight expected outcomes. The revised classifier checks event type first, then executable scope, then the supplied category.

| Measure | Baseline | Revised |
| --- | ---: | ---: |
| Agreement with fixture labels | 3/8 | 8/8 |
| Mismatches | 5 | 0 |

Expected revised output: **2 reviews, 3 clear results, 3 unknowns**. These numbers describe only the reference fixture; they are not real-world accuracy or detection rates.

```sh
python validate.py
python -m unittest -v
```

[Original validation harness](validate.py) · [Recorded result](results.json) · [Original regression tests](test_lab.py) · [Workbench tests](test_workbench.py)

## Technologies and skills

| Technology | Application |
| --- | --- |
| Python | Normalization contract, deterministic rule evaluation, HTTP server |
| HTML/CSS/JavaScript | Responsive analyst interface, filters, case review, export |
| JSON/JSONL | Portable evidence and review formats |
| GitHub Actions | Cross-platform regression checks |
| Sysmon/Wazuh concepts | Event semantics, collection boundaries and detection validation |

## Scope and limitations

This is an offline educational application for synthetic and authorized normalized data, not a SIEM or production incident-management system. It does not execute commands, collect live logs, parse command lines or estimate operational detection rates. Case notes are tab-local until explicitly exported. The service is intended for loopback only. A clear result means this specific rule does not apply, not that the host is safe.

The separate [Windows/Wazuh lab summary](https://github.com/Vivekp088/Vivekp088/blob/main/work/security-lab.md) documents the earlier private experiment. Live integration must be validated separately.

[MITRE ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/) · [Guided walkthrough](docs/demo.md)

## Evidence library

Open [site/datasets.html](site/datasets.html) using the local web server. Choose 13, 1,040 or 7,800 synthetic events, download JSONL, or use the recorded Loghub excerpt. The larger sets repeat isolated reference cases with unique identifiers and time offsets; they are throughput exercises, not accuracy benchmarks. The page includes an import tutorial and schema example. Run `node sample-library.test.cjs` to validate generated files.

## Start learning

The public entry page now opens three short interactive beginner lessons using the project's actual teaching fixtures and assessment engine. Each lesson gives a task, optional hint, retry feedback and an explanation. The complete investigation or technician workspace is available separately at `site/workspace.html`; dataset links with existing query parameters still open the full tool. No account, installation, or persistent learning record is required.
