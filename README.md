# SOC detection lab
**Vivek Patel · Windows event analysis · Detection validation · Python**

Can a rule distinguish a review-worthy process event from incomplete telemetry? This lab reproduces the reasoning behind my private Windows and Wazuh exercise with eight invented records. No command lines, host identifiers, credentials, or raw event exports are included.

## Run and inspect

Use Python 3.10+ from this folder. No packages or elevated privileges are needed.

```sh
python validate.py
python -m unittest -v
```

[Inputs](events.jsonl) · [Decision logic](validate.py) · [Regression tests](test_lab.py) · [Recorded output](results.json)

## The failure I can reproduce

The baseline in the tests looks only at the argument category. It disagrees with **5 of 8** expected outcomes. A04 belongs to an unrelated application. A07 is a different event type. A05, A06 and A08 lack usable information. Treating those as ordinary binary decisions hides data-quality problems.

The revised logic checks event type first, normalizes the executable basename, then evaluates the supplied category. It produces **2 reviews, 3 clear results and 3 unknowns**, matching all eight expectations. A clear result means this particular rule does not apply. It says nothing about the safety of the host.

## Data contract and triage

| Field | Meaning |
| --- | --- |
| id | Unique synthetic case identifier. Duplicate IDs invalidate the run. |
| event | Integer Sysmon event type. Process creation is 1. |
| image | Pre-extracted executable basename. Paths have already been removed. |
| argument_kind | Upstream label. Missing or unsupported values require a data-quality review for in-scope processes. |
| expected | Hand-labeled test oracle, excluded from classification. |

For a review, confirm the time window, initiating account, parent process and expected administrative work. Correlate independent evidence before escalating. For unknowns, check collection and field mapping before tuning the rule. Document the reason for closure and what was missing.

## What this proves

The public harness tests normalized decisions. It does not exercise Wazuh ingestion, parse command lines, or estimate production detection rates. My [private lab summary](https://github.com/Vivekp088/Vivekp088/blob/main/work/security-lab.md) describes the Docker environment, Wazuh rule and Sigma work separately.

Next validation would compare a Windows source record to its normalized fields and manager alert, then check the Sigma translation independently. A mismatch should be attributed to collection, normalization or rule logic before changing thresholds.

[MITRE ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/) · [Portfolio](https://github.com/Vivekp088)
