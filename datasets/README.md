# Evidence provenance

training.jsonl is a deliberately fictional, hand-authored 13-event scenario. It is not a recorded intrusion, a real user log or an OTRF dataset. Expected results: two review signals (one authentication sequence and one process observation) and two quality findings. Linux events are normalized illustrative records, not an implemented journald collector.

Each line contains id, timezone-aware time, source (windows/linux/sysmon), pseudonymous host, nullable pseudonymous account, kind (auth_failure/auth_success/process), nullable executable basename and nullable argument category. No commands, raw messages, passwords, IP addresses or user names belong here. Process categories are upstream labels, not parsed by this project.

The Windows collector reads authorized local 4624/4625 event metadata and creates per-export keyed pseudonyms. It retains UTC timestamps and record IDs; review and redact before publication. It does not collect Sysmon command lines or change audit settings. No actual export has been committed. Pseudonyms cannot link separate runs by design.

For public evidence, see [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) and Microsoft [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) documentation. Check source-specific rights and data sensitivity, select a small authorized excerpt, map it manually to the documented schema and retain provenance separately. No external dataset has been downloaded, converted or redistributed. Do not execute any payloads found in datasets.
