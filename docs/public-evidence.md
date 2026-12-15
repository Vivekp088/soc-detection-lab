# Public lab evidence and detection validation

This research excerpt is derived from Loghub's recorded OpenSSH lab-server logs, not generated training records. See [source and transformation manifest](../datasets/loghub-openssh.provenance.json) and [license](../datasets/LICENSE.loghub.txt). Cite Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023, https://arxiv.org/abs/2008.06448. Research/academic use only; preserve attribution and license. Source: https://github.com/logpai/loghub.

The excerpt contains 518 retained observations (517 failures, one success). Three authentication-like lines did not match the conservative parser and are excluded along with unrelated records. Clock values are anchored to an artificial date; this preserves elapsed time within the selected day, not absolute UTC. Host/account aliases are stable only within this excerpt. No source addresses, usernames, raw messages, ports or PIDs are redistributed. Public origin and relative event linkage mean this is pseudonymized, not anonymous.

Reproduce: download the exact raw file from the pinned source URL in the manifest to a temporary local path, then run:

    python import_loghub.py /path/to/OpenSSH_2k.log --output reproduced.jsonl
    python pipeline.py --input datasets/loghub-openssh.jsonl --database public.sqlite --source-kind public-sanitized
    python investigate.py public.sqlite
    python benchmark.py --output benchmark.json
    python -m unittest -v test_detection_validation

The benchmark uses generated records with known expected results. Its timings include tracing overhead and measure Python allocation peaks, not total process memory. A successful detection of a pattern cannot distinguish benign retries from a malicious login. Review signals are not confirmed attacks; the public data has no adjudicated malicious/benign labels, so a production false-positive rate is not estimable. The validation cases test pattern discrimination, time boundaries, missing metadata and source/host/account isolation; they do not establish operational accuracy.

Acceptance journal: source fetched and sanitized through the GitHub connection, source and normalized hashes computed; independent reproduction, CI benchmark artifacts and browser parity pending workflow results. No Wazuh manager or native endpoint test was executed locally. Local GitHub DNS and Docker availability remain blocked.
