# Isolated Wazuh rule acceptance

The acceptance script uses the official Wazuh manager 4.14.11 container (recording the resolved image digest), with no published ports, network disabled during execution, no privileged mode and only two read-only evidence/rule mounts. It starts the database and analysis daemon rather than deploying an indexer, dashboard or agent. No active response is enabled by this exercise. It tests three individual normalized JSON events with the manager's actual logtest exit-status assertions, including two sanitized observations from the public OpenSSH excerpt. The success rule has level 1, below the normal alert threshold of 3.

Run on an authorized disposable Docker host: `bash tests/wazuh-acceptance.sh`. The first image pull requires Internet access; execution is networkless. Output and image digest go to wazuh-evidence/. Do not run against a production manager or change its rules. The Python multi-event correlation rule is intentionally separate and is not claimed to run in Wazuh.

References: https://github.com/wazuh/wazuh-docker/releases/tag/v4.14.11 and https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html.

Acceptance remains pending until the CI job actually succeeds. Local Docker and network access are unavailable. This is isolated manager rule-engine validation, not full endpoint-to-indexer ingestion.
