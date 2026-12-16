#!/usr/bin/env bash
# Exercise the official manager's actual rule engine in a disposable networkless container.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p wazuh-evidence
image=wazuh/wazuh-manager:4.14.11
# On shared runners, retry public pulls with a fresh anonymous client config.
if ! docker pull "$image"; then
  config=$(mktemp -d)
  trap 'rm -rf "$config"' EXIT
  docker --config "$config" pull "$image"
fi
docker image inspect --format '{{json .RepoDigests}}' "$image" > wazuh-evidence/image-digests.json
timeout 240 docker run --rm -i --network none --entrypoint /bin/bash \
  --mount "type=bind,source=$PWD/rules/wazuh/local_rules.example.xml,target=/tmp/soc-rules.xml,readonly" \
  --mount "type=bind,source=$PWD/datasets/loghub-openssh.jsonl,target=/tmp/soc-public.jsonl,readonly" \
  "$image" -s <<'CONTAINER' | tee wazuh-evidence/logtest.txt
set -euo pipefail
# The official image normally restores these files during s6 initialization.
# Start only the database and analysis engine; no indexer, agent enrollment or API.
if [ -d /var/ossec/data_tmp/exclusion/var/ossec ]; then
  cp -a /var/ossec/data_tmp/exclusion/var/ossec/. /var/ossec/
fi
install -m 0640 -o root -g wazuh /tmp/soc-rules.xml /var/ossec/etc/rules/soc-lab.xml
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-db
/var/ossec/bin/wazuh-analysisd
windows='{"source":"windows","kind":"auth_failure","host":"lab-host","account":"lab-account"}'
failure=$(grep -m 1 '"kind":"auth_failure"' /tmp/soc-public.jsonl)
success=$(grep -m 1 '"kind":"auth_success"' /tmp/soc-public.jsonl)
# Readiness is determined by a successful real logtest, not a fixed delay.
ready=0
for i in $(seq 1 12); do
  if printf '%s\n' "$windows" | timeout 10 /var/ossec/bin/wazuh-logtest -U 100210:3:json >/tmp/soc-ready.txt 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
cat /tmp/soc-ready.txt
test "$ready" = 1
printf '%s\n' "$failure" | timeout 20 /var/ossec/bin/wazuh-logtest -U 100211:3:json
printf '%s\n' "$success" | timeout 20 /var/ossec/bin/wazuh-logtest -U 100212:1:json
echo 'PASS: actual Wazuh logtest; Windows failed observation, public Linux failed observation, Linux successful context'
CONTAINER
