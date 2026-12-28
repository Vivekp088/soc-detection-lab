# Contributing to SOC Detection & Response Lab

Start with [README.md](README.md), the [architecture](docs/architecture.md) and the [lab guide](docs/wazuh-acceptance.md). Open a focused issue or pull request with the affected workflow, a reproducible example and the expected result.

## Review the workflow

Compare the alert queue with the scope timeline. Inspect cases A05, A06 and A08 in the recorded results.

The eight recorded cases include two for review, three clear and three unknown. All eight match the fixture labels.

[Compare the capture and its source revision](docs/case-study/README.md).

## Validation before review

Use Python 3.12 and Node 22 where applicable; PowerShell 7 for PowerShell tests. Run the repository's existing checks from its root:

```sh
python -m unittest -v
node sample-library.test.cjs
```

Report the exact commands, platform and actual outcomes. Check the full [CI workflow](.github/workflows/checks.yml), which includes additional platform and browser coverage. Do not imply all checks passed if you ran a subset.

## Scope and data

Use synthetic or explicitly authorized logs; never submit raw credentials, identities, or production event exports.

Keep public demo behavior intact, document changes to expected results, and state limitations. Do not change license terms or add third-party datasets without permission and provenance.
