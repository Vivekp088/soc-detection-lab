# Incident room

[Open the demo](https://vivekp088.github.io/work/soc/shift.html) · [Source revision](https://github.com/Vivekp088/soc-detection-lab/tree/ae16791e693c486aaec1f6cb1ef4e69603a036b7) · [Verification file](https://github.com/Vivekp088/soc-detection-lab/blob/ae16791e693c486aaec1f6cb1ef4e69603a036b7/results.json)

## Which PowerShell events need review, and which lack enough context to classify?

The triage model keeps an unknown state. Otherwise a missing field can look like evidence that an event is safe.

![Incident room application, captured on 28 December 2026](screen.jpg)

## How it works

```mermaid
flowchart LR
  N0["Synthetic events"] --> N1["Normalize fields"] --> N2["Evaluate detection rules"] --> N3["Analyst disposition"]
```

## Reproduce the observation

Compare the alert queue with the scope timeline. Inspect cases A05, A06 and A08 in the recorded results.

The eight recorded cases include two for review, three clear and three unknown. All eight match the fixture labels.

## Scope and limitations

This small synthetic set cannot estimate accuracy on production telemetry.

The screenshot records the public demo on 28 December 2026. The linked checks cover the source revision. The hosted demo may change independently.

## Build evidence

- [Project checks](https://github.com/Vivekp088/soc-detection-lab/actions/runs/52359119507) · success
- [CodeQL](https://github.com/Vivekp088/soc-detection-lab/actions/runs/52359119352) · success
