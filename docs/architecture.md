# Architecture and design decisions

```mermaid
flowchart LR
  A[Synthetic JSONL] --> B[Bounded schema validation]
  B --> C[Python detection rule]
  B --> D[Baseline comparator]
  C --> E[Report and reason codes]
  D --> E
  E --> F[Local HTTP API]
  F --> G[Browser investigation queue]
  G --> H[In-memory case notes]
  H --> I[JSON handoff export]
  E --> I
```

## Boundaries

- The original validator is the single classification implementation. The workbench supplies strict schema validation before invoking it.
- The expected label is a test oracle, not a detector input. Unlabeled imports remain analyzable without inventing an accuracy figure.
- Browser decisions never override detector output; a disposition is an independent human review field.
- Server binds only to loopback. Explicit host/origin checks, a bounded payload and text-only DOM rendering reduce local attack surface. No authentication, TLS, durable case storage or multi-user permissions are implemented; do not expose this server to a network.
- Inputs are normalized, fictional records. No live Sysmon or Wazuh integration is claimed by the public workbench.

## API

| Method | Path | Result |
| --- | --- | --- |
| GET | / | Local analyst interface |
| GET | /api/sample | Analyzed reference scenario |
| POST | /api/analyze | JSON object with a single jsonl string; returns cases, counts and validation |

Errors use a JSON error field and HTTP 400, 403, 404, 413 or 415. Records accept an ID, integer event type, executable basename, argument category and optional expected label. Unknown fields are rejected.

## Trade-offs

The three-state rule preserves evidence uncertainty instead of converting missing telemetry to a binary clearance. Browser-only notes avoid persisting evidence on disk but require an explicit export. A small standard-library HTTP service keeps installation reproducible, at the cost of features expected of an enterprise web framework.

## Skills demonstrated

Python data contracts, deterministic rules, regression testing, HTTP APIs, accessible frontend design, defensive input validation, data-quality handling, analyst workflows, technical writing and GitHub Actions.

## Next integration milestone

Validate real Windows collection separately in a controlled lab: compare source event, normalized category and Wazuh alert, record mismatches and redact identifiers before sharing. The synthetic benchmark cannot validate live collection or estimate operational detection rates.
