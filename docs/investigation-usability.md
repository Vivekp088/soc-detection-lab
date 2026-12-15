# Investigation workspace refinement

The evidence explorer previously rendered every imported row at once. I added case-insensitive search across normalized fields and 100-row pagination; the evidence set, detector and export remain complete. Source filtering and search can be combined. Navigation resets to the first page when filters change. The selected alert uses a set for evidence membership checks.

I removed visible release labels from the public console and field notes. Versions belong in repository history, not application chrome. Keyboard users can skip the navigation and focus the scrollable evidence region. Browser regression cases cover keyboard entry, search, empty results, 250 synthetic events, pagination and existing analyst workflows.

## Acceptance journal

Baseline main: 96a1dc8641a0ee7f11a4c4927a46d9777e2da148; main checks passed in run 49468381169. The new browser checks are committed but not yet verified. The 250-event exercise is deterministic synthetic data, not captured security telemetry or a measured benchmark. Local network access to GitHub was unavailable; no local clone or browser run was completed. Pending: CI acceptance, axe and manual usability review, measured scale tests, genuine authorized evidence, isolated Wazuh acceptance and pinned portfolio synchronization after source main is verified.
