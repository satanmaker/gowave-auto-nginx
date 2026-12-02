# Proposal

## Why

The 2026-11-29 whole-tree review found three acceptance defects that share one shape: the harness certifies something it did not measure.

- **B54-01.** `MN-COMPOSED-MIXED` proves that `node reapply` died from SIGTERM by sending `pkill -TERM -f 'gowave-auto.sh node reapply'` and then requiring `returncode in (143, -15)`. The retry runs as `bash -lc <script>`, whose own argv contains that literal, so the signal also kills the wrapper; the observed status can be the wrapper's death while the product kept running and exited 0.
- **B59-01.** `subscription_probe.py` copies every Mihomo proxy field, including `password` and `uuid`, into `proxy_details` and prints the whole `facts` object to stdout, contrary to the module's own `nothing secret is printed` rule and to the Zero-Leak requirement.
- **The vacuity class (about forty findings).** Assertions compare constants with constants, evidence fields are constants rather than measurements, and guards compare sets where pairs are required. A green result from such a check says nothing about the product. The full list is owned by the `harness-hygiene` change; this change fixes the rule and the three cases above.

## What Changes

- Add a falsifiability rule: every acceptance assertion must go red when the property it claims is removed, and evidence must come from a product measurement, not a constant or a fixture default.
- Require interruption evidence to name and observe the product process, with the product's own exit status recorded.
- Forbid acceptance probes from emitting credential values at all — not merely from emitting values present in a redaction registry — and require key-based masking for unknown credential fields.
- Extend the task list with a mutation-probe gate for the cases this change touches and for new acceptance cases.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `podman-e2e`: evidence must be falsifiable, attributable to the product process, and free of credential values.

## Impact

`tools/podman_e2e/multi_node.py`, `tools/podman_e2e/subscription_probe.py`, the shared evidence/redaction helpers, `tests/` cases that pin these harness behaviours, and the review checklist in `AGENTS.md` if the gate is documented there. No product behaviour change.
