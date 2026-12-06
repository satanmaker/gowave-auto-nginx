# Proposal

## Why

`AIO-IDEMPOTENT` waits for real client traffic after repeated installation but discards the readiness result. An individual probe can overrun the readiness window, and a broken probe can be mistaken for an unready product.

## What Changes

- Bound the existing readiness wait and record its duration, probe attempts, and unresolved client/transport/security combinations.
- Distinguish observed product non-readiness from missing or interrupted measurement. Retain sanitized evidence on success, failure and inconclusive outcomes.
- Keep the existing repeated-install, inventory, credential and independent final transfer checks. Do not change the installer, other cases' verdicts or the topology runtime budget.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `podman-e2e`: bounded, reportable readiness evidence for repeated All-in-One provisioning.

## Impact

The existing `AIO-IDEMPOTENT` driver, its evidence contract, regression tests and generated catalog documentation. This addresses backlog #6; it does not raise the aggregate AIO runtime budget (#20).
