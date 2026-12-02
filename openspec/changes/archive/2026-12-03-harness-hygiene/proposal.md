# Proposal

## Why

The 2026-11-29 review left 87 findings in the test harness and acceptance code. They are not new product behaviour: each one is a defect against a requirement the harness already has — deterministic fixtures, isolated resources, cleanup scoped to the run, evidence that measures the product, and a suite that refuses a truncated pass. They matter because a harness defect produces a green result nobody can trust: races that fail a correct product, assertions that cannot go red, temporary directories and processes that outlive a case, and dead checks that still look like coverage.

Representative groups:

- **Assertions that cannot fail or measure their own artifact:** B28-01, B31-02, B33-01, B34-01, B35-01, B37-01, B40-01, B41-01, B41-02, B42-01, B43-01, B43-03, B45-01, B45-02, B47-02, B48-02, B49-01, B52-01, B52-02, B55-01, B55-02, B56-01, B56-02, B57-02, B58-01, B59-02, B60-01, B61-02, B64-02.
- **Races and port selection:** B20-01, B20-02, B23-01, B30-02, B60-02.
- **Order coupling and shared state:** B22-01, B24-02, B36-03, B42-02, B53-02.
- **Resource leaks:** B09-03, B21-02, B30-01, B30-03, B34-02, B38-01, B53-01.
- **Harness behaviour and fixtures:** B21-01, B21-03, B26-01, B26-02, B27-01, B27-02, B32-01, B32-02, B32-03, B44-01, B44-03, B46-01, B46-02, B46-03, B46-04, B49-02, B50-01, B50-02, B51-01, B51-02, B59-03, B61-01, B61-03, B63-01, B63-02, B64-01, B64-03, B64-04.
- **Dead code and duplicates:** B06-04, B25-01, B26-01, B29-01, B33-01, B36-04, B40-03, B55-03, B55-04, B58-02.

## What Changes

- Fix the assertions that cannot go red, deriving evidence from measurements.
- Remove races and make fixture port selection deterministic with retry.
- Isolate mock and fixture state per test; remove order coupling.
- Make every temporary directory, process, lock and image cleanup run-scoped.
- Fix the harness behaviours listed above and delete the dead helpers and duplicated tests.

## Capabilities

### New Capabilities

None. These are defects against existing requirements (`Deterministic DNS and ACME fixtures`, `Safe isolation and cleanup`, `Trustworthy result and diagnostics`, `Harness ceilings never decide a product verdict`, `Coverage completeness and error paths`).

### Modified Capabilities

None. `skip_specs: true`: no new observable behaviour is specified here.

## Impact

`tests/`, `tools/podman_e2e/`, `tools/live_vps/`, `tools/*.py`, and the fixtures under `tests/fixtures/`. No product behaviour change.
