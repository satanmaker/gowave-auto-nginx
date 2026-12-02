# Proposal

## Why

The 2026-11-29 whole-tree review found seven cases where the manager or a verifier reports a verdict it did not establish:

- **B05-02.** `cmd_health` counts only the Panel listener; a dead local Node on port 3002 prints `[WARN]` and the command still prints `Overall health status: HEALTHY` and exits 0.
- **B08-01.** `installation_mode_from_state` swallows an unreadable `state.json` and substitutes `all-in-one`, so a panel-only host can generate a stream map that points at a closed Xray port.
- **B08-02.** The certificate drift report (`Drifted: the Panel listener serves … but state records …`) is captured into a variable and never printed when the ownership record exists, so the operator never sees it.
- **B10-03.** With `GOWAVE_DOT_POLICY=off`, a failed DoT verification is recorded as `failed` while the report validator accepts only `skipped` for a disabled control; the report is rejected by every later consumer.
- **B11-01.** Every shell stage start time is erased by the same call that records it, so the documented stage-timeout notice never fires; in captured mode worker stages are not recorded at all.
- **B11-02.** The mTLS verifier prints `PASSED` and exits 0 for a 401 after silently failing to sign the JWT or to load the client identity, so an unverified path is reported as verified.
- **B12-01.** A recheck that cannot reach the Panel or read the state reports `identity`, i.e. an identity mismatch, instead of an incomplete inspection.

## What Changes

- Define when a health verdict may be HEALTHY: every managed listener that was inspected must be up, and the exit status must follow.
- Refuse an unreadable deployment state instead of inferring a mode.
- Make the certificate-drift report reachable and make it block a silent success.
- Align the DoT producer and its validator on one contract for a disabled control that failed verification.
- Make stage budgets measurable and attributable in both terminal and captured modes.
- Fail the mTLS verdict closed when the credential could not be built, and stop treating 401 as proof.
- Distinguish an incomplete inspection from an identity mismatch in the resume/retry report.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: health verdict, unreadable state and certificate drift.
- `panel-node-integration`: fail-closed mTLS verification verdict.
- `vps-security`: disabled-control reporting contract.
- `interactive-deployment`: stage budget attribution and incomplete-inspection reporting.

## Impact

`gowave-auto.sh` (`cmd_health`, migration confirmation), `modules/install_args.sh`, `modules/migration.sh`, `modules/ssh_bootstrap.sh`, `modules/wizard.sh`, `modules/verify_node_mtls.py`, `assets/security/managed.py`, `modules/security_report.py`, and focused tests. No upstream change.
