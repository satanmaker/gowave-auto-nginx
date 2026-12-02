# Proposal

## Why

The 2026-11-29 review left a set of product defects that did not fit the first seven portions but are real:

- **B05-04.** `node rollback`/`remove` skip the SSH user, port and IP validation that `node add`/`reapply` enforce; an unvalidated `${ssh_user}@${host}` reaches `ssh` argv, so a value starting with `-` parses as options.
- **B05-05.** The CLI router exits 0 with no output for an unknown subcommand (`user foo`, an unknown `recover` flag), so a wrapper sees success for an action that never ran.
- **B07-01.** The duplicate-`remark` check runs only when creating a Host; a PATCH leaves two indistinguishable records.
- **B07-02.** When both public-IP echo services are unreachable, `resolve_panel_ipv4` succeeds with empty output and the DNS preflight is skipped instead of refusing.
- **B10-01.** The security-report aggregate reads from `GOWAVE_STATE_DIR` but `managed.py` writes to a hardcoded path, so an overridden state directory never aggregates.
- **B10-04.** The unsupported-schema branch in `resume_reconcile.py` is unreachable; a foreign schema is classified AMBIGUOUS instead of incompatible.
- **B11-03.** `ssh-add` failure is ignored and the onboarding continues, misattributing the failure to a later stage.
- **B11-04.** The heartbeat counter is capped at 59 and never resets, so the longest wait loses its liveness signal.
- **B12-02.** `modules/xray_core.sh` runs without `set -Eeuo pipefail` because the required line is glued to the header comment.
- **B12-03.** `_retry_diagnostics` connects with `StrictHostKeyChecking=no`, accepting any host key, while the same module verifies fingerprints elsewhere.
- **B24-01.** Cluster inspection counts nodes with Host records instead of Host UUIDs.
- **B44-02.** The worker mTLS wrapper matches `200 OK` in the verifier's output while the verifier also prints PASSED for a `401`; the two disagree and the wrapper gates on a substring. The wrapper will consume the verifier's verdict, and the verifier no longer treats a `401` without a signed token as PASS.

## What Changes

- Validate access parameters on every node mutation path and on diagnostics; verify host keys everywhere.
- Fail closed on unknown CLI input, unknown public IP, `ssh-add` failure and unsupported report schema.
- Refuse duplicate Host remarks on update.
- Apply the state-directory override to every writer.
- Keep long waits observable.
- Restore strict mode in every module.
- Align the mTLS wrapper with the verifier by consuming its verdict, and count Host UUIDs correctly.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: CLI fail-closed, access validation, public-IP refusal, strict mode.
- `panel-node-integration`: Host remark conflict, cluster count, mTLS wrapper.
- `vps-security`: state-directory override, report-schema classification, ssh-agent failure.
- `interactive-deployment`: heartbeat and diagnostics host-key verification.

## Impact

`gowave-auto.sh` (router, node paths, diagnostics), `modules/install_args.sh`, `modules/resume_reconcile.py`, `modules/ssh_bootstrap.sh`, `modules/xray_core.sh`, `modules/api_client.py`, `assets/security/managed.py`, `modules/verify_node_mtls.py`, and focused tests.
