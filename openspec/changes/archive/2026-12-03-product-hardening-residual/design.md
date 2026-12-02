# Design

## Context

See [proposal.md](proposal.md). These are independent defects in paths the earlier portions did not touch. They share one rule: a command either does what it was asked or reports that it could not; it never reports success for work it skipped and never accepts input it did not validate.

## Goals / Non-Goals

**Goals.** Fail closed on unvalidated input and failed side effects; keep diagnostics honest; remove unreachable branches.

**Non-Goals.** Redesigning the CLI surface, changing the Panel API contract, or adding new commands.

## Decisions

1. **One validator for node access.** `node add`, `node reapply`, `node rollback` and `node remove` share the same SSH user, port and IP validation, including a leading-`-` rejection. Diagnostics verify the host key against the recorded fingerprint instead of accepting any key.
2. **Unknown input is an error.** The router prints usage on an unknown subcommand and exits non-zero; a wrapper can no longer read a skipped action as success.
3. **Host remark is unique at every write.** The conflict check runs for create and update; a conflicting record refuses the write.
4. **No public IP is a refusal, not a skip.** `resolve_panel_ipv4` reports failure; the DNS preflight refuses before ACME.
5. **One state directory.** `managed.py` resolves the report path from the same `GOWAVE_STATE_DIR` (default `/var/lib/gowave-auto-nginx`) the readers use; the aggregate test uses the real writer rather than a stub.
6. **Schema classification precedes readiness.** A schema that is not supported is classified `INCOMPATIBLE` with its own reason before any readiness reduction runs.
7. **Side effects are checked.** `ssh-add` failure aborts onboarding at that stage; the heartbeat counter resets per stage and has no artificial cap.
8. **Strict mode everywhere.** The `set -Eeuo pipefail` line in `modules/xray_core.sh` is separated from the header comment, and a lint test asserts every module's first non-comment line is the strict-mode line.
9. **Counts are counts.** Cluster inspection reports the number of Host UUIDs, not the number of nodes that have one.
10. **Wrapper matches verifier.** The worker mTLS wrapper accepts exactly what the verifier accepts (authenticated `200` or a `401` that proves JWT is required) and fails only when neither is observed.

## Risks / Trade-offs

- Stricter validation can reject an access value a human used before (for example a port written with a leading zero). The error names the accepted form.
- Refusing an unknown public IP blocks a domain change on a host with no egress; the message names the echo services and the operator can set the IP explicitly.
- Making `managed.py` honour the override changes where an existing overridden host writes its report; the reader changes with it, so no split remains.
