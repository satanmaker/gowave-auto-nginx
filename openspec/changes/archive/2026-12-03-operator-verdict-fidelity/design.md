# Design

## Context

See [proposal.md](proposal.md). The affected surfaces are separate commands and modules, but the failure is one class: a verdict computed from a partial observation and reported as complete. The spec already requires fail-closed behaviour in neighbouring areas (`Per-host effective security report`, `Verification verdicts…` in the review, `Resume reconciles durable operation checkpoints`), so each fix tightens one shared rule rather than inventing a new product flow.

## Goals / Non-Goals

**Goals.** A verdict names what was observed and fails closed when observation was incomplete. Producer and consumer of a report share one contract. Diagnostics that exist are reachable.

**Non-Goals.** Redesigning the health command's output format, changing the DoT policy semantics, or adding new probes.

## Decisions

1. **Health is an aggregate over inspected listeners.** `health` keeps checking the Panel, the local Node, Xray, NGINX and certificates, but the summary and exit status are derived from all of them. A managed listener that is down makes the command non-zero and the summary not HEALTHY. Remote edges are not part of a local health verdict and are reported separately where the command already knows about them.
2. **Unreadable state is an error, not a default.** `installation_mode_from_state` returns a named failure; the caller refuses before generating configuration. A missing state file on a host with no installation is the documented "not installed" path, which is distinct from "state exists but cannot be read".
3. **Drift blocks a silent success.** When the served lineage or hostname differs from the recorded identity, the report is printed and the operation stops for an explicit choice. An intact ownership record is not evidence that state and listener agree.
4. **One DoT contract.** A disabled control that was verified and failed is `failed`, not `skipped`; `skipped` means the control was not exercised at all. The producer (`managed.py`) and the validator (`security_report.py`) implement the same table, and a test asserts the producer's output validates.
5. **Stage timing survives the transition.** Each stage records its start in a file that the timeout check reads, and recording the next stage does not erase the previous one. Captured mode uses the same sink as terminal mode for worker stages. A timeout names the stage and the host.
6. **Verification verdict is separate from the HTTP status.** The mTLS verifier reports PASS only after a signed JWT and a loaded client identity produced an authenticated response. A 401 with no token is `unverified` and exits non-zero. A silent fallback to the node certificate is a warning at minimum and cannot produce PASS.
7. **Incomplete is its own reason.** The resume recheck distinguishes "the Panel or state could not be read" from "the Panel holds a different identity"; the operator guidance differs, and only the second suggests re-registration.

## Risks / Trade-offs

- A stricter health verdict will make some currently green hosts non-zero. That is the intent: the command exists to report degradation.
- Refusing an unreadable state can block a recovery that previously "worked" by guessing. The recovery path is explicit: restore the state from a snapshot or reinstall.
- DoT contract alignment may require accepting a report shape written by an older release. The validator accepts both shapes for one release and records which one it read.
