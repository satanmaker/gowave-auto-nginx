# Design

## Context

`case_idempotent` in `tools/podman_e2e/aio.py` waits after reinstallation, then independently verifies traffic. It discards the readiness result. `traffic_probe.warmup` already compares Xray and Mihomo attempts with the controlled receiver's own observations and returns unresolved combinations. The shared `wait_until` calls its predicate once more after the deadline, and the traffic readiness helper gives each warmup a fixed command ceiling. The case budget currently counts install and final traffic, but not readiness.

## Goals / Non-Goals

**Goals:** Make the readiness phase bounded and explainable without weakening the independent post-install checks.

**Non-Goals:** Change installer readiness, increase the topology budget, expand the client matrix, rewrite the generic polling helper or reclassify other cases' verdicts.

## Decisions

1. Use an opt-in bounded readiness path for `AIO-IDEMPOTENT`, preserving the existing contract for other callers. Use one monotonic deadline for the existing 300-second window, capped by remaining run and case time. Cap every warmup when dispatched by the smaller of the remaining time and the existing 180-second attempt ceiling; clamp the polling pause and do not probe at or after the deadline. Account for the readiness window separately in case registration. Prepare or reuse the engine fixture under applicable existing budgets; do not hide unbounded setup before the probe timeout. A completed result received out of budget must not establish a pass.
2. Validate the observation before trusting it. A complete observation with receiver confirmation for all expected tuples is ready; a complete observation with pending tuples can be retried within the window. A last usable negative observation supports `FAIL` only when measurement remains conclusive at expiry. A later broken or interrupted observation must not be masked by an earlier negative one. Command ceilings, exhausted case/run budget, nonzero probe exits, unreadable data or missing expected tuples are measurement failures; if unresolved, use the existing `INCOMPLETE` path. Do not start the final transfer without readiness. Keep its transfer count, payload match and source assertions unchanged.
3. Emit a bounded, allowlisted readiness summary in a case-scoped evidence file before the verdict, including elapsed seconds, attempted probe count, outcome, reason category and last valid pending tuples (unknown if never measured). Persist progress before dispatch and after each completed probe so an interrupted attempt does not erase the last valid observation. If the runner's outer case timeout interrupts the readiness phase, finalize the retained summary with a timeout reason and route the result through `CaseIncomplete` rather than the runner's generic case-timeout `FAIL` path. Keep this handling local to readiness: do not swallow operator aborts or change timeout classification outside this phase. On success include the summary in the returned case evidence; on failure or incomplete use the existing evidence-file link because the runner only receives returned evidence on success. Use existing evidence and redaction mechanisms; never serialize raw probe JSON, arbitrary reasons, command output, request identifiers or subscription material in the readiness report.

## Risks / Trade-offs

- Warmup and the final transfer test serve different purposes. Keep both; a green warmup cannot substitute for the final assertions.
- Case time and topology time can both constrain this phase. Check and test them separately; do not use a larger topology budget to conceal an overrun.
- Parallel work in the release tree already touches AIO and catalog files. Implement and verify on a stable tree, preserving unrelated acceptance edits and regenerating only affected evidence documentation.

## Migration Plan

No host or product migration. The existing case ID, prerequisite and gating stay unchanged. Update the catalog's evidence fields with the driver, without rewriting historical run artifacts.
