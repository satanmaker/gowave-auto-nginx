# Design

## Context

See `proposal.md` for the two resume defects. `recovery_exclude_stopped_nodes` compacts plan arrays; the wizard's batch and selective retry each derive `node-N` from the current index. `recovery_reconcile_resume_nodes` can repair associations or mark registration pending before the wizard runs its SSH readback. The current readback returns readiness, not machine identity. The bootstrap flow revokes temporary access when it finishes, so a resumed invocation cannot assume the previous key still works.

## Goals / Non-Goals

**Goals:** Preserve the reviewed plan's identity mapping and make the Worker identity check a prerequisite for adoption or repair. Keep registration ownership and host readiness as independent checks.

**Non-Goals:** No parallel provisioning, permanent access, API changes, new migration command or changes to edge-only `node reapply`.

## Decisions

1. **Carry the existing plan key.** Keep service names and host addresses as data, not checkpoint keys. Keep the original draft intact and carry its key through the execution view, outcomes and retry. Do not insert fresh IDs into older plans or infer a new key after filtering.
2. **Capture before the first registration attempt.** Under the existing trusted SSH onboarding session, read a valid machine ID and derive a versioned, domain-separated digest independent of installer revision. Reject hostname fallback as machine evidence. Persist it as an optional `machine_binding` in the protected Worker checkpoint before any Panel registration write; fail closed if recording fails. Checkpoint validation and updates must accept and preserve it, and the internal checkpoint expectation must carry the saved value to the resume gate, never derive it from live readback. Do not put the raw ID or binding in operator output or diagnostic bundles. The binding is neither a substitute for SSH host-key verification nor derived from the security readiness report.
3. **Separate read-only inspection from mutation.** Panel inventory can be read first, but adoption, repair, and scheduling recreation require current matching machine evidence and an unambiguous Panel ownership verdict. Use the same verified SSH context for readback and any ensuing action on that target. The trusted SSH target is the management address the Panel records for the node, not a client hostname: the pinned host key names that address. Do not reuse a verdict after switching targets or reconnecting without verification. Reuse existing trusted access if available; otherwise negotiate access interactively under the existing temporary-access and cleanup contract. Do not silently trust a new host key or retain credentials for resume. Verify health, including security readiness, separately before reporting success.
4. **Distinguish absence from uncertainty.** Keep readable legacy drafts, but hold any possibly registered Worker lacking a binding; no automatic enrollment on resume. Report whether the issue is a changed machine, missing binding, failed trust/readback or unproven ownership. Guide the operator to inspect the original machine and Panel records and reconcile explicitly. Only an independently established never-started Worker takes fresh onboarding. A skipped or held Worker remains visible in the final status and never counts as fully successful.

## Risks / Trade-offs

- A provisioned image with a cloned machine ID is not proof of unique identity. Continue requiring independently verified SSH host keys and Panel ownership; neither the digest nor a matching hostname is sufficient on its own.
- SSH unavailability now blocks repair for that Worker rather than guessing. Preserve completed siblings and let the operator retry after restoring trusted access.
- A crash after recording the binding but before a registration verdict can leave a pending-looking checkpoint. Read both the transaction evidence and Panel inventory before classifying it; when uncertain, hold rather than start a new registration.

## Migration Plan

Add a backward-readable optional binding to existing checkpoints without altering the plan review digest. New attempts record it before registration; old completed or uncertain attempts without it take the hold path. No database migration or automatic conversion to a current machine. If the installer is rolled back, retain the draft for explicit reconciliation rather than resuming it with an older version that lacks the identity gate.
