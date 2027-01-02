# Resuming From an Existing Ledger

Part of superpowers:subagent-driven-development.

Keep one `progress.md` per OpenSpec change, task ID and worktree identity.
One coordinator owns reconciliation and journal writes. The first entry
identifies that tuple, the tracking file, branch, target and base SHA.
Record assignment and worker ID, actual HEAD and uncommitted scope, evidence
references, findings, attempts by cause, both review decisions and cleanup
as they happen. Use non-personal identifiers and sanitized observations.
The ledger is a recovery pointer, never a second plan.

On resume, compaction or a new session:

1. Re-read OpenSpec status, apply context and the actual checkbox. Verify
   the [branch guard](branch-guard.md) before writing. Never adopt another
   task's ledger, a flat legacy ledger or an unidentified workspace.
2. Compare the recorded base, HEAD, commits, staged, unstaged and new files
   with Git and the evidence. Check outstanding worker IDs and stand owners.
   If anything disagrees, reconcile before assigning work. A missing journal,
   missing notification or unchecked box is not proof work never ran.
3. Reconnect to the existing worker or wait for its result. Do not redispatch
   completed or active work. For a finished implementation awaiting review,
   resume at the missing review, not implementation. A recorded repair still
   counts; verify it or stop on a repeated cause. If ownership, execution or
   review state cannot be established, stop and report what is unknown.
4. Only the coordinator records the verified result and reconciles it with
   `tasks.md`. Release dependencies only after the combined checks pass.
