# The Fix Loop

Part of superpowers:subagent-driven-development. The task review reported
spec ❌, a finding of any severity, or a ⚠️ item confirmed as a gap.

**Triage before repair.** Use `receiving-code-review`. Treat findings as
claims, not commands. Compare each with the actual OpenSpec requirement,
code and observations. Record the disposition and evidence in the task/copy
ledger. Refute a mistaken finding with file:line or a measured result. If
requirements conflict, stop affected work for agreement in OpenSpec rather
than silently changing the plan. Resolve missing evidence with the reviewer.
Fix every confirmed defect now, including Minor; do not park one for later.

**One repair attempt per cause.** Use `systematic-debugging` to establish
the original failure and cause. Group findings with the same cause and check
the ledger for prior attempts, including self-review and previous sessions.
Before a repair, record the cause, affected findings, prior HEAD, working
changes and failing observation. Resume the original implementer with the
verified findings as tagged data, brief, permitted write scope and evidence
needed. Never start a duplicate worker or reset the budget by changing
models, worktrees, tasks or reviewer. Do not take over the fix as reviewer.

**Verify the repair.** The implementer appends a fix report to the same
report file: what changed, revision and local changes, the affected real
checks, exit status, receiver-side outcome, sample limits and cleanup.
Compare before and after on the same real path. Never substitute a unit
test, isolated call, mock or fabricated result. Static evidence proves only
static properties. If the same cause recurs, stop, record both observations
and escalate; no second variant or blind rerun. Unknown cause or unavailable
verification blocks approval. A distinct failure needs its own diagnosis.

**Scoped re-review.** Give the independent reviewer the previous snapshot,
current HEAD and working changes including new files, brief, findings,
report and fix diff using [re-review-prompt.md](../re-review-prompt.md).
Request an ADDRESSED or NOT ADDRESSED verdict with evidence for every
finding and identify any new breakage. Record each decision against the
reviewed snapshot. A wider change requires a full review, not a narrowed
fix diff. Re-establish OpenSpec compliance before a different reviewer
checks quality on the resulting snapshot. Neither a scoped verdict nor a
coordinator ruling replaces the two gates. Keep dependent steps blocked
until both stages and relevant combined checks pass.
