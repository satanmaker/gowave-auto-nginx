# Final Review and Finish

Part of superpowers:subagent-driven-development. Every task in scope has
passed both task reviews. This is not yet approval of the integrated branch.

Re-read the current OpenSpec tracking file, requirements, design and stage
criteria. Reconcile all task/copy journals with Git and check dependencies,
related active changes and the combined result. Run required checks on the
integrated revision. Name any missing evidence, stale result or unverified
mode. Hold the gate on failure; follow the [fix loop](fix-loop.md), not a
blind rerun. Individual task reports cannot prove the combination works.

Resolve the actual PR target and its current tip. Compute
`git merge-base <verified-target-ref> HEAD` and review the entire range
from that base, not the last commit or an assumed default branch. Include
staged and unstaged changes and all relevant new files. A commit-only
package cannot cover those. Check the reviewed snapshot against Git;
protect secrets, private paths and unrelated files before handing it off.

Use `requesting-code-review` and its
[code-reviewer.md](../../requesting-code-review/code-reviewer.md). Dispatch
a read-only independent reviewer for OpenSpec compliance. Only after all
gaps are resolved, dispatch a different independent reviewer for quality
on the same snapshot. Neither reviewer may have implemented the change.
Use available model controls only. If delegation is unavailable, stop for
external independent review; self-review is not a fallback.

Require quality evidence or a reason for non-applicability for each:
secret handling through logs and emergency exits, every heredoc copy,
real observations against the check inventory, and impact on OpenSpec
stages and dependencies. Include prior dispositions and their evidence.
Address confirmed findings of every severity immediately and justify
rejections. Recheck affected behavior and renew both gates on the new
snapshot. A scoped re-review does not replace whole-branch review.

### Finish

Report the actual target, base, HEAD, working changes, both reviewers and
verdicts, each disposition and its evidence, checks run and not run,
limitations and cleanup. Preserve sanitized journals for recovery and
handoff. Never recursively delete a workspace as a completion step; account
for owned scratch resources and preserve untracked, ignored and foreign data.

Use `finishing-a-development-branch` under AGENTS.md §7. Unknown required
statuses or missing mandatory results for the current target and SHA block
integration. A child PR without required automated statuses still needs
full local CI and stage acceptance on that SHA. Never substitute a local
merge for a PR or remove an unverified source branch.
