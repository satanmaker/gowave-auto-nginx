# Batching Small Same-Shape Work

Part of superpowers:subagent-driven-development.

**Batch files within a task, never OpenSpec tasks.** If one checkbox in
`tasks.md` requires the same small edit in several files, list each file
and its expected change in one brief. Check the match count before bulk
edits, including repeated heredocs. Review each file against that list.

Assign a separate implementer to each task. Dispatch independent tasks
together only after [preflight](preflight.md) confirms separate owned
worktrees, disjoint write sets and no shared mutable resources. Distinct
files do not isolate a running stand, output directory, shared branch or
check inventory. Serialize conflicting work. One coordinator reconciles
reports, checks the combined result and updates OpenSpec. A step consuming
both outputs waits for both reviews of each task and combined verification.
