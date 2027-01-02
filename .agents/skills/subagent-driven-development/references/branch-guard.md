# The Branch Guard

Part of superpowers:subagent-driven-development. Follow it before any
workspace write or dispatch, and repeat it on resume and handoff.

**Branch before your first edit.** Use `using-git-worktrees`. Check
`git worktree list --porcelain`, `git branch --show-current`, HEAD,
`git status --short --branch --untracked-files=all` and relevant ignored
files. Match the actual checkout to the task owner, assigned write set,
branch and verified base; record baseline checks and their results.

An independent feature or common topic starts at current `develop`; a
child stage starts at the current common feature branch after prerequisite
PRs and gates. Verify the target and ancestry, not just a branch name.
Never write directly to `develop` or `main`. Use an isolated owned copy
per concurrent writer; confirm any existing changes belong to this task.
If isolation, ownership, target freshness or baseline cannot be established,
stop. Do not switch, stash, clean or write in an occupied checkout. Name
the actual branch and base in your report.

| Excuse | Reality |
|--------|---------|
| "They said implement it, so this checkout is fine" | Permission to implement does not establish ownership or isolation. |
| "The client created a worktree" | Check its base, files and assignment before use. |
