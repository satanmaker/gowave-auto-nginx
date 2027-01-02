---
name: using-git-worktrees
description: Use when starting feature work that needs isolation from current workspace or before executing implementation plans - ensures an isolated workspace exists via native tools or git worktree fallback
---

# Using Git Worktrees

## Overview

Ensure work happens in an isolated workspace. Prefer your platform's native worktree tools. Fall back to manual git worktrees only when no native tool is available.

**Core principle:** Detect existing isolation first. Then use native tools. Then fall back to git. Never fight the harness. A separate directory does not establish ownership. If isolation fails, stop; never fall back to writing in the starting checkout.

**Announce at start:** "I'm using the using-git-worktrees skill to set up an isolated workspace."

## Step 0: Detect Existing Isolation

**Before creating anything, check if you are already in an isolated workspace.**

Read the active OpenSpec change, requirements, design and `tasks.md` as the sole plan. Identify the assigned task, owner, allowed paths and resources, intended branch and actual PR target under AGENTS.md §7. Check the coordinator's assignment and per-task, per-worktree `progress.md` against Git, including after resuming. Never infer ownership from a branch name or a clean status. Inspect locally; don't publish personal paths, file contents or raw logs.

```bash
GIT_DIR=$(cd "$(git rev-parse --git-dir)" 2>/dev/null && pwd -P)
GIT_COMMON=$(cd "$(git rev-parse --git-common-dir)" 2>/dev/null && pwd -P)
BRANCH=$(git branch --show-current)
START_HEAD=$(git rev-parse --verify HEAD 2>/dev/null || echo unborn)
printf 'GIT_DIR=%s\nGIT_COMMON=%s\nBRANCH=%s\nSTART_HEAD=%s\n' "$GIT_DIR" "$GIT_COMMON" "$BRANCH" "$START_HEAD"
git rev-parse --show-toplevel
git worktree list --porcelain
git --no-optional-locks status --porcelain=v1 --untracked-files=all --ignored
```

Keep `START_HEAD` for comparison, **not as the default base**. Stop on inspection errors or an unborn HEAD. Account for staged, unstaged, untracked and ignored files. Never switch, stash, reset, clean, change ignore rules, run setup or write a journal in someone else's checkout. If ownership or changes are unclear, leave it untouched. Reconcile any journal mismatch with the coordinator before reissuing work.

**Submodule guard:** Before concluding "already in a worktree," verify you are not in a submodule:

```bash
# If this returns a path, check the submodule's own assignment separately
git rev-parse --show-superproject-working-tree
```

**Resolve the base before reuse or creation.** For a standalone or umbrella branch, `TARGET=develop`; for a stage, use the actual umbrella `feature/<topic>` after predecessor PRs and required gates are confirmed. From an authorized control repository, refresh the trusted remote (here `origin`), not a possibly stale local branch. Coordinate shared Git metadata writes. Stop on any failure or unknown target.

```bash
git fetch origin && BASE=$(git rev-parse --verify "refs/remotes/origin/${TARGET:?}^{commit}")
```

**If `GIT_DIR != GIT_COMMON` (and not a submodule):** You are in a linked worktree. Skip creation only if the registered path, owner, task, branch, base, HEAD and file state all match the assignment. For a fresh task require HEAD exactly at `BASE` and a clean start. On resume require `git merge-base --is-ancestor "$BASE" HEAD`, review the entire `git log "$BASE..HEAD"` and reconcile all local changes and prior evidence. An ancestor check alone does not prove ownership. Stop on stale base or unexplained differences; don't discard work.

Report with branch state:
- On the assigned branch: "Verified isolated workspace `<id>` on branch `<name>` at `<sha>`."
- Detached HEAD: require explicit assignment of this exact isolated revision and scope by the coordinator, with the owning feature branch verified against its current target. Otherwise stop; don't invent a branch at finish time.

**If `GIT_DIR == GIT_COMMON` (or in a submodule):** Don't infer isolation. If the current workspace is occupied, use only a separately authorized new worktree via a trusted control repository, or stop without writing there.

Has the user already indicated their worktree preference in your instructions? If not, ask for consent before creating a worktree:

> "Would you like me to set up an isolated worktree? It protects your current branch from changes."

Honor any existing declared preference without asking. If the user declines and isolation is required, stop before writing.

## Step 1: Create Isolated Workspace

**You have two mechanisms. Try them in this order.**

### 1a. Native Worktree Tools (preferred)

The user has asked for an isolated workspace (Step 0 consent). Do you already have a way to create a worktree? It might be a tool with a name like `EnterWorktree` or `create_worktree`, a `/worktree` command, or a `--worktree` flag. If you do, use it (passing the verified `BASE` and assigned feature branch), then verify the base commit before Step 2.

Native tools handle directory placement, branch creation, and cleanup automatically. Using `git worktree add` when you have a native tool creates phantom state your harness can't see or manage.

**Work in the new worktree.** Some tools move your session into it (`EnterWorktree` does); others (`create_worktree`) leave you in your current checkout and return the new path. Run the base check below, Step 2, Step 3, and all of the work in that new worktree path, not in the checkout you started from.

**Verify the base commit before Step 2.** A native tool may start from the remote default branch or the caller's HEAD. For either creation mechanism repeat Step 0 in the new path and require the following to succeed with the recorded values:

```bash
test "$(git rev-parse --verify HEAD)" = "${BASE:?}" &&
test "$(git branch --show-current)" = "${BRANCH_NAME:?}"
```

If the target moved, creation failed, or any check fails, stop and report the discrepancy. Don't repair by merging, resetting, forcing a checkout or switching to another mechanism.

Only proceed to Step 1b if you have no native worktree tool available.

### 1b. Git Worktree Fallback

**Only use this if Step 1a does not apply** — you have no native worktree tool available. Create a worktree manually using git.

#### Directory Selection

Follow this priority order within authorized locations. Never nest a new worktree inside an occupied checkout. Verify the resolved destination is unused and under the approved directory, including through symlinks.

1. **Check your instructions for a declared worktree directory preference.** If the user has already specified one, use it without asking.

2. **Check for an existing project-local worktree directory:**
   ```bash
   ls -d .worktrees 2>/dev/null     # Preferred (hidden)
   ls -d worktrees 2>/dev/null      # Alternative
   ```
   If found, use it. If both exist, `.worktrees` wins.

3. **If there is no other guidance available**, default to `.worktrees/` at the project root.

#### Safety Verification (project-local directories only)

Skip this check if the selected directory is outside the repository (for example, an external path declared in your instructions — `git check-ignore` exits 128 outside the repository).

**MUST verify a project-local directory is ignored before creating the worktree** (substitute the project-local directory selected above, e.g. `.worktrees`):

```bash
git check-ignore -q "<project-local-worktree-dir>/"
```

**If NOT ignored (exit 1):** Use a separately approved external location or stop. Don't change `.gitignore` or commit as part of setup. Stop on inspection errors.

**Why critical:** Prevents accidentally committing worktree contents to repository.

#### Create the Worktree

```bash
# Use an absolute approved location and a new assigned feature branch
worktree_path="${LOCATION:?}/${BRANCH_NAME:?}"
git worktree add -b "$BRANCH_NAME" "$worktree_path" "${BASE:?}" && cd "$worktree_path"
```

**Sandbox denial or any other failure:** Stop, report the failure and account for partial resources. Never run setup or baseline checks in the starting checkout instead. On success apply the Step 1a verification before setup.

## Step 2: Project Setup

Auto-detect appropriate setup **inside the verified workspace only**. Follow the project's documented prerequisites; inspect scripts and dependencies before execution. Don't install globally, change tracked files or share writable caches, stands or output directories with another task. Check memory, swap and storage before starting. Examples for projects that explicitly authorize these steps, not a batch to run in GoWave:

```bash
# Node.js
if [ -f package.json ]; then npm install; fi

# Rust
if [ -f Cargo.toml ]; then cargo build; fi

# Python
if [ -f requirements.txt ]; then pip install -r requirements.txt; fi
if [ -f poetry.lock ] || grep -q '\[tool\.poetry\]' pyproject.toml 2>/dev/null; then poetry install; fi

# Go
if [ -f go.mod ]; then go mod download; fi
```

## Step 3: Verify Clean Baseline

Run the project's applicable public commands on real files before edits. For GoWave, include the relevant integration journey or documented audits; for OpenSpec validation use:

```bash
openspec validate --all --strict
```

Recheck HEAD, branch and file state after setup and checks. Record task ID, workspace ID, owner, target, base SHA, HEAD, command, exit status, observed result and limitations in the assigned execution journal via its designated writer. Static validation is not runtime proof.

**If checks fail or cannot run:** Report failures or missing evidence and stop before implementation. Don't hide pre-existing failures or retry the same cause repeatedly.

**If checks pass:** Report ready for the verified scope only.

### Report

```
Worktree <id>, task <id>, owner <role>, branch <name>, target <ref>, base <sha>, HEAD <sha>
Baseline <commands and observations>; not run <limitations>
Ready to implement <feature-name>
```

On success, failure or interruption, account for resources created. Before releasing a temporary worktree, verify ownership, registration, revision, no active users and no unsaved changes (including untracked and ignored files). Inspect both `superpowers-sdd/` and `merge-gate/` under `$(git -C "$WORKTREE_PATH" rev-parse --absolute-git-dir)` separately: status cannot see private journals or reports. Stop on inspection failure or until the coordinator has preserved and verified all records outside both the checkout and its Git directory. Use the owning mechanism without force; retain and report anything uncertain. Never prune unrelated registrations or delete a working branch here. Follow `finishing-a-development-branch` for acceptance and branch cleanup.

## Quick Reference

| Situation | Action |
|-----------|--------|
| Already in linked worktree | Verify assignment, Git state and current target before reuse |
| In a submodule | Check its own assignment (Step 0 guard) |
| Native worktree tool available | Use it (Step 1a) |
| No native tool | Git worktree fallback (Step 1b) |
| `.worktrees/` exists | Use it if authorized and ignored |
| `worktrees/` exists | Use it if authorized and ignored |
| Both exist | Prefer `.worktrees/` within authorized locations |
| Neither exists | Check instructions, then verify default `.worktrees/` |
| Directory not ignored | Approved external location or stop |
| Permission error on create | Stop without in-place work |
| Tests fail during baseline | Report failures and stop |
| No package.json/Cargo.toml | Check actual project prerequisites |
| Plan touches multiple repos | Verify assignment and target separately in each repo |

## Common Rationalizations

| Excuse | Reality |
|--------|---------|
| "I'm obviously not in a worktree — no need to check" | Run Step 0. Harness-created isolation and submodules both fool eyeballing; detection alone doesn't establish ownership. |
| "`git worktree add` is quicker than hunting for a native tool" | A native tool (e.g. `EnterWorktree`) owns placement, branching, and cleanup. Bypassing it is the #1 mistake — it creates phantom state your harness can't see or manage. |
| "The worktree directory is surely ignored already" | Run `git check-ignore`. An unignored worktree directory commits the whole tree into the repo. |
| "Any directory name works" | Explicit instructions beat an existing project-local directory, which beats the `.worktrees/` default. None override isolation. |
| "The workspace is fresh — baseline tests can wait" | A dirty baseline makes every later failure ambiguous. Run the checks now; report failures before editing. |
