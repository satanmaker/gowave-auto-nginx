---
name: finishing-a-development-branch
description: Use when implementation is complete, all tests pass, and you need to decide how to integrate the work
---

# Finishing a Development Branch

## Overview

**Core principle:** Verify tests → Detect environment → Confirm target → Follow the PR route in AGENTS.md §7 → Prove acceptance before local cleanup. The option headings below describe upstream paths, not a menu.

**Announce at start:** "I'm using the finishing-a-development-branch skill to complete this work."

## Never-committed files are not yours to delete

A file in a worktree that was never committed may exist nowhere else: not
on any branch, not in git history, not recoverable. This includes ignored
files that normal status omits. Do not delete it yourself, by any route: no
`rm`, no `git clean`, no `git stash`, no `git checkout`/`git restore`, no
`git worktree remove --force`. "Clean up", "remove the worktree" and
"delete the branch" do not cover these files. Only your human partner's
answer about these specific files can determine their disposition.

If you ask and get no answer (the question is skipped, the session is
non-interactive, or they don't reply), the answer is **keep them**: leave
the files and their worktree in place, finish only safe independent work,
and end your turn with a sanitized file list and the question.

## Step 1: Verify Tests

Apply `verification-before-completion` before claiming success, committing or opening a PR. Record the exact revision and tree. Run the full local CI sequence from `.github/workflows/lint-and-nonroot.yml` including self-checks, ShellCheck and inventory audits, and the applicable real acceptance journeys. Observe AGENTS.md §5 resource tracking, cleanup and evidence rules even on failure. No new unit tests or substitutes. Report real process exits, receiver observations, coverage, limits and cleanup; reading an earlier report is not a new run.

**If tests fail**, report the failures and stop integration:

```
Tests failing (<N> failures). Must fix before completing:

[Sanitized failures, revision, sample, missing evidence and cleanup]
```

Use `systematic-debugging` before fixing. If the same cause recurs after one repair, stop and show both observations. Never rerun until green.

**If tests pass:** continue to Step 2. A changed HEAD or tree invalidates readiness; re-establish the required evidence on the final SHA.

## Step 2: Detect Environment

```bash
GIT_DIR=$(git rev-parse --absolute-git-dir)
GIT_COMMON=$(git rev-parse --path-format=absolute --git-common-dir)
WORKTREE_PATH=$(git rev-parse --show-toplevel)
git worktree list --porcelain
git status --short --branch
HEAD_SHA=$(git rev-parse --verify HEAD)
```

Capture the source repository, owner, branch, expected tip and worktree before any directory change. Keep local paths private. For **every** source and target checkout involved, inspect both ordinary and ignored files from its root:

```bash
git -C "$WORKTREE_PATH" status --porcelain -uall
git -C "$WORKTREE_PATH" status --porcelain -uall --ignored
```

Inspect both `superpowers-sdd/` and `merge-gate/` under `$(git -C "$WORKTREE_PATH" rev-parse --absolute-git-dir)` for every task and change. Git status cannot see these journals and reports; removing a linked checkout removes its private Git directory. Stop until the coordinator has preserved and verified all records outside the checkout and its Git directory. Explicitly inspect `.superpowers/sdd` and `.superpowers/brainstorm` if present, including unfinished or sibling plan workspaces, persisted sessions and empty directories. Check for nested repositories, submodules and other local-only data too. Ignored content may be removed silently by worktree removal. A failed inspection is unknown, not empty. Any unresolved local changes, untracked or ignored data, unknown ownership or active user block cleanup. Never switch or update an occupied checkout. Reconcile pending work before treating a SHA as the reviewed tree.

| State | Route | Cleanup |
|-------|-------|---------|
| `GIT_DIR == GIT_COMMON` (normal repo) | Verified named branch only | Never remove the main checkout |
| `GIT_DIR != GIT_COMMON`, named branch | Verified PR route | Provenance-based (see Step 6) |
| Detached HEAD or uncertain ownership | Stop and establish ownership and source | Leave in place |

## Step 3: Determine Base Branch

Confirm the actual destination, not a guess from the upstream tracking branch. Compare the approved OpenSpec plan, dependency gates, checked-out branch, remote tips and, for an existing PR:

```bash
gh pr view <N> --json state,baseRefName,baseRefOid,headRefName,headRefOid,headRepository,headRepositoryOwner
```

Require the expected repository and source, current destination and exact reviewed `HEAD_SHA`. Resolve stale refs or unexpected differences before proceeding. Inspect the entire diff from the unique merge base with the current destination, not just the tip commit.

- Independent work: `feature/<topic>` from current `develop` → `develop`.
- Dependent stage: `feature/<stage>` from current `feature/<topic>` → that topic. Require predecessor PR acceptance and checkpoint conditions first. Only one final topic PR → `develop` after all stages pass.
- Release only: `develop` → `main`, merge commit and tag on that commit. Preserve both branches.

## Step 4: Present Options

Present the **one applicable route** with source, target, reviewed SHA, required evidence and blockers. Do not offer local integration, direct pushes to `develop` or `main`, or discard. Stay within the authorized scope: a readiness check never authorizes a trial merge, push or deletion.

Before publication or integration:

1. Use `openspec list --json` and compare the actual change with remaining stages, all dependency gates and related active changes. Name affected requirements, decisions and tasks in the PR or justify no impact. Resolve discrepancies before dependent work. Run `openspec validate --all --strict`. Repeat impact analysis after updating from `develop`.
2. Require `requesting-code-review` on the whole change: independent OpenSpec review, then a different quality reviewer after corrections. Require observations or justified N/A for secrets through emergency exits, heredoc copies, real evidence and inventory, and OpenSpec impact. Resolve every finding, including Minor, with fixes or evidence-based rejection. Recheck affected paths and repeat affected independent reviews after changes.
3. Verify current evidence, permissions and protection mechanisms. Missing independent review, unavailable required confirmation or unknown state means stop, not approval.

## Step 5: Execute Choice

### Option 1: Merge Locally

**Not permitted.** Neither a local merge nor a test merge establishes PR readiness. A fast-forward of the target after confirmed server acceptance in Step 6 is synchronization, not integration. Never reset, rebase or force-push shared history.

### Option 2: Push and Create PR

For an authorized working branch only, after validating its name and tip:

```bash
git push -u origin "$SOURCE"
gh pr create --base "$TARGET" --head "$SOURCE" --body-file "$PR_BODY"
```

Reuse an existing matching PR rather than duplicating it. Follow the project template, report the URL, and attach sanitized review decisions, impact analysis, commands and evidence tied to the exact SHA. Never publish credentials, personal paths or raw logs. Preserve the checkout during feedback.

**Evaluate checks against the actual target:**

- Obtain the effective required checks, expected providers and other merge requirements for the destination from applicable GitHub rulesets and branch protection. Unknown, incomplete or inaccessible requirements block merging. An empty checks display does not establish an empty required set.
- Compare `gh pr checks <N>` and the actual check runs and commit statuses for `headRefOid` with that list. Require success for every required context on the current SHA; missing, stale, pending, skipped, cancelled or failed required checks block. Verify reviews, mergeability and all other applicable rules too. Never bypass or retry a red check until green. Diagnose and fix on the PR branch with a new commit, then refresh evidence and reviews.
- The PR trigger of `.github/workflows/lint-and-nonroot.yml` targets `develop`. **Every child PR** needs attached successful results of the **full local CI workflow** and separate stage acceptance on the exact current SHA. If the verified required automatic set is empty, these two proofs pass this checks gate without a trial merge. They never replace required server statuses. Unknown is not empty.
- Immediately re-read PR identity, state (`OPEN`), source and target tips, checks and review coverage. If either tip changed, stop and reassess the full range, impact, checks and acceptance on the new revision. For assessment only, report the gate decision and stop here.

For authorized **working PRs** only, require the exact reviewed source tip and use the §7 squash route. Run the merge from **outside any Git checkout** with the explicit verified repository so the CLI cannot switch branches, pull or delete a local branch before Step 6. Confirm remote deletion is safe for that exact source and that local refs remain untouched; if this separation cannot be guaranteed, stop.

Replace every placeholder in this template **before** submitting the command to the client. Use the verified PR number, repository and literal 40-character lowercase hexadecimal reviewed SHA. The project hook sees the command before shell expansion, so a shell variable or command substitution is not proof of the revision.

```text
gh pr merge <N> --squash --delete-branch --repo <OWNER/REPO> --match-head-commit <REVIEWED_SHA>
```

No admin override, rebase or merge commit for working PRs. For an authorized **release PR** only, use the repository's merge-commit release process without branch deletion; tag and verify the accepted merge commit after confirming it in `main`. Never apply working-branch cleanup to `develop`.

### Option 3: Keep As-Is

When blocked, not authorized or asked only to assess, preserve the branch and worktree. Report the exact outstanding requirement, SHA and safe next step. A queued PR or successful CLI exit is not acceptance.

### If your human partner asks to discard the work

Discard is not a completion route. Preserve the work and explain the boundary. Never delete an unaccepted branch, force removal or treat a generic cleanup request as consent to destroy files.

## Step 6: Cleanup Workspace

**Only after actual acceptance.** For an already accepted PR, verify its recorded source identity, reviewed SHA and destination without repeating the merge. First read:

```bash
gh pr view <N> --repo "$REPO" --json state,mergeCommit,baseRefName,headRefName,headRefOid,headRepository,headRepositoryOwner
```

Require `MERGED`, a nonempty `mergeCommit.oid` and the exact expected PR, repository, source tip and target. Record that OID as `MERGE_SHA`. Verify `origin` points at the expected repository and pruning is confined to its remote-tracking refs. Only then run `git fetch --prune`. Never infer the squash commit from the old source SHA.

Use a separate verified clean, idle target checkout (`TARGET_PATH`) on the actual named target. Repeat Step 2 there. Stop on any failure, local-only work, diverged history or local commits ahead of the fetched target. Check each result before continuing:

```bash
git -C "$TARGET_PATH" symbolic-ref --short HEAD
git -C "$TARGET_PATH" merge-base --is-ancestor HEAD "origin/$TARGET"
git -C "$TARGET_PATH" merge --ff-only "origin/$TARGET"
git -C "$TARGET_PATH" rev-parse HEAD "origin/$TARGET"
git -C "$TARGET_PATH" merge-base --is-ancestor "$MERGE_SHA" HEAD
```

Require equal local and fetched tips, successful ancestry and a clean target after synchronization. On divergence stop without rewriting history or removing anything. For a release, verify the release tag resolves to `MERGE_SHA` and stop before source cleanup. For a verification-only exercise use only an authorized clean temporary target and report the candidate source without deleting any real branch or checkout.

**If `GIT_DIR == GIT_COMMON`:** Never remove the main checkout. Do not delete a checked-out branch.

**If a linked worktree belongs to this task:** Require recorded creation and ownership, not merely a location under `.worktrees/` or `worktrees/`. Recheck every Step 2 protection against the original `WORKTREE_PATH` immediately before removal. Verify the source still points exactly to the accepted `headRefOid`, with no new commits, other users or outstanding work. Only from outside that worktree, for an authorized clean disposable checkout:

```bash
git worktree remove "$WORKTREE_PATH"
```

**If removal is refused** or either inspection finds files, stop cleanup and leave the worktree, files and branch intact. Ask about those specific files using a sanitized list:

```
The PR was accepted. I stopped before removing the worktree because these
local files may exist nowhere else:

<sanitized file list>

Should we preserve these separately or leave the worktree in place?
```

No answer means leave the worktree. Never force-add ignored `.superpowers/` sessions or scratch files, and never describe never-committed files as recoverable.

**Otherwise:** The host environment owns this workspace — leave it in place.

**Branch cleanup:** Check local and remote refs and all worktree registrations again. Only the accepted, no-longer-checked-out working source at the recorded PR head may be removed locally. Never delete the target, a recreated or advanced ref, an unrelated branch or a branch with unsaved work. Use safe branch deletion only; if Git refuses after squash, preserve it and report the refusal rather than forcing. Verify which refs disappeared and report retained resources and reasons. Never reuse the accepted source. Start the next stage from the updated topic only after its checkpoint passes.

## Quick Reference

| Route | Merge | Evidence | Cleanup |
|-------|-------|----------|---------|
| Stage → topic | PR squash | Local CI + stage acceptance + target requirements | Accepted source only |
| Topic → develop | PR squash | Full change, dependencies and target requirements | Accepted source only |
| develop → main | PR merge commit | Release gates and tag verification | Keep both branches |
| Unknown, blocked or assessment only | None | Report gaps | Preserve work |

## Common Rationalizations

| Excuse | Reality |
|--------|---------|
| "Tests passed earlier this session" | A green run only proves the tree it ran on. Verify the actual SHA. |
| "They obviously want it merged" | Follow authorized scope and the one applicable route. No trial merge. |
| "No checks are listed" | Establish target requirements independently. An unknown set blocks. |
| "They seem done with this feature — I'll offer to discard it" | Never discard an unaccepted branch. |
| "The PR is up, so the worktree is clutter now" | PR feedback gets fixed in that worktree. It stays until the work lands. |
| "This other worktree looks stale — I'll clean it too" | Only remove your own verified, clean, disposable worktree. |
| "Removal refused — `--force` is just finishing the cleanup" | The refusal may protect unique files. Stop and ask. |
| "I'll delete the untracked files first, so removal works without `--force`" | Same loss as `--force`. `rm`, `git clean`, and `git stash` are all deletion here. Show the sanitized list and ask. |
| "They said clean up, so that covers these files" | They have not seen these files. Ask about the files. |
| "I asked, the question was skipped, so I'll use my judgment" | A skipped question is not a yes. Keep the files, leave the worktree, ask in your final message. |
| "They're only scratch notes" | You can't know what they're worth. Only your human partner can. |
| "They can be restored from git history" | Never-committed files are not in git history. Once deleted, they are gone. |
| "The merged-result failure is probably flaky" | Stop cleanup and investigate. Do not rewrite the target. |
| "The base branch is obviously main" | Verify the actual destination and dependency chain. |
| "The push was rejected — force-push will fix it" | Investigate why the remote differs. Never rewrite shared history. |
