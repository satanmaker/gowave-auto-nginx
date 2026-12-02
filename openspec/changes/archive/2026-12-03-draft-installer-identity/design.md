# Design

## Context

See [proposal.md](proposal.md). The gate lives in `modules/draft.sh:35-44` (`draft_installer_revision`), is consumed by `modules/wizard.sh:887-895` (offer/resume) and `modules/deployment_state.py:293` (plan write), and is recorded in the security report by `assets/security/managed.py:901`. The plan document's shape is already guarded separately by `schema_version` (`deployment_state.py:113`) and by the closed `PLAN_FIELDS` set (`:40`).

Measured on 2026-11-29: `git diff 12cd452 e64f008` is empty, yet the saved plan was refused; 18 of the last 20 commits touch neither `gowave-auto.sh` nor `modules/`.

## Goals / Non-Goals

Make "the same installer" mean the same installer, make a genuine mismatch survivable, and keep the guard working where there is no git metadata. Not a goal: letting an incompatible plan proceed silently, or removing the document-shape guard.

## Decisions

1. **Identity is a content digest, not repository history.** `draft_installer_revision` hashes the installer's own surface — `gowave-auto.sh` plus every regular file under `modules/` — as `sha256` over the sorted `path` and `sha256(content)` pairs, printed as `d-<first 12 hex>`. The surface is 35 files, 1.1 MB, and the digest costs 7 ms, so it is recomputed on every call rather than cached (a cache would be a second source of truth about what the installer is).
2. **`schema_version` stays the guard on the document's shape.** The digest answers "did the planner change"; the schema answers "is the vocabulary compatible". Keeping both means a format change is still refused independently of content, and a content change is not silently taken for a schema change.
3. **The `d-` prefix separates the new form from every old value.** `deployment_state.py` accepts a draft value matching `[a-zA-Z0-9._-]{1,64}`, and an older draft holds a short commit hash, so matching the prefix is what lets the legacy rule be decisive instead of a guess about hex digits.
4. **Legacy values resume once.** A stored value that does not match `^d-[0-9a-f]{12}$` is treated as legacy: the shell restores the plan and the python plan write accepts it, and the next save replaces it with the digest. Without this rule the change would break exactly the drafts it exists to unblock.
5. **A mismatch is a three-way choice, and the message names the file.** The offer moves before the comparison: continue anyway (the operator accepts the risk), start a new plan (abandon the draft, touch nothing on the host), or leave the draft in place and return to the menu. Continuing anyway is legitimate — a planner edit that does not change any consumed field is common, and the document guard still refuses a real incompatibility.
6. **No git, no divergence.** Out of a git checkout the digest is still computable, so the tarball case stops producing the shared `unknown` value that made two unrelated releases compare equal. `assets/security/managed.py` reports the same digest instead of `local`: the shell exports `GOWAVE_INSTALLER_REVISION` for the invocations that need it, and the report keeps its own fallback only for a caller that provides nothing.
7. **The three-way choice is text, not a gate.** `wizard.draft.revision` gains the path and the options; no new flag and no environment override is introduced, because an override that resumes silently is the behaviour this change removes.

## Risks / Trade-offs

- Any edit to a module invalidates a live draft, as before — but it is now a warning with a way forward rather than a wall, and the operator can still continue.
- The digest covers `modules/` but not `assets/`; a plan whose answers depend on an asset that changed is not caught. Accepted: assets are payloads applied at install time, not planner vocabulary, and the plan records answers rather than asset contents.
- A draft from a *newer* planner (downgrade) is offered the same three ways; "continue anyway" may fail later on an unknown field, which the schema guard reports at save time rather than at read time.

## Migration Plan

No data migration: existing drafts keep their stored value, resume under the legacy rule, and are rewritten with the digest on their next save. Rollback needs no work — the previous installer treats the digest as just another string and refuses those drafts, which is the old behaviour.
