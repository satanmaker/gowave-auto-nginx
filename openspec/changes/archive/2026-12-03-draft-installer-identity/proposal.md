# Proposal

## Why

The draft gate identifies the installer by `git rev-parse --short HEAD`, so any commit invalidates a saved plan even when the installer files are byte-identical. Measured on 2026-11-29: a plan written at `12cd452` was refused at `e64f008`, and `git diff 12cd452 e64f008` is empty — the refusal blocked menu entry 2 for a deployment whose planner had not changed at all. Eighteen of the last twenty commits touch neither `gowave-auto.sh` nor `modules/`, so ninety percent of ordinary updates hit the same wall. The refusal is also a dead end: the continue/start-new/leave menu sits after the revision check, so the operator cannot start a new deployment either until the draft file is removed by hand, and the message names neither the file nor a command.

## What Changes

- Identify the planner by the **content** of the installer surface (`gowave-auto.sh` plus every file under `modules/`), not by repository history. Two commits with identical installer files produce the same identity, and an edit to any of those files produces a new one.
- Keep `schema_version` as the separate guard on the plan document's shape, so an incompatible vocabulary is still refused independently of content.
- Treat an older non-digest value found in an existing draft as legacy: it resumes, and the next save writes the digest.
- Replace the hard refusal on a mismatch with a choice: continue anyway, start a new plan (abandoning the draft without touching the deployment), or leave the draft in place and return. The message names the draft path.
- Report the same identity in the security report, so the two consumers of the field agree; today one writes `unknown` and the other `local` outside a git checkout.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `interactive-deployment`: the durable draft requirement gains a content-derived planner identity, an explicit legacy rule and a mismatch that is a choice rather than a refusal, replacing the statement that another revision's draft is simply not resumed.

## Impact

`modules/draft.sh` (identity computation), `modules/wizard.sh` (resume offer and its message), `modules/deployment_state.py` (legacy acceptance in the plan write path), `modules/i18n.sh` (both language blocks), `assets/security/managed.py` (same identity, no `local`/`unknown` divergence), `tests/test_wizard.py`, `tests/test_deployment_state.py`, `tests/test_security_report.py`, and the README's description of resuming a saved plan.
