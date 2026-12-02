# Tasks

## 1. Content-derived identity

- [x] 1.1 Replace the repository-history lookup in `modules/draft.sh:35-44` with a digest over `gowave-auto.sh` and every regular file under `modules/`, sorted, printed as `d-<12 hex>`, and keep `GOWAVE_INSTALLER_REVISION` as the caller override. Acceptance: `bash -n` and ShellCheck clean; a unit test computing the digest twice over one tree returns one value, and a copy of the tree with one module byte changed returns another.
  - Done: `draft_installer_revision` hashes `gowave-auto.sh` plus every regular file under `modules/`, sorted by
    name, into `d-<12 hex>`; `GOWAVE_INSTALLER_REVISION` still wins, and the function takes an optional tree root so a
    test can ask it about another copy. Two runs over one tree print one value (`d-e18c3e5c1dd3` here), and
    `test_the_identity_is_the_same_for_the_same_installer_content` shows a different `README.md` keeping the value and
    one changed module changing it; restoring the `git rev-parse` lookup fails that case. `bash -n modules/draft.sh`
    and ShellCheck 0.9.0 (`SHELLCHECK-EXIT=0`) are clean; `tests.test_deployment_state`: `Ran 44 … OK`.
- [x] 1.2 Apply the legacy rule on both sides: `modules/wizard.sh` and `modules/deployment_state.py:293` accept a stored value that does not match `^d-[0-9a-f]{12}$`, and the next successful save writes the digest. Acceptance: `tests/test_deployment_state.py` keeps a plan saved under a legacy value and reads the digest back after one save; red on the unfixed code.
  - Done: the store compares identities only when the stored value matches `^d-[0-9a-f]{12}$`, so a legacy value is
    kept until the next save writes the digest. `test_a_plan_saved_under_a_legacy_identity_takes_the_digest_on_the_next_save`
    saves under `v1.2.3`, re-saves, and reads `d-aaaaaaaaaaaa` back; the old comparison fails it with
    `4 != 0 : deployment_state: draft belongs to another installer revision`. The store's fixture revisions moved to
    digests so the conflict case still names two identities.

## 2. The mismatch is a choice

- [x] 2.1 Move the comparison in `modules/wizard.sh:887-895` behind the offer, and give the mismatch its own prompt: continue anyway, start a new plan (abandoning the draft without touching the deployment), or leave the draft and return to the menu. Acceptance: `tests/test_wizard.py` drives all three answers — continue restores the plan, start-new removes the draft file and reaches collection, leave keeps the file and returns 3.
  - Done: the revision comparison no longer refuses: `draft_offer_resume` prints the mismatch line and offers the
    same three answers — 1 continues the plan and adopts its identity (`GOWAVE_INSTALLER_REVISION` becomes the saved
    value, so later saves match the record), 2 removes the draft and collects from scratch, 3 keeps the file and
    returns 3. `test_a_draft_from_another_installer_revision_is_a_choice` drives all three and reads rc 0/1/3, the
    restored plan, the removed file and the adopted identity; restoring the immediate `return 4` fails it with
    `RC=0 not found in 'RC=4 …'`. `tests.test_wizard.TestDeploymentDraftPersistence`: `Ran 5 … OK`.
- [x] 2.2 Name the draft path and the three options in both language blocks of `modules/i18n.sh` (`wizard.draft.revision`). Acceptance: the rendered message contains `GOWAVE_DRAFT_PATH` and no test asserts the old single-sentence wording.
  - Done: `wizard.draft.revision` names `GOWAVE_DRAFT_PATH`, both identities and the three answers, in EN and RU;
    the case asserts "The saved plan at" and `rev-a` in the message, and no test asserts the retired
    "Use the original installer revision" sentence (`grep -c` over `tests/` is 0). `bash -n modules/i18n.sh` clean.

## 3. One identity for every consumer

- [x] 3.1 Export the digest as `GOWAVE_INSTALLER_REVISION` wherever `assets/security/managed.py` is invoked, and drop that file's `local` fallback divergence (keep a fallback only for a caller that provides nothing). Acceptance: `tests/test_security_report.py` asserts the report carries the digest the installer computed for the same tree, not `local` and not `unknown`.
  - Done: `write_security_report` sends `GOWAVE_INSTALLER_REVISION` with the request — the caller's value, else
    `draft_installer_revision()` over this checkout — and `managed.py` no longer invents `local`: a caller that
    provides nothing is recorded as `unknown`. `test_the_report_carries_the_installer_identity` reads the wrapper's
    two lines and the helper's own fallback (with `os_identity` stubbed, because this workstation is Arch and the
    control probe refuses it); restoring `local` fails it with `a caller that provides no identity must not invent
    one`. `tests.test_security_report`: `Ran 50 … OK`. The digest itself reaching a report is covered by 3.2's
    equality check rather than by a live host, which is not available here.
- [x] 3.2 Prove the incident is closed: a draft saved at one commit of this repository resumes at a later commit that changes only non-installer files. Acceptance: a unit test builds two trees from the current one, changes only `README.md` in the second, and asserts the drafts compare equal — red on the unfixed code, which compares commit hashes.
  - Done: `test_the_incident_a_new_commit_abandons_an_untouched_plan` builds a git tree, commits, edits only
    `README.md`, commits again, and reads the same identity twice; a plan saved under the first value is then
    accepted under the second (`EXIT_OK`, not the conflict the old commit-derived value produced). Restoring the
    `git rev-parse` lookup fails it with `a commit touching only README.md changed the installer identity`.
    `tests.test_deployment_state`: `Ran 45 … OK`.

## 4. Documentation and acceptance

- [x] 4.1 State in both READMEs what a saved plan is keyed to and what the three options on a mismatch do, including the draft path. Acceptance: `python3 -m unittest discover -s tests -p test_readme.py` green.
  - Done: both READMEs state what a saved plan is keyed to (the digest over `gowave-auto.sh` and `modules/`, not the
    git commit), the draft path (`/var/lib/gowave-auto-nginx/deployment/active.json`) and the three answers with
    their effect, including that starting over never touches the deployment. `python3 -m unittest discover -s tests
    -p test_readme.py`: `Ran 18 … OK`.
- [x] 4.2 Run `python3 tests/run_ci.py --suite nonroot` and record the run; no Podman cell is required because no host behaviour changes. Acceptance: the suite's own `Ran N tests ... OK` line is recorded in the change, plus `COMPLETENESS: PASS`.
  - Done: on `ab9e343`, `python3 tests/run_ci.py --suite nonroot` ends with `Ran 3957 tests in 3967.909s` /
    `OK (skipped=6)` and `suite_exit=0`; `python3 tests/run_ci.py --check-completeness` prints
    `COMPLETENESS: PASS` and `openspec validate draft-installer-identity --strict` reports the change valid. No
    Podman cell was run, as the task says is acceptable: no host behaviour changed, and the identity, the store rule
    and the three answers are all read by unit cases.

## Coordination

- `node-onboarding-identity` moves the draft `schema_version` and removes the node display-name fields from a saved plan, while fixtures and tests here describe today's plan shape. Land this change first; the other one keeps the legacy-identity rule above intact while it changes the schema, and re-runs `tests/test_deployment_state.py` and `tests/test_wizard.py`.
