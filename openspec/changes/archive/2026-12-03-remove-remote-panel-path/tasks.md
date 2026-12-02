# Tasks

## 1. Verification and the menu refusal

- [x] 1.1 Delete `wizard_panel_address_is_bare` (`modules/wizard.sh:698`) and `wizard_panel_certificate_fingerprint` (`:711`), and reduce `wizard_verify_panel_api` to the loopback check against `/api/system/health`. Acceptance: `bash -n modules/wizard.sh` and `shellcheck --severity=error modules/wizard.sh` clean, `grep -rn "wizard_panel_address_is_bare\|wizard_panel_certificate_fingerprint" .` empty outside `openspec/changes/archive`, and the local-Panel verification case in `tests/test_wizard.py` green.
- Done: both helpers are gone and `wizard_verify_panel_api` has one target (`http://127.0.0.1:3000/api/system/health`). `bash -n` and ShellCheck 0.9.0 (debian:12 container) clean; `grep -rn "wizard_panel_address_is_bare\|wizard_panel_certificate_fingerprint" .` prints nothing outside `openspec/changes/archive`; `TestPanelApiVerification` green (loopback URL observed, no `https://`/`:443` probe).
- [x] 1.2 Replace the `1|*)` branch of `wizard_add_node_to_panel` (`gowave-auto.sh:2570-2603`) — the `enter_panel` prompt, the `read panel_address` and the verification call — with the two refusals: status 2 names `gowave.service` as stopped, status 1 states that nodes are added only from the Panel host. Acceptance: a `tests/test_wizard.py` case drives each status and asserts the refusal text, that no address question is asked, and that `cmd_node` is never called.
- Done: status 2 prints `The Panel is installed on this host, but gowave.service is not active…`, status 1 prints `Nodes are added only from the Panel host…`, both to stderr with `return 1`, before any question. `test_the_menu_refuses_when_no_panel_is_installed_here` and `test_the_menu_refuses_when_the_local_panel_service_is_stopped` drive each status on empty stdin and assert the sentence, no address question and no `CMD_NODE=`.
- [x] 1.3 Drop the `confirm_local` question from the status-0 branch (`gowave-auto.sh:2558-2564`): the detection line keeps the domain and gains the `Ctrl+C` hint, and the branch continues into verification without a read. Acceptance: a `tests/test_wizard.py` case asserts that status 0 asks nothing and reaches the API check on empty stdin, and `grep -rn confirm_local .` is empty outside `openspec/changes/archive`.
- Done: status 0 prints `Local Panel detected: <domain>. Press Ctrl+C now to leave without a change.` and continues to `wizard_verify_panel_api` without reading stdin; `test_the_menu_confirms_the_detected_panel_without_asking` asserts the detection line and the verification call on empty stdin. `grep -rn confirm_local .` empty outside `openspec/changes/archive`.
- [x] 1.4 Remove the twelve keys `wizard.add_node.enter_panel`, `wizard.add_node.panel_address`, `wizard.add_node.inventory_unverified` and the nine `wizard.panel_verify.*` entries from both language blocks of `modules/i18n.sh`, together with `wizard.add_node.confirm_local`, and add the two refusal texts. Acceptance: `grep -rn "enter_panel\|inventory_unverified\|panel_verify\.\|confirm_local" modules/` empty, and the EN/RU key-parity check in `tests/test_wizard.py` green.

- Done: 13 keys removed from both blocks (`enter_panel`, `panel_address`, `inventory_unverified`, `confirm_local`, and the 11 `wizard.panel_verify.*` entries present in this tree), and `panel_stopped`/`no_panel_here`/`panel_checking`/`panel_unreachable`/`panel_verified` added. `grep -rn "enter_panel\|inventory_unverified\|panel_verify\.\|confirm_local" modules/` prints nothing; the EN/RU parity check in `tests/test_wizard.py` is green.
- [x] 1.5 Reword `wizard.add_node.result_unverified` in both blocks: the UNVERIFIED state is still reachable (`modules/wizard.sh:1834`, `:1886`) but only through a failed loopback read, not through "a Panel on another host". Acceptance: a `tests/test_wizard.py` case asserts the UNVERIFIED sentence names the unreadable node list, and `grep -in "другом хосте\|another host" modules/i18n.sh` is empty.

- Done: `result_unverified` now says the Panel did not answer its node list, in both languages; `test_an_unreadable_inventory_leaves_the_add_node_result_unconfirmed` asserts the sentence and `grep -in "другом хосте\|another host" modules/i18n.sh` prints nothing.
## 2. Inventory by capability, flag removed

- [x] 2.1 Drop the locality argument from `wizard_panel_inventory_names` (`modules/wizard.sh:1445-1510`) so it always reads `127.0.0.1:3000` with `ADMIN_USERNAME`/`ADMIN_PASSWORD`, returning 1 on a failed read and 1 with its own reason when the password is absent; move the association-check arguments from `$3`/`$4` to `$2`/`$3` at the three internal call sites. Acceptance: `tests/test_wizard.py` shows a readable loopback answering the list with no flag, and a failed read answering 1 rather than 2.
- Done: the address went with the flag — the read is unconditional loopback, so it takes only the optional association pair (`state_file`, `node_uuid`), and its three internal call sites pass exactly that. A readable loopback answers the list, a failed read answers 1 (`test_the_read_needs_no_address_to_answer`, `test_a_missing_credentials_file_is_a_failure_not_an_empty_list`).
- [x] 2.2 Remove `panel_is_local` from `wizard_verify_node_registration`, `wizard_read_panel_worker_name`, `_wizard_onboard_record`, `_retry_single_node`, `_retry_held_registration`, `_offer_selective_retry` and the four `gowave-auto.sh` call sites. Acceptance: `grep -rn panel_is_local --include=*.sh --include=*.py .` empty outside `openspec/changes/archive`, and `python3 -m unittest tests.test_wizard` green.
- Done: `grep -rn panel_is_local --include=*.sh --include=*.py .` empty outside `openspec/changes/archive`; `python3 -m unittest tests.test_wizard` → `Ran 189 tests … OK`.
- [x] 2.3 Delete the "remote Panel" notice and its skipped collision check from `wizard_read_panel_worker_name` (`modules/wizard.sh:1563-1566`). Acceptance: a test proves a name held by the inventory is refused on every reachable path, and no test asserts the removed message.

- Done: the notice and the `rc == 2` short circuit are gone, so every reachable path holds the inventory before the question; the unread case repeats the read (`test_an_unread_inventory_is_never_answered_as_a_free_name`), and no test asserts the removed message.
## 3. Acceptance case and its drivers

- [x] 3.1 Rewrite `add_node_refusal_script` in `tools/podman_e2e/aio.py:2685-2712` to premise on "no local Panel" (override `detect_local_panel` to report nothing and feed no address), delete `ADD_NODE_REFUSED_PANEL` and `PANEL_VERIFICATION_FAILURES`, and keep the `cmd_node` sentinel that proves no mutation. Acceptance: `python3 -m unittest tests.test_podman_aio` green and the script asks nothing of stdin.
- Done: `add_node_refusal_script` stubs `detect_local_panel` to return 1 and feeds `< /dev/null` with `GOWAVE_WIZARD_LANG=en`; `ADD_NODE_REFUSED_PANEL`, `PANEL_VERIFICATION_FAILURES`, the resolution probe and its premise helpers are deleted. `tests.test_podman_aio` and both driver suites green.
- [x] 3.2 Update the case facts in `tools/podman_e2e/multi_node.py:3585` and `tools/podman_e2e/panel_only.py:935` — drop `panel_address`, `verification_step_reached` and `verification_failure_reported`, add the refusal fact — and the corresponding evidence set in `tests/cases/catalog.yaml:9458-9497`. Acceptance: `python3 -m unittest tests.test_podman_catalog tests.test_podman_behaviors tests.test_podman_multi_node tests.test_podman_panel_only` green, with `MN-ADD-NODE-REFUSED` still declared in `behaviors.yaml` and `traceability.yaml`.

- Done: both drivers return `refusal_reported`, `wizard_returncode`, `mutation_boundary_reached` and the before/after node names; `catalog.yaml` carries the new assertion, its recomputed `assertion_sha256` (`0d63b645…`) and the same evidence set for both topologies. `MN-ADD-NODE-REFUSED` is still declared in `behaviors.yaml` and `traceability.yaml`.
## 4. Documents

- [x] 4.1 Remove the "a remote Panel domain can also be checked" statements from `README.md:458` and `README.ru.md:483`, keeping both versions equal in scope. Acceptance: `python3 -m unittest tests.test_readme` green and `grep -in "remote Panel\|удалённ" README.md README.ru.md` empty.
- Done: both READMEs state the single-Panel rule and name no remote Panel; `tests.test_readme` green.
- [x] 4.2 Replace the remote-inventory paragraph in `docs/SETUP_WIZARD.md:163-167` with the refusal and the loopback-only rule. Acceptance: `python3 -m unittest tests.test_podman_docs` green and no remaining claim that a name is checked when the node registers.

- Done: the section now says the flow refuses where no Panel is managed, verifies the loopback only, and never claims a name is checked at registration; `tests.test_podman_docs` green.
## 5. Integration

- [x] 5.1 Run `python3 tests/run_ci.py --suite nonroot` and record its `Ran N tests … OK` line in this change. Acceptance: the suite's own verdict line is quoted here.
  - Done: on this tree (`177091f`), `python3 tests/run_ci.py --suite nonroot` ended with `Ran 3816 tests in 3669.887s` / `OK (skipped=6)` and exit 0 — five fewer tests than the parent commit because the removed remote-verification cases went with the code they covered.
- [x] 5.2 Run the `MN-ADD-NODE-REFUSED` cell in the multi-node and panel-only Podman contexts and record the run directory, its commit and each cell's verdict. Acceptance: the case reads PASS from the rewritten premise, and the run's commit is an ancestor of the reviewed tree.
  - Done: every cell ran from `/tmp/gw-A` checked out at `177091f`; the only file dirty during the reruns was this `tasks.md`.
    - panel-only, all four pinned distributions, `--only PO-INSTALL,MN-ADD-NODE-REFUSED`:
      `artifacts/podman-e2e/podman-panel-only-20261130T044557-d69acea8` (debian-13, PASS 2/2),
      `…-20261130T050612-38e0f601` (debian-12, PASS 2/2),
      `…-20261130T051138-3655f799` (ubuntu-24.04, PASS 2/2),
      `…-20261130T052119-504bd05a` (ubuntu-26.04, PASS 2/2).
    - multi-node, `--only MN-INSTALL,MN-ADD-NODE-REFUSED`, debian-13 (the row CI installs on):
      `artifacts/podman-e2e/podman-multi-node-20261130T053243-90143b57`, PASS 2/2.
  - The first attempt launched all four panel-only cells at once; debian-12, ubuntu-24.04 and ubuntu-26.04 died in `apt-get update` with `Temporary failure resolving 'deb.debian.org'` while debian-13 installed normally — a DNS-fixture failure at start, not a product refusal (the failing step is the installer's own early-tool bootstrap before any add-node code runs). The three were rerun one at a time and every one passed, so the run recorded above is the passing one for each distribution. The multi-node context was measured on debian-13 only; its other three distributions were **not** run.

## Workflow follow-up

- Open a pull request into `develop` once the nonroot suite and both Podman cells are green, and record the merge commit here.
- Archive the change after the merge, then confirm `openspec validate --specs` is green on the merged capabilities.

## Coordination

- `node-onboarding-identity` plans against this change's result: the node display name moves into onboarding and a reachability probe is added before it, using `_wizard_onboard_record` and the inventory reader whose signatures this change settles. Land this change first; the other one rebases on these signatures and extends the add-node refusal case rather than rewriting it.
