# Tasks

## 1. Verification and the menu refusal

- [ ] 1.1 Delete `wizard_panel_address_is_bare` (`modules/wizard.sh:698`) and `wizard_panel_certificate_fingerprint` (`:711`), and reduce `wizard_verify_panel_api` to the loopback check against `/api/system/health`. Acceptance: `bash -n modules/wizard.sh` and `shellcheck --severity=error modules/wizard.sh` clean, `grep -rn "wizard_panel_address_is_bare\|wizard_panel_certificate_fingerprint" .` empty outside `openspec/changes/archive`, and the local-Panel verification case in `tests/test_wizard.py` green.
- [ ] 1.2 Replace the `1|*)` branch of `wizard_add_node_to_panel` (`gowave-auto.sh:2570-2603`) — the `enter_panel` prompt, the `read panel_address` and the verification call — with the two refusals: status 2 names `gowave.service` as stopped, status 1 states that nodes are added only from the Panel host. Acceptance: a `tests/test_wizard.py` case drives each status and asserts the refusal text, that no address question is asked, and that `cmd_node` is never called.
- [ ] 1.3 Drop the `confirm_local` question from the status-0 branch (`gowave-auto.sh:2558-2564`): the detection line keeps the domain and gains the `Ctrl+C` hint, and the branch continues into verification without a read. Acceptance: a `tests/test_wizard.py` case asserts that status 0 asks nothing and reaches the API check on empty stdin, and `grep -rn confirm_local .` is empty outside `openspec/changes/archive`.
- [ ] 1.4 Remove the twelve keys `wizard.add_node.enter_panel`, `wizard.add_node.panel_address`, `wizard.add_node.inventory_unverified` and the nine `wizard.panel_verify.*` entries from both language blocks of `modules/i18n.sh`, together with `wizard.add_node.confirm_local`, and add the two refusal texts. Acceptance: `grep -rn "enter_panel\|inventory_unverified\|panel_verify\.\|confirm_local" modules/` empty, and the EN/RU key-parity check in `tests/test_wizard.py` green.

- [ ] 1.5 Reword `wizard.add_node.result_unverified` in both blocks: the UNVERIFIED state is still reachable (`modules/wizard.sh:1834`, `:1886`) but only through a failed loopback read, not through "a Panel on another host". Acceptance: a `tests/test_wizard.py` case asserts the UNVERIFIED sentence names the unreadable node list, and `grep -in "другом хосте\|another host" modules/i18n.sh` is empty.

## 2. Inventory by capability, flag removed

- [ ] 2.1 Drop the locality argument from `wizard_panel_inventory_names` (`modules/wizard.sh:1445-1510`) so it always reads `127.0.0.1:3000` with `ADMIN_USERNAME`/`ADMIN_PASSWORD`, returning 1 on a failed read and 1 with its own reason when the password is absent; move the association-check arguments from `$3`/`$4` to `$2`/`$3` at the three internal call sites. Acceptance: `tests/test_wizard.py` shows a readable loopback answering the list with no flag, and a failed read answering 1 rather than 2.
- [ ] 2.2 Remove `panel_is_local` from `wizard_verify_node_registration`, `wizard_read_panel_worker_name`, `_wizard_onboard_record`, `_retry_single_node`, `_retry_held_registration`, `_offer_selective_retry` and the four `gowave-auto.sh` call sites. Acceptance: `grep -rn panel_is_local --include=*.sh --include=*.py .` empty outside `openspec/changes/archive`, and `python3 -m unittest tests.test_wizard` green.
- [ ] 2.3 Delete the "remote Panel" notice and its skipped collision check from `wizard_read_panel_worker_name` (`modules/wizard.sh:1563-1566`). Acceptance: a test proves a name held by the inventory is refused on every reachable path, and no test asserts the removed message.

## 3. Acceptance case and its drivers

- [ ] 3.1 Rewrite `add_node_refusal_script` in `tools/podman_e2e/aio.py:2685-2712` to premise on "no local Panel" (override `detect_local_panel` to report nothing and feed no address), delete `ADD_NODE_REFUSED_PANEL` and `PANEL_VERIFICATION_FAILURES`, and keep the `cmd_node` sentinel that proves no mutation. Acceptance: `python3 -m unittest tests.test_podman_aio` green and the script asks nothing of stdin.
- [ ] 3.2 Update the case facts in `tools/podman_e2e/multi_node.py:3585` and `tools/podman_e2e/panel_only.py:935` — drop `panel_address`, `verification_step_reached` and `verification_failure_reported`, add the refusal fact — and the corresponding evidence set in `tests/cases/catalog.yaml:9458-9497`. Acceptance: `python3 -m unittest tests.test_podman_catalog tests.test_podman_behaviors tests.test_podman_multi_node tests.test_podman_panel_only` green, with `MN-ADD-NODE-REFUSED` still declared in `behaviors.yaml` and `traceability.yaml`.

## 4. Documents

- [ ] 4.1 Remove the "a remote Panel domain can also be checked" statements from `README.md:458` and `README.ru.md:483`, keeping both versions equal in scope. Acceptance: `python3 -m unittest tests.test_readme` green and `grep -in "remote Panel\|удалённ" README.md README.ru.md` empty.
- [ ] 4.2 Replace the remote-inventory paragraph in `docs/SETUP_WIZARD.md:163-167` with the refusal and the loopback-only rule. Acceptance: `python3 -m unittest tests.test_podman_docs` green and no remaining claim that a name is checked when the node registers.

## 5. Integration

- [ ] 5.1 Run `python3 tests/run_ci.py --suite nonroot` and record its `Ran N tests … OK` line in this change. Acceptance: the suite's own verdict line is quoted here.
- [ ] 5.2 Run the `MN-ADD-NODE-REFUSED` cell in the multi-node and panel-only Podman contexts and record the run directory, its commit and each cell's verdict. Acceptance: the case reads PASS from the rewritten premise, and the run's commit is an ancestor of the reviewed tree.

## Workflow follow-up

- Open a pull request into `develop` once the nonroot suite and both Podman cells are green, and record the merge commit here.
- Archive the change after the merge, then confirm `openspec validate --specs` is green on the merged capabilities.

## Coordination

- `node-onboarding-identity` plans against this change's result: the node display name moves into onboarding and a reachability probe is added before it, using `_wizard_onboard_record` and the inventory reader whose signatures this change settles. Land this change first; the other one rebases on these signatures and extends the add-node refusal case rather than rewriting it.
