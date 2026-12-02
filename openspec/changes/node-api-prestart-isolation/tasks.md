# Tasks

## 1. The role policy is active before anything can start the Node

- [ ] 1.1 `gowave-auto.sh:483-487` — `firewall_prepare_install` and `firewall_begin_transaction` run before ACME, but the policy is only applied and enabled at step 9 (`:702`), so a fresh All-in-One host spends the whole install with UFW inactive. Move the first `configure_ufw false "" 3002` call to immediately after `firewall_begin_transaction` and before the certificate step. Verify: a test drives `cmd_install` with stubbed `ufw`/`systemctl`/installer and asserts the `ufw --force enable` call precedes the first installer invocation; it fails on today's order and passes after.
- [ ] 1.2 `modules/security.sh:136-199` — the second `configure_ufw` call must stay a read-back, not a second transaction: prepare only when the role or port differs, apply the same policy, enable, verify. Verify: a test calls the function twice and asserts one before-image capture and one `ufw --force enable`, and that the second call still runs `firewall_verify`.
- [ ] 1.3 Keep the failure path intact: a policy that cannot be applied or verified at the early point restores the captured before-image and returns non-zero before ACME. Verify: a test with a failing `ufw` command asserts `firewall_restore_once` ran and no certificate or installer step executed.

## 2. The Node step refuses to start without the policy in force

- [ ] 2.1 `modules/node.sh:374-395` — the `ufw deny <port>` that follows the upstream installer is inert while UFW is off, and it hides a missing enable. Replace it with a fail-closed assertion at the top of `install_local_node` (UFW active and the port's effective role rule present) that runs before the serving check and before any installer invocation. Verify: a unit test with `ufw status` inactive asserts a non-zero return and no installer call; the same test with the rule present reaches the installer.
- [ ] 2.2 `gowave-node-auto.sh:6104-6107` — the Worker already applies the policy before the installer, but nothing stops the two calls from being swapped. Add a source-order test whose anchor is the `configure_firewall` call site and the `run_upstream_node_installer` call site. Verify: swapping the two lines makes the test fail; `python3 -m unittest tests.test_node_integration` passes unchanged.
- [ ] 2.3 Panel-only must create no Node listener and no Node rule. Verify: a unit test drives the Panel-only branch and asserts no `install_local_node` call and no 3002 rule; the existing Panel-only case keeps its verdict.

## 3. The first-start window is measured, not assumed

- [ ] 3.1 Add the case to the five catalog artifacts — `tests/cases/catalog.yaml` (id, evidence keys), `behaviors.yaml` (behaviour), `matrix.yaml` (if the case needs a matrix row), `traceability.yaml` (owning requirement) and `promotions.yaml`. Verify: `python3 -m unittest tests.test_podman_catalog tests.test_podman_traceability tests.test_podman_docs` passes and `python3 tests/run_ci.py --check-completeness` prints `COMPLETENESS: PASS`.
- [ ] 3.2 `tools/podman_e2e/aio.py` — implement the case: write a `gowave-node.service` drop-in with `ExecStartPost=/bin/sleep <n>` before the install, probe the Node port from a second container while the installer is stalled, read the kernel policy from the container's own tables, and remove the drop-in afterwards. Verify: the case is red on the tree before task 1.1 (the foreign probe connects) and green after, with the loopback health check still passing.
- [ ] 3.3 Record the pre-start reading beside the final-state one: extend `AIO-04` (`tools/podman_e2e/aio.py:2370-2429`) and `FW-05` (`tools/podman_e2e/ingress_matrix.py:611-631`) evidence with the policy reading taken before the installer, without changing what those cases already assert. Verify: `python3 -m unittest tests.test_podman_aio` passes and the new evidence key is present in the case result.

## 4. Integration evidence

- [ ] 4.1 Run `bash -n` and `shellcheck --severity=error` over every changed script (`gowave-auto.sh`, `modules/node.sh`, `modules/security.sh`, `modules/firewall.sh`). Verify: both commands exit 0 and the task records the exact command lines.
- [ ] 4.2 Run `python3 tests/run_ci.py --suite nonroot` to completion and record the verdict line, then run the All-in-One Podman cell and, for the ordering change, the four-distribution matrix. Verify: the run's own verdict line is quoted (`Ran … OK`), and each cell's `result.json` names the new case PASS.
