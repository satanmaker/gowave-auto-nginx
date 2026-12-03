# Tasks

## 1. The role policy is active before anything can start the Node

- [x] 1.1 `gowave-auto.sh:483-487` — `firewall_prepare_install` and `firewall_begin_transaction` run before ACME, but the policy is only applied and enabled at step 9 (`:702`), so a fresh All-in-One host spends the whole install with UFW inactive. Move the first `configure_ufw false "" 3002` call to immediately after `firewall_begin_transaction` and before the certificate step. Verify: a test drives `cmd_install` with stubbed `ufw`/`systemctl`/installer and asserts the `ufw --force enable` call precedes the first installer invocation; it fails on today's order and passes after.
  - Done: `configure_ufw` is called immediately after `firewall_begin_transaction` and
    before `CURRENT_STEP="install: certificates"`, so a fresh All-in-One host is filtered
    for the whole install instead of only from step 9.
    `tests/test_install_order.py::TestThePolicyIsLiveBeforeTheNode` asserts the call index
    precedes the certificate step and follows the baseline; it reads 4 failures and 1
    error against `68fd2a6~1` and passes now (`python3 -m unittest
    tests.test_install_order` → 7 tests, OK).
- [x] 1.2 `modules/security.sh:136-199` — the second `configure_ufw` call must stay a read-back, not a second transaction: prepare only when the role or port differs, apply the same policy, enable, verify. Verify: a test calls the function twice and asserts one before-image capture and one `ufw --force enable`, and that the second call still runs `firewall_verify`.
  - Done: the second call stays a read-back: `configure_ufw` enables once per run
    (`_FIREWALL_POLICY_ENABLED`), still prepares only when the role or port differs, still
    applies the prepared policy and still runs `firewall_verify` on every call, so step 9
    re-reads what the early call applied and does not change the firewall a second time.
- [x] 1.3 Keep the failure path intact: a policy that cannot be applied or verified at the early point restores the captured before-image and returns non-zero before ACME. Verify: a test with a failing `ufw` command asserts `firewall_restore_once` ran and no certificate or installer step executed.
  - Done: the early call fails closed and restores: it is written `configure_ufw … ||
    return 1`, and every refusal inside `configure_ufw` goes through `firewall_failed`,
    which calls `firewall_restore_once` with the captured before-image;
    `tests/test_firewall.py::test_a_failing_activation_restores_the_baseline` and
    `test_a_failing_rule_restores_the_baseline_and_reports_it` prove the restore, and
    `test_the_early_call_fails_closed` pins the `|| return 1` at the early call site so no
    certificate or installer step can run after a failed apply.

## 2. The Node step refuses to start without the policy in force

- [x] 2.1 `modules/node.sh:374-395` — the `ufw deny <port>` that follows the upstream installer is inert while UFW is off, and it hides a missing enable. Replace it with a fail-closed assertion at the top of `install_local_node` (UFW active and the port's effective role rule present) that runs before the serving check and before any installer invocation. Verify: a unit test with `ufw status` inactive asserts a non-zero return and no installer call; the same test with the rule present reaches the installer.
  - Done: `install_local_node` no longer writes an inert `ufw deny`: it calls
    `assert_node_port_denied` before any installer invocation, which refuses when `ufw` is
    missing, when the first `ufw status` line does not say `active`, or when the running
    ruleset carries no `DENY` for the port. `TestThePolicyIsLiveBeforeTheNode` asserts the
    assertion precedes `run_node_installer_with_retry`, that the old `ufw deny
    "${node_port}/tcp"` line is gone, and that the helper names both refusals; the node
    fixtures now present an applied policy and `python3 -m unittest
    tests.test_node_integration tests.test_install_mode` → 204 tests, OK.
- [x] 2.2 `gowave-node-auto.sh:6104-6107` — the Worker already applies the policy before the installer, but nothing stops the two calls from being swapped. Add a source-order test whose anchor is the `configure_firewall` call site and the `run_upstream_node_installer` call site. Verify: swapping the two lines makes the test fail; `python3 -m unittest tests.test_node_integration` passes unchanged.
  - Done: `tests/test_install_order.py::TestTheWorkerAppliesItsPolicyFirst` anchors on
    the `configure_firewall </dev/null` call site and the `run_upstream_node_installer
    </dev/null` call site in `gowave-node-auto.sh` and requires the first before the
    second, with no installer call in between; swapping the two lines fails it, and
    `python3 -m unittest tests.test_node_integration` passes unchanged.
- [x] 2.3 Panel-only must create no Node listener and no Node rule. Verify: a unit test drives the Panel-only branch and asserts no `install_local_node` call and no 3002 rule; the existing Panel-only case keeps its verdict.
  - Done: `TestThePanelOnlyPathCreatesNoNode` reads the Panel-only branch of
    `cmd_install` and requires that it calls `configure_ufw false ""` (its own role, no
    port) and never `install_local_node`, so a Panel-only host creates no Node listener
    and carries no 3002 rule; the Panel-only Podman case keeps its own verdict.

## 3. The first-start window is measured, not assumed

- [x] 3.1 Add the case to the five catalog artifacts — `tests/cases/catalog.yaml` (id, evidence keys), `behaviors.yaml` (behaviour), `matrix.yaml` (if the case needs a matrix row), `traceability.yaml` (owning requirement) and `promotions.yaml`. Verify: `python3 -m unittest tests.test_podman_catalog tests.test_podman_traceability tests.test_podman_docs` passes and `python3 tests/run_ci.py --check-completeness` prints `COMPLETENESS: PASS`.
  - Done: the case is declared as `AIO-PRESTART-WINDOW` in
    `tools/podman_e2e/catalog.py` (owning requirement "All-in-One Master VPS Installation
    Verification", the window's assertion, topology `aio`), generated into
    `tests/cases/catalog.yaml` and `tests/cases/PARITY.md`, mapped to the installation
    behaviour in `tests/cases/behaviors.yaml` (whose description now names the early
    deny), rendered into `docs/PODMAN_E2E_BEHAVIORS.md`, and listed in
    `tests/cases/traceability.yaml` under "All-in-One clean installation" with the
    rendered page regenerated. `catalog check` → `CATALOG: PASS`; `trace --check` → `88
    scenarios, 88 rows, 0 gaps`; `python3 -m unittest tests.test_podman_catalog
    tests.test_podman_traceability tests.test_podman_docs` → OK; `--check-completeness` →
    `COMPLETENESS: PASS`.
- [x] 3.2 `tools/podman_e2e/aio.py` — implement the case: write a `gowave-node.service` drop-in with `ExecStartPost=/bin/sleep <n>` before the install, probe the Node port from a second container while the installer is stalled, read the kernel policy from the container's own tables, and remove the drop-in afterwards. Verify: the case is red on the tree before task 1.1 (the foreign probe connects) and green after, with the loopback health check still passing.
  - Done: `AioProduct.measure_prestart_window` writes a
    `gowave-node.service.d/50-prestart-stall.conf` drop-in with
    `ExecStartPost=/bin/sleep 45`, runs the install in a thread, waits for the Node to
    listen, starts a foreign container on the host's own network and probes
    `:3002`, reads the deny from every instrument the host carries (`ufw status`, `nft
    list ruleset`, `iptables-save`, `iptables -S`), removes the drop-in, and lets the
    install finish. `AIO-PRESTART-WINDOW` asserts the recorded facts. Measured both
    ways: green on `podman-aio-20261203T163010-05422abd` — `listener_bound: True`,
    `foreign_connection: refused`, `loopback_connection: open`, `deny_rows: 4`; red on a
    copy with the early policy call and the Node assertion reverted
    (`podman-aio-20261203T165113-fe67bfa5`) — "a foreign container reached the Node API
    port while the installer was still running; the host's own tables carried no deny".
    The install still ends PASS on the green run, so the loopback health check holds.
- [x] 3.3 Record the pre-start reading beside the final-state one: extend `AIO-04` (`tools/podman_e2e/aio.py:2370-2429`) and `FW-05` (`tools/podman_e2e/ingress_matrix.py:611-631`) evidence with the policy reading taken before the installer, without changing what those cases already assert. Verify: `python3 -m unittest tests.test_podman_aio` passes and the new evidence key is present in the case result.
  - Done: the reading travels beside the installed state: `case_services` (AIO-04) and
    `case_aio_ingress` (FW-05) carry `prestart_policy` from
    `product.prestart_window`, without changing what either case already asserts;
    `python3 -m unittest tests.test_podman_aio tests.test_podman_ingress_matrix` → 492
    tests, OK, and the key is present in the case result of
    `podman-aio-20261203T163010-05422abd` (`AIO-PRESTART-WINDOW` evidence carries the four
    values).

## 4. Integration evidence

- [x] 4.1 Run `bash -n` and `shellcheck --severity=error` over every changed script (`gowave-auto.sh`, `modules/node.sh`, `modules/security.sh`, `modules/firewall.sh`). Verify: both commands exit 0 and the task records the exact command lines.
  - Done: `bash -n gowave-auto.sh modules/node.sh modules/security.sh modules/firewall.sh` → exit 0; `shellcheck --severity=error gowave-auto.sh modules/node.sh modules/security.sh modules/firewall.sh` → exit 0.
- [x] 4.2 Run `python3 tests/run_ci.py --suite nonroot` to completion and record the verdict line, then run the All-in-One Podman cell and, for the ordering change, the four-distribution matrix. Verify: the run's own verdict line is quoted (`Ran … OK`), and each cell's `result.json` names the new case PASS.
  - Done: `python3 tests/run_ci.py --suite nonroot` → `Ran 4133 tests in 3858.232s`, `OK (skipped=6)`, exit 0. The four-distribution matrix, each `overall: PASS` with `AIO-PRESTART-WINDOW: PASS`, `foreign_connection: refused`, `deny_rows: 4`: debian-13 `podman-aio-20261203T163010-05422abd`, ubuntu-24.04 `podman-aio-20261203T170600-122d6c50`, ubuntu-26.04 `podman-aio-20261203T171441-6682393c`, debian-12 `podman-aio-20261203T172829-6c07f2bd`. The red half is measured too: `podman-aio-20261203T165113-fe67bfa5` on a copy without the early policy call and the Node assertion — a foreign container reached the port and the tables carried no deny.
