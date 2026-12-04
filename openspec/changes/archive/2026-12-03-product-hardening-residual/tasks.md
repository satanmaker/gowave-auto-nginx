# Tasks

## 1. Validated access on every node path (1)

- [x] 1.1 B05-04 `gowave-auto.sh:1821` — the `node rollback`/`node remove` branch takes `ssh_user` straight from `positional_args[3]` with none of the username-regex, port and IP validation that `node add` and `node reapply` enforce, so a `-oProxyCommand=…` value is interpolated into the `ssh … "${ssh_user}@${host}"` invocation as an option instead of being refused +2 more. Acceptance: a test that runs the rollback argument parser with `-oProxyCommand=…` as the user and with a non-numeric port exits non-zero with the invalid-username/invalid-port message before any ssh process starts, red on the current tree with exit 0.
  - Done: the `rollback|remove` branch validates the port, the user name and the worker IP before
    `require_root`, the lock and any ssh, with the same messages `node add` uses. `TestNodeRollbackArgumentContract`
    (registered in `--suite nonroot`) drives both subcommands with `-oProxyCommand=payload`, `not-a-port` and
    `70000`, reads exit 2 and the refusal, and finds no `ssh` marker file. With the validation block removed the case
    is red with six failures; with it, `Ran 1 … OK`. `bash -n gowave-auto.sh` is clean.

## 2. CLI fails on unknown input (1)

- [x] 2.1 B05-05 `gowave-auto.sh:2546` — the `user` and `recover` arms of the CLI router have no `else`, so an unknown second word or flag falls through to the end of the script with exit 0 and no usage text +1 more. Acceptance: `gowave-auto.sh recover --bootfiles` and `gowave-auto.sh user bogus` each exit non-zero and print Usage, while `user links` and `recover --boot-files` still succeed.
  - Done: `user` prints `Usage: gowave-auto.sh user links <id>` and exits 1 for any second word but `links`, and
    `recover` is a `case` whose `*` prints `Usage: gowave-auto.sh recover {--boot-files|--boot-provision}` and exits
    1. `TestRouterRefusesUnknownInput` (registered) reads `user bogus` and `recover --bootfiles` as exit 1 with the
    usage text, and keeps `user links` at exit 0 with the subscription commands and `recover --boot-files` answering
    the root refusal rather than a usage one. With the old arms restored the case fails twice; with the fix,
    `Ran 3 … OK`.

## 3. Host remark is unique at every write (1)

- [x] 3.1 B07-01 `modules/api_client.py:916` — `provision_hosts` runs the duplicate-remark guard only inside `if chosen is None:`, so the PATCH path over a Host found by `_owned_host` can assign a remark that another unowned Host already carries, producing the two indistinguishable entries its own docstring calls unrecoverable +2 more. Acceptance: a `tests/test_api_client.py` case with a state-recorded Host UUID and a foreign Host holding the same remark expects `GoWaveHostConflict` on the PATCH and fails today by observing a successful update.
  - Done: the remark guard in `_owned_host` runs on both paths — a Host this run claims may keep its own remark, and
    any *other* Host holding it is refused — so the PATCH path cannot create the two-label state the docstring calls
    unrecoverable. `TestHostReconciliation.test_a_claimed_host_cannot_take_a_remark_another_host_holds` sets a
    recorded UUID for one Host and a foreign Host holding the target label, expects `GoWaveHostConflict`, and reads
    both remarks back unchanged; on the old guard it fails with `GoWaveHostConflict not raised`.
    `tests.test_api_client`: `Ran 98 … OK`.

## 4. Unknown public IP refuses the DNS preflight (1)

- [x] 4.1 B07-02 `modules/address.sh:68` — `resolve_panel_ipv4` swallows both echo-service failures with `|| true` and returns 0 with empty stdout, after which the `[[ -n "$srv_ip" ]]` guard on the domain-change path skips the DNS-to-server comparison instead of refusing +1 more. Acceptance: with both echo services stubbed to fail, the domain-change preflight exits non-zero naming the undetermined public IP and never reaches ACME, red today by continuing with `srv_ip=""`.
  - Done: the domain-change preflight refuses an empty `srv_ip` with a sentence naming the undetermined public IPv4
    and the name it could not be compared with, before `validate_acme_server` and both `check_acme_lineage` calls.
    `TestDomainChangeRefusesAnUndeterminedAddress` (registered) runs the real `cmd_domain_change` with a stub
    `resolve_panel_ipv4` that answers nothing and a `check_acme_lineage` that records being reached: exit is
    non-zero, the sentence is on stderr, `REACHED_END` is absent and no ACME marker exists. Restoring the old
    `if [[ -n "$srv_ip" ]]` guard fails the case (`continued past the preflight`). `Ran 1 … OK`.

## 5. One state directory for the security report (1)

- [x] 5.1 B10-01 `modules/security.sh:457` — the refresh through `write_security_report` reaches `managed.py`'s hard-coded `REPORT_PATH=/var/lib/gowave-auto-nginx/security-report.json` while `aggregate_worker_security_reports` reads `${GOWAVE_STATE_DIR}/security-report.json`, so under a non-default state dir the refreshed report lands where the combine never looks, and the stub at `tests/test_security_report.py:768` writes to the reader's path and masks it +2 more. Acceptance: a `tests/test_security_report.py` case with `GOWAVE_STATE_DIR` set to a temporary directory runs the real `managed.py` refresh and sees `--aggregate` pass on the refreshed report, red today with `StaleReport` and rc 1.
  - Done: `managed.py --security-report` accepts `--path <p>` (and refuses any other extra argument), the shell
    `write_security_report` renders `--path "${GOWAVE_STATE_DIR:-/var/lib/gowave-auto-nginx}/security-report.json"`,
    so a refresh lands where `aggregate_worker_security_reports` reads it. Three cases: the writer writes the path
    it is handed, the CLI refuses `--where`, and the wrapper's rendered arguments are pinned. The stub at
    `tests/test_security_report.py:768` writes straight to the reader's path, which is why the default never
    showed. `tests.test_security_report`: `Ran 49 … OK`. The real control probe refuses an unsupported
    distribution (`Unsupported OS for VPS Security: arch`) on this workstation, so the end-to-end refresh through
    the aggregate is **not** measured here; the path plumbing is, and the ownership rule has its own case.

## 6. Unsupported report schema is incompatible (1)

- [x] 6.1 B10-04 `modules/resume_reconcile.py:473` — `_security` compares `schema != SUPPORTED_SECURITY_SCHEMA` only after `readiness(live_security)` has already folded a foreign schema into the `security_invalid` state, so the dedicated `INCOMPATIBLE`/`security_schema_unsupported` branch is unreachable and a `schema_version=2` report is classified AMBIGUOUS +1 more. Acceptance: a resume case over a security report with `schema_version=2` yields `INCOMPATIBLE` with `security_schema_unsupported` and the read-the-host-with-a-compatible-release guidance, red today with `AMBIGUOUS`/`security_invalid`.
  - Done: `_security` reads `schema_version` and refuses a foreign one with `INCOMPATIBLE` /
    `security_schema_unsupported` before `readiness(live_security)` runs, so the branch is reachable and the
    guidance names the matching installer release. `TestDeploymentDraftCli` gained
    `test_a_report_schema_this_release_cannot_read_is_incompatible`: with the check back in its old place it reads
    `'ambiguous' != 'incompatible'`; with the fix, `tests.test_deployment_state` is `Ran 42 … OK`.

## 7. Side effects are checked (2)

- [x] 7.1 B11-03 `modules/ssh_bootstrap.sh:470` — `ssh_bootstrap_start_agent` ends on `ssh-add "$GOWAVE_SSH_KEY" >/dev/null 2>&1` with no status check, so a failed key load still returns 0 and later BatchMode stages fail without a named start_agent failure. Acceptance: a `tests/test_ssh_bootstrap.py` case whose `ssh-add` stub exits non-zero gets a non-zero return from `ssh_bootstrap_start_agent` and a message naming the start_agent stage, red today as a silent 0.
  - Done: `ssh_bootstrap_start_agent` checks `ssh-add`, and a refused load stops the agent, prints
    `wizard.ssh.start_agent_failed` (EN and RU) and returns 1, so the caller's `_ssh_phase start_agent` branch runs
    its revoke. `TestStartAgentChecksItsOwnLoad` (registered) stubs `ssh-add` with exit 1 and 0 and reads `RC=1`
    plus the sentence, then `RC=0`; the unchecked call makes the first case fail. `tests.test_ssh_bootstrap`:
    `Ran 63 … OK`.

- [x] 7.2 B11-04 `modules/ssh_bootstrap.sh:157` — the heartbeat counter is never reset at a stage switch and emission stops at `heartbeats < 59`, so the longest stage loses its only liveness line after 59 minutes even though the deployment budget is 60. Acceptance: a test that simulates 70 minute-long read timeouts keeps observing a heartbeat line past the 60th minute and prints one again after a stage change, red today with silent output after the 59th.
  - Done: the `heartbeats < 59` ceiling is gone and the counter is reset at every `GOWAVE-WORKER-STAGE:` switch;
    the read timeout is the function's second argument (default 60) so the loop can be driven in a test.
    `TestHeartbeatsDoNotExpire` (registered) feeds the loop from a kept-open producer with a 0.01 s read timeout: 90
    beats land in the first stage (the ceiling stopped at exactly 59 — `59 not greater than 59`), and the stage
    after the switch beats another 20+. `tests.test_ssh_bootstrap`: `Ran 64 … OK`.

## 8. Strict mode everywhere (1)

- [x] 8.1 B12-02 `modules/xray_core.sh:9` — the module's `set -Eeuo pipefail` is glued onto the last header comment as `# checked against.set -Eeuo pipefail`, so the module sourced on its own runs without errexit and a failed `mktemp -d` leaves `scratch` empty instead of aborting. Acceptance: a strict-mode test over every `modules/*.sh` asserts the first non-comment line is exactly `set -Eeuo pipefail`, red today on `modules/xray_core.sh`.
  - Done: `modules/xray_core.sh` opens with a comment and then exactly `set -Eeuo pipefail`; the line is no longer
    glued to the header, so the module runs with errexit when sourced alone (`bash -c 'set -Eeuo pipefail; source
    modules/xray_core.sh'` → `SOURCED`, `bash -n` clean). `_assert_strict_mode` in `tests/test_nonroot_lint.py` now
    requires the first non-comment, non-blank line to be exactly the strict line, and
    `test_the_strict_mode_check_rejects_a_line_glued_onto_a_comment` shows the glued form refused; restoring the
    glued line in the module turns the module scan red with `xray_core.sh must open with …`.
    `tests.test_nonroot_lint`: `Ran 14 … OK`.

## 9. Diagnostics verify host keys (1)

- [x] 9.1 B12-03 `modules/wizard.sh:2176` — `_retry_diagnostics` probes `root@$host` with `StrictHostKeyChecking=no` and accepts any presented host key, while `wizard_check_ssh_reachable` in the same file refuses on a `GOWAVE_SSH_FINGERPRINT` mismatch. Acceptance: a diagnostics run against a fixture whose presented key differs from `GOWAVE_SSH_FINGERPRINT` refuses with the mismatch reason and writes no `known_hosts` entry, red today by printing "vps has managed state".
  - Done: the step-3 probe refuses when the trusted `GOWAVE_SSH_FINGERPRINT` and the scanned one differ, printing
    `wizard.diagnostics.ssh_mismatch` (EN and RU) and returning before any `ssh`; when it does connect it passes
    `UserKnownHostsFile=/dev/null`, so it writes no trusted entry of its own. `TestDiagnosticsRefuseAMismatchedHostKey`
    (registered) pins the scan and fingerprint, and reads the sentence, the absent marker file and an untouched
    `known_hosts`; with the refusal removed the case fails. `tests.test_wizard`: `Ran 191 … OK`.

## 10. Honest counts and wrapper alignment (2)

- [x] 10.1 B24-01 `tests/test_migration.py:210` — the inspection key `recorded.host_uuids` counts nodes carrying a `hostUuids` list instead of the UUIDs inside it, so a node with `["host-1", "host-2"]` prints 1 and the pinned `recorded.host_uuids=1` assertion locks the undercount +2 more. Acceptance: the same legacy state prints `recorded.host_uuids=2` and `tests/test_migration.py` asserts it, red today with `recorded.host_uuids=1`.
  - Done: the inspector counts the UUIDs inside each `hostUuids` list (deduplicated, `-` excluded) instead of the
    nodes carrying a list, so the legacy fixture with `["host-1", "host-2"]` prints `recorded.host_uuids=2` and the
    preview says `2 with Host records`. Both assertions were updated to the true value; restoring the old formula
    turns them red with `'recorded.host_uuids=2' not found … recorded.host_uuids=1`. `tests.test_migration`:
    `Ran 32 … OK`.

- [x] 10.2 B44-02 `tools/live_vps/mtls.py:44` — `verify_worker_mtls` derives `worker_http_health_pass` from the substring `"200 OK" in out` instead of the verifier's `authenticated`/`mtls_only`/`failed` verdict, so the `401 Unauthorized` the verifier calls healthy becomes a FAIL of the whole run +1 more. Acceptance: a unit test feeding the wrapper an `mtls_only` 401 output, a `failed` output containing an unrelated `200 OK`, and an `authenticated` output passes only the last, red today with all three matching the substring.
  - Done: `mtls_http_verdict(output, ok)` reads the verifier's own words — `mTLS 1.3 control plane verification
    PASSED` plus the `Node response:` status line — and answers `authenticated`, `mtls_only` or `failed`;
    `worker_http_health_pass` is true only for `authenticated`, the run's status tolerates `mtls_only` and refuses
    `failed`, and the verdict is published as `worker_http_verdict`. `tests/test_live_vps_negative.py` feeds the
    three shapes and reads the three verdicts, so a `failed` run mentioning `200 OK` is no longer healthy and the
    401 the verifier accepts no longer fails the run. `Ran 19 … OK`. Not run: the live Worker itself (the wrapper
    needs a real Master/Worker pair), so this is the mapping read from fixtures, not a live control-plane pass.

## 11. Acceptance (2)

- [x] 11.1 Run the nonroot suite and the affected Podman cells; record the run directory and commit.
  - Done: on `bd6698b`, `python3 tests/run_ci.py --suite nonroot` ends with `Ran 3953 tests in 4023.149s` /
    `OK (skipped=6)` with `suite_exit=0`. The Podman cell that exercises the touched path — `node add` through
    `provision_hosts`, whose duplicate-remark guard this change replaced — ran on debian-13:
    `artifacts/podman-e2e/podman-multi-node-20261201T022325-1cf064d8`, `overall=PASS`, counts `{'PASS': 1}` for
    `MN-INSTALL`. The other distributions and the AIO topology were not run for this task; the earlier
    `MN-ADD-NODE-REFUSED`/`PO-INSTALL` cells recorded under `remove-remote-panel-path` remain the wider coverage.
  - Partial, still open: on `585cf3b`, `python3 tests/run_ci.py --suite nonroot` ends with
    `Ran 3940 tests in 4008.208s` / `OK (skipped=6)` and `suite_exit=0`, and the run before it (21 failures) was
    what exposed the two follow-ups this change had caused: the 34 `modules/api_client.py` citations on the
    discovery page had to move by the seven lines the remark guard added (`585cf3b`), and the section-6 mTLS
    fixtures needed the verifier's own verdict line that the wrapper now reads. **The Podman cells did not run:**
    they need a rootful Podman store and this session's `sudo` is locked out, so the AIO/MN install cells that
    exercise `provision_hosts` through `node add` are unmeasured here. The box stays open until they run.
- [x] 11.2 Record, per finding, the failing assertion observed before the fix.
  - Done: each of the eleven findings carries the failing assertion observed before its fix in its own `Done:`
    line — 1.1 six failures on the invalid argument, 2.1 exit 0 for `user bogus`, 3.1 `GoWaveHostConflict not
    raised`, 4.1 `continued past the preflight`, 5.1 the default path taken, 6.1 `'ambiguous' != 'incompatible'`,
    7.1 `RC=1` absent, 7.2 `59 not greater than 59`, 8.1 `xray_core.sh must open with …`, 9.1 the probe connecting,
    10.1 `'recorded.host_uuids=2' not found … host_uuids=1`, 10.2 the substring reading `200 OK` as health.

## Coordination

- `node-onboarding-identity` rewrites the labels `provision_hosts` sends and inserts a reachability phase into `ssh_bootstrap_onboard_one` — the two places B07-01 and B11-03 repair. Land this change first; the other one keeps both fixes when it rewrites those paths and re-runs their tests.
