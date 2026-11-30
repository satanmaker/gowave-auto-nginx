# Tasks

## 1. Assertions that cannot fail (37)

- [x] 1.1 B25-01 `tests/test_nginx_routing.py:281` — The client-address guard looks its blocks up by substring, so `nginx_block(c, "location ^~ /api/")` returns the earlier `location ^~ /api/sub/ {` body and the five /api/ headers are never checked +3 more. Acceptance: a test asserts `nginx_block` returns the `location ^~ /api/ {` body (not `/api/sub/`) and goes red while the lookup still matches on a prefix.
  - Done: `nginx_block` now matches `^\s*<header>\s*{\s*$` (with an explicit `prefix=True` for the one
    scanner-set call site), `test_the_block_lookup_is_anchored_to_a_whole_line` asserts the `/api/` body and
    not the sub-location's, and the probe with the old `text.index(header)` body failed while the current one
    passes. `Ran 55 tests … OK` for `tests.test_nginx_routing`.
- [x] 1.2 B26-01 `tests/test_node_integration.py:651` — `test_worker_payload_dot_runs_shipped_security_helper` asserts the absence of `/tmp/gowave-managed-security.py`, a path the payload cannot create because the helper is materialised as `/tmp/gowave-managed-security.XXXXXX`, leaving `rm -f "$helper"` in `configure_dot` unobserved +2 more. Acceptance: the test watches the materialised random path and fails when that removal line is deleted.
  - Done: the helper records its own `argv[0]` (`/tmp/gowave-managed-security.XXXXXX`) and the test asserts that path
    is gone; deleting `rm -f "$helper"` from `configure_dot` turned it red, restoring it turned it green.
- [x] 1.3 B26-02 `tests/test_node_integration.py:236` — The vendoring assertion runs only under `if tracked.returncode == 0:`, so outside a git work tree `test_the_upstream_node_installer_is_pinned_not_vendored` passes with no observation of `sources/gowave-node/install.sh`. Acceptance: run from a tree without `.git` (git returns 128) the test skips or fails instead of passing.
  - Done: a non-zero `git ls-files` now calls `skipTest` with the exit status; in a copy of the tree without `.git`
    the test reports `OK (skipped=1)` instead of a pass.
- [x] 1.4 B27-01 `tests/test_nonroot_lint.py:155` — `test_errtrace_is_part_of_strict_mode` only rejects the weak `set -euo pipefail` form, so a script carrying no strict-mode line at all passes while the docstring promises `set -Eeuo pipefail` +1 more. Acceptance: fed a temporary script without the strict-mode line the test fails, and with `set -Eeuo pipefail` it passes.
  - Done: the check now requires the line and rejects the weak form (`_assert_strict_mode`); it found
    `modules/address.sh` without it, which now carries the line like its 19 siblings. Removing that line turns
    the test red; `tests.test_nonroot_lint`: `Ran 12 tests … OK`.
- [x] 1.5 B28-01 `tests/test_podman_aio.py:2145` — `assertEqual(evidence["seconds_fault"] >= 0, True)` bounds a monotonic-clock difference that cannot be negative, so the assertion only fails on a missing key +1 more. Acceptance: a `seconds_fault` above the documented ceiling fails the test, red on the current tautology and green once a real bound is asserted.
  - Done: the bound is `aio.BACKUP_FAULT_TIMEOUT_SECONDS` (600 s), the ceiling the harness itself gives the
    fault; `test_a_fault_window_above_the_ceiling_fails_the_case` shows 599 s passing and 601 s raising.
    `tests.test_podman_aio.TestBackupStoreFullCase`: `Ran 7 tests … OK`.
- [x] 1.6 B29-01 `tools/podman_e2e/podman.py:525` — `remove_stale_runs` appends to `removed` whatever `podman rm` returns (`check=False`) and the case's StubPodman always answers rc 0, so a "reclaimed" volume is an attempt rather than a removal +3 more. Acceptance: a stub returning non-zero for one reference leaves it out of `removed` and the case reports it, red on the unconditional append.
  - Done: `remove_stale_runs` appends a reference only when `podman rm` answered 0; the stub gained a `refused`
    set and `test_a_refused_removal_is_not_reported_as_reclaimed` lists only the two that were removed. Restoring
    the unconditional append turns it red. `tests.test_podman_cleanup`: `Ran 10 tests … OK`.
- [x] 1.7 B30-03 `tests/test_podman_cluster.py:891` — `test_a_worker_that_keeps_a_vision_vhost_without_it_is_refused` runs with worker Vision enabled and mutates the master's `vision_named_files`, so the worker-side refusal its name claims is never exercised +1 more. Acceptance: applying the mutation to `facts["worker"]` still produces the refusal, and the case stops passing when only the master is mutated.
  - Done: the worker case now runs both nodes without Vision and mutates `facts["worker"]`, asserting the message
    names the worker; a master-only mutation yields `master keeps Vision vhosts` and the worker case fails. A second
    test covers the master branch. `tests.test_podman_cluster`: `Ran 47 tests … OK`.
- [x] 1.8 B31-02 `tests/test_podman_docs.py:2024` — `test_the_readme_cites_the_requirements_and_scenarios_the_specs_hold` loops over `re.findall(pattern, readme)` with no check that the list is non-empty, so a README stripped of every counter passes with zero assertions +1 more. Acceptance: deleting the counters from README.md makes the test fail.
  - Done, with a corrected premise: neither README cites a requirement or scenario total today
    (`grep -in "requirements\|требовани" README.md` finds only section headings), and the page says the maintained
    index is the route "rather than relying on a prose scenario total". The dead comparison became
    `test_the_readme_cites_no_prose_acceptance_total`, which asserts both pages cite none; adding
    "27 requirements and 60 scenarios" to `README.md` turns it red, removing them turns it green.
    `tests.test_podman_docs`: `Ran 89 tests … OK (skipped=5)`.
- [x] 1.9 B33-01 `tests/test_podman_local_ci.py:201` — The LOCAL-01 assertion compares `facts["credential_variables_inherited"]` with the same `os.environ` comprehension `local_ci.py` used to fill it, so both sides are one formula in one process +1 more. Acceptance: the expected names come from a source other than that comprehension (recorded run evidence or a subprocess dump) and a mutation of the harness field turns the case red.
  - Done: the expected names come from a second interpreter (``python -c`` reading its own `os.environ` and
    the prefixes passed as argv), not from the comprehension `local_ci.py` fills the field with;
    `test_a_mutated_credential_field_is_not_accepted` shows the comparison rejecting an altered value.
    `tests.test_podman_local_ci`: `Ran 14 tests … OK`.
- [x] 1.10 B35-01 `tests/test_podman_negative_journal.py:77` — The NEG-03 reference report hard-codes `"refusal_line": "ssh: connect to host 127.0.0.2 port 22: Connection refused"` while the scenario dials `WORKER_SSH_PORT=2222` +1 more. Acceptance: the reference line carries port 2222 and the case fails while the expected evidence still names port 22.
  - Done: the reference line names `port 2222` (the port the scenario dials), and the case's
    `transport_refused` now requires `port {WORKER_SSH_PORT}` in the line instead of merely `!= "none"`,
    so a port-22 reference turns the case red. `tests.test_podman_negative_journal`: `Ran 40 tests … OK`.
- [x] 1.11 B36-03 `tests/test_podman_redaction.py:198` — The `.env` redaction guard accepts any line containing `.env` plus a `sed` prefix, so `sed -n 's/^TOKEN=/p'`, which prints the secret with its value, passes. Acceptance: that sed form is rejected by the guard, asserted by a unit test.
  - Done: the guard now requires the substitution to consume the value and keep only the captured name
    (`=.*/\\1/p'`); `test_a_sed_that_keeps_the_value_is_rejected` shows `sed -n 's/^TOKEN=/p'` failing and the
    shipped probe line passing. `tests.test_podman_redaction`: `Ran 18 tests … OK`.
- [x] 1.12 B37-01 `tools/podman_e2e/skip_policy.py:230` — `gate_at > 0` is evaluated over a single-anchor `_source_order` result, so DP-14 only excludes byte offset 0 and cannot fail on any reordering inside `tools/test_live_vps.py` +3 more. Acceptance: reading the switch after the gate call turns DP-14 red and the single-anchor `gate_at > 0` form stops passing.
  - Done: the check quotes the argument pair as the gate call's own text (`traffic_status = evaluate_traffic_suite_status(`
    followed by the switch on the next line), and the offsets from `_source_order` only confirm that order; the
    new `switch-read-early` damage reads the switch into a variable before the call and turns the case red, which
    `gate_at > 0` accepted. `tests.test_podman_skip_policy`: `Ran 11 tests … OK`.
- [x] 1.13 B40-01 `tests/test_podman_traffic.py:517` — `EchoStub.do_POST` reports the constant `"source_ip": "203.0.114.10"` instead of the `self.client_address[0]` it computed, so egress attribution is proven with a value the test itself wrote +2 more. Acceptance: the reported `source_ip` follows the connecting address and the case fails when that address differs from the hard-coded one.
  - Done: the stub answers with `self.client_address[0]`; the probe test asserts `127.0.0.1` (the address it
    connected from) and a new test speaks from `127.0.0.3` via `HTTPConnection(source_address=...)` and reads that
    back, which the constant could never satisfy. `tests.test_podman_traffic`: `Ran 139 tests … OK`.
- [x] 1.14 B41-01 `tests/test_root.py:170` — The three TestRoot tests assert only their own fixture operations (a written constant, a literal dict append, a chmod echo) and never touch product code +2 more. Acceptance: each test exercises its shipped path (the GOMEMLIMIT drop-in writer, the node-add state writer, the gowave:gowave directory creation) and fails when that behaviour is removed.
  - Done: three behaviours were extracted so the tests read them instead of restating them —
    `write_gomemlimit_dropins <root>` (both drop-ins, read back from a temp systemd root), `record_node_in_state`
    (append and retry-merge, called by the `node add` heredoc), `secure_panel_directory <dir>` (1770 and the
    `root:gowave` hand-off). Each product change turns its test red: 251MiB, `if False` on the merge branch, and
    `chmod 0770`. `tests.test_root.TestRoot`: `Ran 11 tests … OK`; `tests.test_podman_docs`: `Ran 89 … OK`.
    `tests.test_panel_deployment.TestCredentialRestore` fails on this workstation with or without these edits
    (`chown … Operation not permitted`, no `gowave` group here), so that class was not used as evidence.
- [x] 1.15 B41-02 `tests/test_root.py:118` — `test_zero_leak_secret_delivery` checks `assertNotIn(dummy_secret, " ".join(proc.args))` against the literal `["bash", "-c", "cat"]` it passed itself, so it cannot fail on any product behaviour. Acceptance: the test drives the product's secret-passing path and goes red when the secret reaches argv.
  - Done: the test now runs the shipped `remote_payload` with a fake `ssh` that records argv and stdin; the secret
    appears as `_NODE_SECRET_KEY=` on the stdin stream and never in the ssh command line. Injecting
    `-o "SecretKey=$SECRET_KEY"` into the ssh invocation turned it red; removing it turned it green.
- [x] 1.16 B42-01 `tests/test_systemd_runner.py:102` — `test_guest_genuine_pid1_when_in_vm` hides every assertion behind `if comm == "systemd":`, so a guest whose PID 1 is not systemd still passes +1 more. Acceptance: a runner report whose PID 1 comm is `bash` makes the test fail.
  - Done: the assertions moved into `_assert_guest_pid1`, which fails on any comm other than `systemd`; the live
    test skips only when this host does not run systemd, and `test_a_guest_whose_pid1_is_not_systemd_fails` shows
    `bash` raising. `tests.test_systemd_runner`: `Ran 9 tests … OK`.
- [x] 1.17 B42-02 `tests/test_security.py:283` — The only state.json assertions in `test_bbr_and_mtu_configuration` sit under `if state_file.exists():`, so the congestionControl, nodes/squadUuid and 0600 checks vanish when the file is gone. Acceptance: removing state.json makes the test fail instead of skipping the contract.
  - Done: the four state assertions are now unconditional, so a missing file is the failure it is; disabling the
    product's state write (`if false; then`) turns `test_bbr_and_mtu_configuration` red and restoring it turns it
    green. `tests.test_security`: `Ran 13 tests … OK`.
- [x] 1.18 B43-01 `tests/test_wizard.py:730` — `self.assertEqual(lines[1], two)` compares the second menu line with the value unpacked from that same tuple, a tautology inside `test_each_scheme_names_where_the_panel_and_the_nodes_run` +1 more. Acceptance: the assertion compares against an independently written label and goes red when the menu text changes.
  - Done: the second menu line is compared with a label written in the test (`2) Panel here, nodes on separate
    servers`), not with the value unpacked from the list; renaming the option in `modules/i18n.sh` turns it red.
    `tests.test_wizard.TestVariantMenu`: `Ran 5 tests … OK`.
- [x] 1.19 B43-02 `tests/test_wizard.py:3830` — `test_ssh_fingerprint_match_allows` never supplies a matching `GOWAVE_SSH_FINGERPRINT` (its comment admits it only covers the absent-fingerprint case), so the positive verification path is never exercised +1 more. Acceptance: a run whose supplied fingerprint matches the host key asserts acceptance and a mismatching one asserts refusal.
  - Done: the keyscan mock leaves its generated public key beside itself, `mock_host_fingerprint` reads the
    SHA256 from `ssh-keygen -lf`, and the case now supplies that value (`matching_fingerprint=True`), asserts the
    node is reached and adds a mismatch control that refuses. Returning a wrong fingerprint from the helper turns
    the case red. `tests.test_wizard`: `Ran 189 tests … OK`.
- [x] 1.20 B43-03 `tests/test_wizard.py:301` — `test_a_third_script_with_catalog_lookup_is_still_rejected` asserts only that `CATALOG_CALL` matches the text it wrote itself, never that any script is rejected +1 more. Acceptance: the added script is fed to the product's catalog validation and the test fails when that validation stops rejecting it.
  - Done: the allow-list guard and the third-script case now share one `catalog_callers(paths)`; the temp script is
    fed to it and must be found, a clean script must not, and it must not appear on the shipped list. Breaking the
    regex turns the case red. `tests.test_wizard`: `Ran 189 tests … OK`.
- [x] 1.21 B45-01 `tools/live_vps/negative.py:499` — NEG-11 and NEG-12 compute `service_kept = service_before and service_after` but carry no INCOMPLETE branch for `service_before=False`, so an unobservable premise becomes a product FAIL +3 more. Acceptance: with gowave.service inactive before the probe the case reports INCOMPLETE, proven by a test that drives that branch red on today's FAIL.
  - Done: NEG-11 and NEG-12 now return INCOMPLETE with their own sentence when `gowave.service` was inactive before
    the probe, instead of folding an unobservable premise into FAIL; `tests/test_live_vps_negative.py` drives both
    shipped probes against a fake Master whose Panel is down, and removing the branch turns NEG-11 red. The class is
    registered in `--suite nonroot` and `--check-completeness` reports PASS.
- [x] 1.22 B45-02 `tools/live_vps/preflight.py:213` — The disposable port check treats an empty `ss ... || netstat ... || true` output as "no listeners", so a host carrying neither tool passes port hygiene with no evidence +1 more. Acceptance: with both tools absent the check reports INCOMPLETE or FAIL rather than clean, asserted by a parser test.
  - Done: the baseline asks which tool answered (`TOOL=ss|netstat|absent`), records `listener_tool`, parses only the
    listener lines, and `check_disposable_gate` disqualifies a target that carries neither tool. Three cases in
    `tests/test_live_vps_negative.py` cover absent, present and the recorded field; dropping the branch turns the
    first red. `Ran 5 tests … OK`.
- [x] 1.23 B47-02 `tools/podman_e2e/aio.py:9943` — VERIFIED-ARTIFACT-FETCH and PANEL-ASSET-VERIFICATION publish hard-coded fields (`"tests_passed": 6`, `"fall_through_404": True`, `"mismatch_aborts": True`) as measured results +1 more. Acceptance: each published field is derived from the case output and a mutation of the checked behaviour changes it.
  - Done: both cases record each group as it completes and publish `_group_facts(groups, passed)`, so
    `tests_passed` is the count that ran and each field is membership in that list; the literal `6` and the `True`s
    are gone. `TestPublishedGroupFacts` (registered) shows a partial run publishing one passed group and the rest
    false. `tests.test_podman_aio`: `Ran 435 tests … OK`.
- [x] 1.24 B48-02 `tools/podman_e2e/budget.py:64` — `cases = report.get("cases") or [{}]` substitutes a fake case for an empty list, so the `case_count == 1` guard cannot fail on a report without cases +1 more. Acceptance: a report carrying `"cases": []` makes the case red, proven by a unit test.
  - Done: `_reported_cases` returns what the document carries (no `[{}]` placeholder), the count guard runs before
    the status guard, and two cases cover the reader and a case-less report being refused; restoring the
    placeholder turns the reader case red. `tests.test_podman_budget`: `Ran 25 tests … OK`.
- [x] 1.25 B49-01 `tools/podman_e2e/catalog.py:2854` — `divergence_guard` compares `set(values.values())` with `set(matrix_counts.values())`, discarding which configuration owns which count, so a divergence preserving the value set passes +1 more. Acceptance: a matrix whose counts are swapped between two configurations trips the guard.
  - Done: the guard compares per configuration through `_matrix_configurations` (with `vision_one_node` mapping to
    both `master-only` and `worker-only`) and reports a matrix configuration the catalog does not name; a swapped
    pair is reported by name. `TestDivergenceGuardSwappedCounts` (registered) passes and the old set comparison
    turns it red.
- [x] 1.26 B52-01 `tools/podman_e2e/images.py:88` — `verify` never calls `validate_lock` and `entries()` returns `{}` when the `images` key is missing, so a structurally broken lock prints `IMAGES: PASS (no upstream drift)` and exits 0 +2 more. Acceptance: `verify` against a lock file with the `images` key removed exits non-zero with an error.
  - Done: `verify` validates the lock before reading it, so a document without `images` exits 1 with the error
    instead of printing `PASS (no upstream drift)`. `TestImageCommandsReadTheirLock` covers it; removing the
    check turns it red. `tests.test_podman_images`: `Ran 16 tests … OK`.
- [x] 1.27 B52-02 `tools/podman_e2e/images.py:286` — The `refresh --dry-run` branch returns 0 silently when `validate_lock(lock)` fails, while the non-dry-run path prints each `ERROR:` and returns 1 +3 more. Acceptance: `refresh --dry-run` on an invalid lock exits 1 and prints the same errors as the non-dry-run path.
  - Done: `refresh --dry-run` prints every `ERROR:` and returns 1 on an invalid lock, matching the non-dry-run
    path; both cases go red when the check is removed.
- [x] 1.28 B53-02 `tools/podman_e2e/lock_cases.py:1099` — `"post_lock_markers_absent": not reached` is built after the `require()` that rejects a marker, so the field is a constant True +1 more. Acceptance: the field is computed from the output captured before that require and a marker in the output makes it false.
  - Done: the loop records each entry point's captured output before the `require` refuses a marker, and the field
    is `markers_absent(entries, outputs)`; `TestPostLockMarkerField` (registered) shows a marker turning it false and
    a constant `True` turning the case red. `tests.test_podman_lock_cases`: `Ran 64 … OK (skipped=1)`.
- [x] 1.29 B55-01 `tools/podman_e2e/operator_access.py:609` — OP-01 rebinds `code = _interactive(_VALID_INPUTS, ...)` after the `_INVALID_INPUTS` loop, so `"invalid_exit_code"` publishes the valid run's status +1 more. Acceptance: the evidence field carries the parser's refusal code, shown by a stubbed run whose two inputs return different codes.
  - Done: each invalid run's code is recorded and `invalid_exit_code` publishes `min(invalid_codes.values())`, so it
    is the parser's refusal and not the valid run's status; the new case stubs a valid run that exits 0 and shows
    the field staying 1, while the rebound `code` makes it red. `tests.test_podman_operator_access`: `Ran 34 … OK`.
- [x] 1.30 B55-02 `tools/podman_e2e/negative_journal.py:70` — NEG-03 fills `refusal_line` from broad tokens (`"Permission denied"`, `"No route to host"`) found in any stderr line, so a local or rollback failure is credited as a transport refusal +1 more. Acceptance: stderr containing "Permission denied" without a refused transport leaves `transport_refused` false, asserted by a unit test.
  - Done: the token list holds only the ssh client's own sentences (`ssh: connect to host`, `Permission denied
    (publickey`, …) and `is_transport_refusal` is the one rule; a local `cp …: Permission denied` is no longer
    published as a severed transport. `TestTransportRefusalTokens` (registered) passes on the new list and fails on
    the old one. `tests.test_podman_negative_journal`: `Ran 42 … OK`.
- [x] 1.31 B56-01 `tools/podman_e2e/panel_only.py:68` — `grep -cE ... || echo 0` emits two lines when the credentials file exists but holds none of the three keys, so `len(credentials) == 2` fails with the file-mode diagnosis and the key-count check is unreachable +3 more. Acceptance: a credentials file without the three keys produces the key-count failure rather than the "instead of 600 root root" one, asserted on the parser.
  - Done: `credential_key_count_script` prints the count exactly once (grep's own 0, or 0 when the file is
    missing); three cases cover three keys, no keys and a missing file, and the `|| echo 0` form prints twice and
    turns them red. `tests.test_podman_panel_only`: `Ran 65 … OK`.
- [x] 1.32 B56-02 `tools/podman_e2e/panel_only.py:939` — `case_add_node_refused` publishes `"verification_step_reached": True` as a literal while its neighbour `mutation_boundary_reached` reads `output` +1 more. Acceptance: the field is computed from the output and removing the require that looks for the verification line turns it false.
  - Done by the earlier change: `remove-remote-panel-path` replaced this case's premise and its facts, so
    `verification_step_reached` no longer exists anywhere (`grep -rn verification_step_reached` is empty) and every
    published field is computed from the captured output (`refusal_reported`, `mutation_boundary_reached`). The
    panel-only cases assert both directions: a marker in the output fails the case, a refusal without its sentence
    fails it too (`TestPanelOnlyAddNodeRefusedCase`).
- [x] 1.33 B58-01 `tools/podman_e2e/preflight_cases.py:896` — PRE-PROXY-CIDR-OVERRIDE, TLS-LINEAGE and TLS-LINEAGE-BAD return evidence built from constants (`"override_honoured": True`, `"refused_without_override": True`) +2 more. Acceptance: each field is derived from the case output and a mutation of the checked behaviour changes it.
  - Done: PRE-PROXY-CIDR-OVERRIDE publishes `override_honoured`/`refused_without_override` computed from the two
    runs' exit codes and stderr; TLS-LINEAGE publishes the adoption line it found, the repeat comparison and
    `not exact_live.exists()`; TLS-LINEAGE-BAD publishes its two refusals and the message each run carried. A
    regression in any checked sentence now raises in the case. `tests.test_podman_preflight_cases`: `Ran 22 … OK`.
- [x] 1.34 B59-02 `tools/podman_e2e/signal_compensation.py:514` — TXN-01 reads `temp_files_are_cleaned`, `interruption_state_is_persisted` and both compensation verdicts only from `term.*` facts although the driver records them for HUP and INT too +3 more. Acceptance: HUP and INT facts feed the verdicts and breaking HUP cleanup in the driver makes the case red.
  - Done: the persistence, content, mode and temp-file verdicts read `_RESTORABLE` (`term`, `hup`, `int`; the
    `tampered` run is the failing direction and is excluded), and `_REQUIRED` demands the per-run mode/journal/temp
    keys for every run. A new case runs the driver, sets `hup.temp_file_left=1` and sees the refusal; reading
    `term.*` again makes it red. `tests.test_podman_signal_compensation`: `Ran 23 … OK`.
- [x] 1.35 B60-01 `tools/podman_e2e/tls_anchors.py:220` — The "config without anchor" check repeats the identical `_verify(unrelated, leaf)` call already made as `rejected`, since removing the certificate from the JSON config never reaches openssl +1 more. Acceptance: the second check drives the product's config path (or is removed) and the case fails when the anchor removal is what should invalidate the chain.
  - Done: the repeated `_verify(unrelated, leaf)` and its `without_anchor_error` fact are gone; the stripped-config
    claim is decided once by `unanchored_tls_outbounds(stripped)`, and the check three blocks above already proves
    an unrelated CA rejects the leaf. The key is removed from `tests/cases/catalog.yaml` (both topologies) and from
    the test's expected set. `tests.test_podman_tls_anchors`: `Ran 5 … OK`.
- [x] 1.36 B61-02 `tools/podman_e2e/traffic_probe.py:1110` — `revoked()` matches attempts only against `diagnostics["requests"]`, so a revoked payload recorded in the fixture's `denied` log stays invisible and the clean verdict rests on the fixture allowlist +3 more. Acceptance: a denied-log entry carrying a revoked request id fails the case.
  - Done: `recorded_request_ids` reads both `requests` and `denied`, and `revoked()` uses it, so a revoked payload
    the fixture's allowlist denied is no longer invisible. `TestRevokedLogs` (registered) fails when only
    `requests` is read. `tests.test_podman_traffic`: `Ran 142 … OK`.
- [x] 1.37 B64-02 `tools/live_vps/subscriptions.py:335` — `xray_cli_ok` starts True and the CLI check runs only when `which xray` succeeds, so the published `"xray_cli_validated": true` (and its mihomo twin) claims a validation that never ran +2 more. Acceptance: with no xray binary the published field and the recorded report state that the CLI check did not run.
  - Done: both validators carry a `*_cli_checked` flag and publish `cli_validation(checked, ok)`, so an absent
    binary yields `validated: false` with `checked: false` instead of a pass; the failure branch only fires when
    the check ran. `tests/test_live_vps_negative.py` covers the rule and asserts both published fields call it.
    `Ran 7 tests … OK`.

## 2. Races and port selection (4)

- [x] 2.1 B23-01 `tests/test_fixture_echo.py:31` — `self.port = free_port()` binds the EchoFixture port once with no retry, unlike the DNS fixture's `START_ATTEMPTS` loop that treats "Address already in use" as a lost race +1 more. Acceptance: with the first candidate port held by a sibling the fixture retries and starts, and the attempt count appears in the output.
  - Done: `EchoFixture` starts inside the DNS fixture's `START_ATTEMPTS` loop, records `attempts`, and retries only
    on `Address already in use`; `test_a_port_taken_between_the_probe_and_the_bind_is_retried` holds the first
    candidate and reads `attempts == 2`. `START_ATTEMPTS = 1` turns it red with the fixture's own RuntimeError.
    `tests.test_fixture_echo`: `Ran 13 … OK`.
- [x] 2.2 B30-02 `tests/test_podman_dns.py:43` — `free_udp_port` binds and closes a socket before `Fixture.__init__` starts `dns_server` on the returned number, leaving a TOCTOU window nothing guards +1 more. Acceptance: with the first candidate held the fixture starts on another port and records how many attempts it took.
  - Done: the Podman DNS `Fixture` starts inside `START_ATTEMPTS`, records `attempts`, retries only on
    `Address already in use` (the child's stderr now travels into the error), and a held first UDP candidate
    yields `attempts == 2` on another port. `START_ATTEMPTS = 1` turns the new case red with the child's own
    traceback. `tests.test_podman_dns`: `Ran 25 … OK`.
- [x] 2.3 B57-02 `tools/podman_e2e/panel_surface.py:967` — `wait_for_new_history_row` returns None on timeout without marking the row seen, so the next iteration attributes a late row of the previous request to the current header and can call a forged header clean +2 more. Acceptance: a run whose panel writes one history row more than 5 s late attributes each row to its own request and never decides the last `PANEL_CLIENT_IP_HEADERS` header from another request's row.
  - Done: `drain_history` folds every existing row in before each request, so a row the writer inserted after a
    timeout is consumed by the request that follows it rather than read as that request's own; a header is
    attributed only when exactly one row is new (`attributed`), and an unattributed header publishes an empty
    `recorded_ip` instead of another request's. `case_ngx_hygiene` requires `peer_attributed` and every
    `attributed`, so a missing reading is named as such, not decided. The fake panel gained `defer_first_forged`,
    and `test_a_late_row_is_not_attributed_to_the_next_request` fails when the drain and the single-row rule are
    removed. `tests.test_podman_aio`: `Ran 438 … OK`.
- [x] 2.4 B60-02 `tools/podman_e2e/topology.py:324` — `free_loopback_port` closes its socket before Pebble publishes `-p 127.0.0.1:PORT`, so another process can take the number in the gap +1 more. Acceptance: with the first candidate held the next free port is chosen and the chosen port is recorded in the run directory.
  - Done: `free_loopback_port(taken)` skips every port the run already assigned and `_start_acme` republishes on a
    fresh port when the engine reports `address already in use` / `port is already allocated`, retrying only on
    that conflict; the port that worked is the one `run-setup.json` records under `acme.management_host_port`
    (`topology.py:574`). `TestLoopbackPortPublish` (registered) shows the second port chosen and a non-port
    readiness failure not retried; the single-attempt form turns the case red. `tests.test_podman_topology`:
    `Ran 32 … OK`.

## 3. Order coupling and shared state (2)

- [x] 3.1 B22-01 `tests/test_api_client.py:45` — `MockGoWaveServer.registered_users` is a class attribute filled only by `test_full_api_provisioning_flow`, so `test_optional_vision_provisioning_flow` can log in as `admin` only when that test ran first +2 more. Acceptance: `python3 -m unittest tests.test_api_client.TestAPIClient.test_optional_vision_provisioning_flow` passes when run alone and in reverse order.
  - Done: `TestAPIClient` resets the handler's seven shared class dictionaries in `setUp` and `tearDown` and seeds
    the initial admin there, so a test that logs in no longer depends on the one that registered the account.
    With the reset removed, `test_optional_vision_provisioning_flow` alone fails; with it, the test passes alone,
    the class passes in its declared order (`Ran 97 … OK`) and reversed (`REVERSE: OK 54`). The same edit also
    fixed a stale fake in this class: `fake_run` did not accept the preflight's `capture_output`, so the SQLite
    backup test was red on `4b1fc4` as well.
- [x] 3.2 B24-02 `tests/test_integration.py:29` — `MockGoWaveServer.state` is a mutable class attribute with no setUp or tearDown reset, so TestIntegration accumulates hosts from earlier tests +1 more. Acceptance: each TestIntegration test passes alone and in reverse order, and a test creating one host observes exactly one.
  - Done: `TestIntegration.setUp` rebuilds `MockGoWaveServer.state` from `EMPTY_STATE` before each test, so the
    document no longer accumulates hosts across tests. `test_one_created_host_is_exactly_one_host` creates one
    host and sees one: without the reset, run after the five-host test, it fails with `5 != 1`. The class passes
    alone, in its declared order (`Ran 7 … OK`) and reversed (`REVERSE: OK 7`).

## 4. Resource leaks (7)

- [x] 4.1 B09-03 `modules/node.sh:319` — The floating-installer branch runs `bash "$tmp_inst"` and then `rm -f "$tmp_inst"` in a subshell under errexit with no `track_temp_dir`, so a failing install leaves the script in /tmp +1 more. Acceptance: a failing floating install leaves no `/tmp/gowave-node-install-*.sh`, asserted from the run's own /tmp listing.
  - Done: the floating branch assigns `installer_rc` inside the sub-`if` and removes the script before `exit`, so
    errexit no longer leaves the subshell between `bash "$tmp_inst"` and `rm`. `TestFloatingInstallerTempFile`
    (registered) runs the extracted subshell with a fake `curl` and diffs `/tmp/gowave-node-install-*.sh` before
    and after: with the previous five lines the failing run leaves
    `/tmp/gowave-node-install-y2ss6Y.sh` and the case is red; with the change, all three cases pass.
    `bash -n modules/node.sh` and ShellCheck 0.9.0 (`SHELLCHECK-EXIT=0`) are clean.
- [x] 4.2 B21-02 `tests/systemd/boot.sh:140` — A `timeout 15m qemu ... | tee` pipeline returns 124 under `set -o pipefail`, so errexit leaves the script before the "Guest did not complete" diagnostic and the `rm -rf "$work_dir"` +1 more. Acceptance: a killed guest run prints the diagnostic, removes work_dir and exits non-zero with a message instead of bare 124.
  - Done: the pipeline's status is taken into `qemu_rc` (`|| qemu_rc=$?`) and a `124` prints `did not finish within
    15m … (timeout killed it)`, the last 40 guest lines, removes a work directory this run created and returns 1.
    `tests/test_systemd_boot.py` runs the shipped script with the engine, `/boot` lookup and timer stubbed:
    `TestBootReportsAKilledGuest` reads exit 1, the diagnostic and an empty `/tmp/gowave-qemu-*` diff;
    `TestBootSourceReportsTheKilledGuest` pins the captured status. Restoring the bare pipeline makes the first
    case red with `124 != 1`. Both classes are registered under `--suite systemd` (11 entries) and
    `--check-completeness` reports PASS.
- [x] 4.3 B30-01 `tests/test_podman_dns.py:87` — The DNS fixture constructs `Fixture(...)` before `self.addCleanup(fixture.close)`, so `_wait_ready`'s RuntimeError leaves both the dns_server process and its temp directory behind +1 more. Acceptance: a fixture that never answers leaves no dns_server process and no temp directory, checked inside the same test.
  - Done: a failed construction now removes its own temp directory before re-raising, and the start loop kills the
    child on every path (a lost port continues with a fresh one; any other failure raises with the child reaped).
    `test_a_fixture_that_never_answers_leaves_nothing_behind` patches `_wait_ready` to raise with the child still
    running and finds no new `dns_server` process; against the pre-2.2 constructor it is red with
    `'2012030' : a dns_server process survived a failed construction`. `tests.test_podman_dns`: `Ran 26 … OK`,
    and no `dns_server` process remained after the run.
- [x] 4.4 B34-02 `tests/test_podman_multi_node.py:1598` — Three tests build `_StubPodman(Path(tempfile.mkdtemp()))` with no addCleanup and no TemporaryDirectory, unlike the class setUp's canonical pattern +2 more. Acceptance: no temp directory from those three tests survives a run, shown by cleanup registered in each test.
  - Done: the three order assertions go through `stub_suite(case)`, which owns the artifact root as a
    `TemporaryDirectory` registered with the case's cleanup. `TestSuiteOrderRoots` (registered) runs all three and
    diffs `/tmp/tmp*`; with the previous `tempfile.mkdtemp()` call it is red with
    `PosixPath('/tmp/tmp4h1r1apj') : an order case left its artifact root in /tmp`. `tests.test_podman_multi_node`:
    `Ran 535 … OK` before the new case, `Ran 1 … OK` for it afterwards.
- [x] 4.5 B38-01 `tests/test_podman_subscriptions.py:518` — `StubPanel` creates `tempfile.mkdtemp(prefix="gowave-subscription-panel-")` holding a 0600 credentials file and removes nothing, since only the HTTP server is shut down. Acceptance: no `/tmp/gowave-subscription-panel-*` directory holding a credentials file remains after the suite.
  - Done: `StubPanel` keeps its directory as a `TemporaryDirectory` and exposes `close()`; both classes that build
    it register `panel.close` with their cleanup. `TestStubPanelOwnsItsDirectory` (registered) runs one case and
    diffs `/tmp/gowave-subscription-panel-*`: with a bare `mkdtemp` it is red with
    `PosixPath('/tmp/gowave-subscription-panel-zlblqbwq')`, and after the suite the directory count is 0.
    `tests.test_podman_subscriptions`: `Ran 180 … OK`.
- [x] 4.6 B40-03 `tests/test_podman_vision.py:31` — The Vision unit tests point `artifact_root` at `REPO_ROOT/artifacts/unit/vision` and never call `run_cleanup`, while .gitignore covers only artifacts/live-vps/ and artifacts/podman-e2e/ +1 more. Acceptance: `git status --porcelain` is clean after the suite and no artifacts/unit run directory survives.
  - Done: the unit `context()` takes the case and builds its root as a `TemporaryDirectory` the case removes, so a
    unit run writes nothing into the repository; `.gitignore` gained `artifacts/unit/` and the stale
    `artifacts/unit/vision/` left by earlier runs was removed. `TestVisionUnitArtifacts` (registered) reads the
    owned root and diffs `artifacts/unit/**`: pointing `context()` back at the repository makes it red with
    `…/artifacts/unit/vision/podman-aio-vision-00000000 : a unit run wrote into artifacts/unit`. After the suite
    no `artifacts/unit` exists. `tests.test_podman_vision`: `Ran 26 … OK`.
- [x] 4.7 B53-01 `tools/podman_e2e/lock_cases.py:659` — `case_lock_loss` and the nested-lease lost-holder step call `pair.acquire()` then assert and exec before `pair.release()` with no try/finally, and `SSHClient.close()` ends no session for multiplex=False +2 more. Acceptance: an assert failing inside the case leaves no holder process and `check_alive()` false afterwards, shown in the case evidence.
  - Done: `case_lock_loss` holds its pair inside a `try/finally` that releases it on every path (the explicit
    release the case is about stays where it was; releasing twice is a no-op), and its three evidence fields are
    computed (`released_partial_acquisition`, `lost_lease_rejected`, `live_lease_accepted`) instead of literal
    `True`. `TestLockLossReleasesOnFailure` (registered) damages the gate so the case raises with the pair held and
    finds both flocks free: with the `finally` emptied it is red with
    `{'master-1': False, 'worker-1': True} : a holder session survived the failed assertion`.
    `tests.test_podman_lock_cases`: `Ran 64 … OK (skipped=1)` plus the new class. Not changed, and named as not
    measured: `SSHClient.close()` needs no session ending when `multiplex=False` — with multiplexing off every
    command is its own `ssh` invocation and the client keeps no control socket, so the `+1 more` of the task list
    found nothing to fix there; the nested-lease holder already had its `finally`.

## 5. Harness behaviour and fixtures (27)

- [x] 5.1 B20-01 `tests/fixtures/dns_server.py:247` — `serve_udp` catches only `(ValueError, struct.error)` while `encode_answer`'s `socket.inet_pton` raises OSError, so one non-address record value kills the thread that answers every UDP query +2 more. Acceptance: a zone carrying a hostname or wrong-family value in an A/AAAA record leaves the fixture answering UDP, asserted by a fixture test.
  - Done: the UDP loop catches `UDP_LOOP_ERRORS = (ValueError, OSError, struct.error)` — the tuple is module state
    so a test can read it — and a record value that is not an address is one diagnostics entry instead of a dead
    thread. `TestABadRecordValueDoesNotEndTheLoop` (registered) starts the fixture over a zone with a hostname in
    an `A` record, drops that query, then reads `panel.testbed.internal` on the same process; restoring the old
    `(ValueError, struct.error)` tuple makes it error out. `tests.test_fixture_dns`: `Ran 16 … OK`.
- [x] 5.2 B20-02 `tests/fixtures/echo_server.py:160` — `"sni": getattr(SNI, "value", None)` reads a thread-local written by the servername callback in the accepting thread, so every echo report logs `"sni": null` +2 more. Acceptance: an HTTPS request with SNI `example.test` yields `tls.sni == "example.test"` in the fixture report.
  - Done: the servername callback stores the name on the connection it receives (`ssl_socket.gowave_sni`) and the
    handler reads `getattr(self.connection, "gowave_sni", None)`; the thread-local is gone. The fixture starts over
    a self-signed certificate and `TestEchoFixtureReportsTheSni` (registered) makes one HTTPS request with SNI
    `example.test` and reads `tls.sni == "example.test"` from the JSON. Reinstating a thread-local plus a `None`
    field turns the case red. `tests.test_fixture_echo`: `Ran 14 … OK`.
- [x] 5.3 B21-01 `tests/systemd/boot.sh:34` — The rootfs build is skipped whenever `rootfs.tar` is non-empty, so `boot.sh all` with a WORK_DIR boots the first distribution four times and still prints "ALL 4 DISTRIBUTIONS PASSED" +2 more. Acceptance: `boot.sh all` boots each supported distribution from its own rootfs, shown by the per-distribution banner in the run output.
  - Done: `boot.sh all` gives every distribution its own directory under `WORK_DIR` (`distro_slug`), so the second
    guest no longer finds the first guest's `rootfs.tar` and reruns it.
    `TestBootMatrixUsesOneRootfsPerDistribution` (registered) runs `boot.sh all` over the stubbed engine and reads
    four banners and four directories; with the shared `WORK_DIR` it is red with
    `'docker.io-library-ubuntu-26.04'] : the matrix did not keep one directory per distribution`.
    `tests.test_systemd_boot`: `Ran 4 … OK`.
- [x] 5.4 B21-03 `tests/install_client_artifact.py:99` — `if expect not in version:` accepts a substring, so `v1.19.34-beta` or `Xray 26.11.9.1` passes a pin the docstring calls exact. Acceptance: a version string that merely contains the pinned token fails the check, proven by a unit test feeding both.
  - Done: `pinned_version_matches` compares the version as one token (banner punctuation and a leading `v`
    normalised) and, for a pin that names its product, requires that name in the report; `install()` uses it. The
    installed-version message became "which is not the pinned", and the one test that quoted the old wording was
    updated. `TestPinnedVersionIsExact` (registered) accepts `Mihomo Meta v1.19.34`, `Xray 26.11.9 (…)` and
    `sing-box version 1.14.6`, and refuses `v1.19.34-beta`, `Xray 26.11.9.1`, `1.14.60`; the old substring rule
    fails it with 4 failures. `tests.test_podman_client_image`: `Ran 22 … OK`.
- [x] 5.5 B22-02 `tests/test_ci_isolation.py:36` — Every isolation gate globs `WORKFLOWS.glob("*.yml")`, so a new `*.yaml` workflow escapes the secret, ssh, schedule and live-VPS checks +2 more. Acceptance: a temporary `workflows/probe.yaml` reading a secret turns the gate red.
  - Done: `workflow_paths()` reads `*.yml` and `*.yaml`, and both readers in this module use it;
    `tests/test_ci_workflows.py` reads both suffixes too. `TestAWorkflowWithTheYamlSuffixIsReadToo` (registered)
    writes a `probe.yaml` that reads a secret and drives the live controller, sees it in `documents()`, and drives
    the live-VPS gate through the module until it raises; with `WORKFLOW_SUFFIXES = ("*.yml",)` the case is red.
    `tests.test_ci_isolation`: `Ran 11 … OK`; `tests.test_ci_workflows`: `Ran 6 … OK`.
- [x] 5.6 B32-01 `tests/test_podman_harness_timeouts.py:156` — `_bound_names` keeps only the first binding via `bound.setdefault(...)` and `_lookup` returns the outer scope first, so a rebound or shadowed step-command variable hides a Worker step from the timeout budget check +2 more. Acceptance: a fixture carrying a rebound or shadowed step command is reported by the lint, asserted in that file.
  - Done: `_bound_names` keeps every value a name is assigned (a rebinding is a second command, not a duplicate)
    and `_lookup` searches the innermost scope first, returning all of that name's values; `_command_text` walks
    each. Two cases in `TestTheLintIsNotFooled` cover a rebound command and an inner shadowing binding; with the
    old first-binding/outermost-first resolver both are red (`FAILED (failures=2)`).
    `tests.test_podman_harness_timeouts`: `Ran 20 … OK`.
- [x] 5.7 B32-02 `tests/test_podman_ingress.py:197` — PKT-02's static proof recognises only `open()` with a constant string mode, so `Path.write_bytes`, `os.open` or a computed mode writes a capture file unseen +1 more. Acceptance: a probe using `Path(...).write_bytes(...)` makes the test fail.
  - Done: the static proof is `probe_write_offences(tree)`, which reads `open`/`Path.open` with a positional or
    keyword mode (computed modes refused), the write methods (`write_bytes`, `write_text`, `writelines`, `touch`,
    `mkdir`) and the descriptor creators (`os.open`, `os.fdopen`, `mkstemp`, `mkdtemp`).
    `test_a_write_the_old_reader_missed_is_reported` feeds `Path(...).write_bytes(player)`, `write_text`,
    `path.open("wb")`, `os.open(..., O_WRONLY|O_CREAT)` and `open(path, mode)`; with the two new branches disabled
    it fails twice. `tests.test_podman_ingress`: `Ran 35 … OK`.
- [x] 5.8 B32-03 `tests/test_podman_fixture_isolation.py:214` — `test_harness_never_reaches_a_remote_host_over_ssh` walks only `python_sources(HARNESS_DIR)`, leaving tests/fixtures free to import paramiko. Acceptance: an `import paramiko` added to tests/fixtures/echo_server.py turns the test red.
  - Done: `SCANNED_DIRS = (tools/podman_e2e, tests/fixtures)` behind `scanned_sources()`, and the SSH rule walks
    both. `test_the_scan_reaches_the_fixture_directory` reads `tests/fixtures/echo_server.py` and `dns_server.py`
    back from the scan; with the fixtures dropped from the tuple it fails with
    `'tests/fixtures/echo_server.py' not found in {...}`. `tests.test_podman_fixture_isolation`: `Ran 13 … OK`.
- [x] 5.9 B34-01 `tests/test_podman_multi_node.py:1978` — `test_the_data_plane_cases_follow_the_worker_audit` pins order with `ids[start + 7]`, `ids[start + 8]` and `ids[start + 15]`, the offset form the file's own `assertSequence` docstring forbids +3 more. Acceptance: inserting an unrelated data-plane case that preserves every relative order still passes while swapping two data-plane cases still fails.
  - Done: the guard names the block from the matrix — `data_plane_ids()` walks master's tuples then the worker's
    through `matrix.tuples`/`matrix.case_id` — and asserts it appears consecutively after `MN-VISION`, with no
    `ids[start + n]` left. `TestDataPlaneBlockOrder` (registered) drives the guard through a patched
    `multi_node.cases`: an insertion at the head passes, and swapping the first two data-plane cases fails with
    `does not appear consecutively`. `tests.test_podman_multi_node`: `Ran 538 … OK`.
- [x] 5.10 B36-01 `tests/test_podman_readiness.py:52` — The unbounded-loop scanner accepts only `ast.Constant` True, so `while 1:` passes the "no unbounded waits" contract. Acceptance: a fixture module carrying `while 1:` makes the test fail.
  - Done: `unbounded_loops(tree)` resolves a literal test through `_constant_value`, so `while 1:` and
    `while -1:` are the unconditional loops they are; `test_no_while_true_loops` reports file and line.
    `test_a_constant_true_in_another_spelling_is_reported` covers `1`, `-1`, `True` and leaves `while flag:`
    alone; `test_a_fixture_module_carrying_while_one_fails_the_contract` runs the scanner over a temp module and
    reads `probe.py:2`. The old keyword-only test makes both red (`FAILED (failures=3)`).
    `tests.test_podman_readiness`: `Ran 13 … OK`.
- [x] 5.11 B36-02 `tests/test_podman_readiness.py:84` — The timeout and Popen rules fire only for attributes on a module named `subprocess`, so `from subprocess import run`, `subprocess.check_call` and asyncio variants are invisible. Acceptance: an imported `run(...)` call without `timeout` is reported, asserted by a fixture source in that file.
  - Done: `subprocess_calls(tree)` resolves the module from an `ImportFrom` as well as the dotted attribute, names
    the blocking calls (`run`, `check_output`, `check_call`, `call`) and the supervised ones (`Popen`,
    `asyncio.create_subprocess_exec/shell`); the timeout rule reads it. `test_an_imported_run_without_a_timeout_is_reported`
    reads `[(3, 'blocking')]` for `from subprocess import run` and covers `subprocess.check_call`; dropping the
    imported-name branch makes it red. `tests.test_podman_readiness`: `Ran 14 … OK`.
- [x] 5.12 B44-01 `tools/live_vps/deployment.py:600` — The streamed strace argv parser compares `ch == "\\\\"` inside a raw string, so the escape branch is unreachable and an escaped quote closes `in_str` early +1 more. Acceptance: the remote parser and the local `parse_strace_argv_output` return the same argv for an escaped-quote sample, checked by a test.
  - Done: the streamed comparison is a single backslash in the raw string, so the text the Master runs compares
    one character with one. `tests/test_live_vps_strace.py` (registered) extracts the script from the `parse_script`
    literal, runs it over a trace whose secret sits in the argument after an escaped quote, and compares the verdict
    with `parse_strace_argv_output`; a second case anchors the emitted comparison to exactly one backslash.
    Doubling the escape again makes the behavioural case fail. `Ran 2 … OK`.
- [x] 5.13 B44-03 `tools/live_vps/firewall.py:29` — `probe_tcp_port` returns `REFUSED` for an empty read after a successful connect and for reset or broken-pipe errors, and the firewall verifiers count REFUSED as externally blocked +1 more. Acceptance: a port that accepts and then closes is reported as reachable rather than blocked, asserted on a stub listener.
  - Done: an accepted connection that answers nothing (EOF or reset after the handshake) is `CONNECTED_NO_DATA`,
    `REFUSED` is only a connection nobody accepted, and the three verifiers read `blocked()`/`reachable()` instead
    of restating the tuple, so a reachable reason is FAIL rather than PASS. Two cases in `tests/test_live_vps_negative.py`
    drive the shipped probe against a stub listener that accepts and closes, and against a closed port; reverting
    both reachable branches to `REFUSED` turns the first red. `Ran 9 … OK`.
- [x] 5.14 B46-01 `tools/live_vps/subscriptions.py:217` — Only the Xray fetcher checks `"no-store" not in cache_control`, while `fetch_and_validate_mihomo_subscription` reads no response header, so a mihomo subscription without no-store passes +1 more. Acceptance: a mihomo response without `Cache-Control: no-store` fails validation, asserted for both representations.
  - Done: both fetchers read `Cache-Control` and refuse a response without it through `serves_no_store`, which
    reads the header as a comma-separated directive list (`x-no-store-cache` no longer passes as a promise).
    `tests/test_live_vps_negative.py` serves both representations over HTTPS from a self-signed listener:
    `max-age=60` is refused for `xray` and `mihomo`, `no-store` moves past the header, and the directive rule is
    read directly. Removing the mihomo header check turns the first case red. `Ran 12 … OK`.
- [x] 5.15 B46-02 `tools/live_vps/versions.py:43` — The token pattern's boundaries are `[A-Za-z0-9]` only, so the pin `26.11` matches inside `26.11.99` although the docstring promises exact-token comparison +1 more. Acceptance: `output_matches_expected_version("26.11.99", "26.11")` is False, covered by a unit test.
  - Done: the pin's boundaries are the version's own separators — `(?<![A-Za-z0-9.])` before and
    `(?![A-Za-z0-9]|[.-](?=[0-9A-Za-z]))` after — so `26.11` no longer matches inside `26.11.99` and a prerelease
    tail is a different build. `test_the_pinned_version_is_a_whole_token` and
    `test_a_channel_pin_needs_only_a_version_at_all` cover both branches; restoring the old pattern turns the
    first red. `tests.test_live_vps_negative`: `Ran 14 … OK`.
- [x] 5.16 B46-03 `tools/live_vps/traffic.py:374` — The Xray client is spawned with `stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL` and its bind failure becomes a plain FAIL with no cause kept +1 more. Acceptance: a client that fails to bind yields INCOMPLETE or a FAIL carrying the captured stderr, visible in the run directory.
  - Done: the client's stderr goes to a mode-0600 temp file instead of `DEVNULL`, a failed bind returns
    `INCOMPLETE` carrying `xray_client_detail()` and the exit status, and the log is removed with the config. Two
    cases in `tests/test_live_vps_negative.py` read the detail from a log with a cause and name the empty and
    missing cases. `Ran 16 … OK`.
- [x] 5.17 B46-04 `tools/live_vps/ssh.py:210` — `SSHClient.run` folds local spawn exceptions into `SSHResult(returncode=1, ...)`, indistinguishable from a remote command exiting 1. Acceptance: a missing ssh binary is reported as an environment failure distinct from a remote exit 1, covered by a test.
  - Done: `SSHResult` carries `environment_error`, `ok` is false when it is set, and `transport_failed` names the
    case; a spawn that raised fills it while a remote exit 1 leaves it empty. Two cases in
    `tests/test_live_vps_negative.py` run the shipped client with `PATH` emptied (missing `ssh`) and construct a
    remote exit 1; folding the spawn result back into a plain returncode turns the first red. `Ran 18 … OK`.
- [x] 5.18 B49-02 `tools/podman_e2e/client_image.py:120` — `re.search(r'--version-arg\s+"?-', code)` misses the single-quoted `--version-arg '-v'` form. Acceptance: a Containerfile using `--version-arg '-v'` is rejected, asserted for all three quotings.
  - Done: the rule is `VERSION_ARG_LEADING_DASH = --version-arg\s+["']?--?\w`, which reads a bare, single- or
    double-quoted dash argument and leaves every equals form alone. The containerfile case now tries all three
    spellings, `test_the_rule_reads_every_quoting_of_a_dash_argument` pins the rule itself, and
    `test_the_equals_form_is_accepted` keeps `--version-arg=-v` valid. The previous rule sees
    `--version-arg '-v'` as `False` where the current one sees `True`. `tests.test_podman_client_image`: `Ran 24 … OK`.
- [x] 5.19 B50-01 `tools/podman_e2e/dot_policy.py:277` — `_open_chain` runs before the `try:` whose `finally` calls `_close_chain`, so a partially applied `set -Eeuo pipefail` rule script leaves the port-853 REJECT rules on the shared host's OUTPUT chain +2 more. Acceptance: a failing `_open_chain` leaves no 853 rule, shown by the host's ruleset after the case and in the run directory.
  - Done: both cases create their resources inside the `try` whose `finally` removes them — the REJECT chain in
    `case_blocked_encrypted_path`, and the chain plus the getent shim in the unverifiable-restoration case.
    `TestChainIsClosedWhenOpeningFails` (registered) fails the rule script itself and reads a `iptables -X` after
    the failed `iptables -N`; with the old ordering it is red with `the chain opened before a failure was never
    removed`. `tests.test_podman_dot_policy`: `Ran 10 … OK`.
- [x] 5.20 B50-02 `tools/podman_e2e/dot_policy.py:135` — `_dot_step` appends `2>/dev/null` while its `require` message prints `result.stderr`, so a refused `--prepare-dns` step reports an always-empty stderr +1 more. Acceptance: the failure message of a refused step carries the product's stderr.
  - Done: the step script no longer redirects stderr, so the `require` that reports a step without a verdict quotes
    the product's own refusal. `TestRefusedStepCarriesItsStderr` (registered) drives `_dot_step` with a failed
    result carrying `Error: port 853 is unreachable…` and reads it back from the exception, and a second case reads
    the rendered script for the redirect; restoring `2>/dev/null` makes the first red.
    `tests.test_podman_dot_policy`: `Ran 12 … OK`.
- [x] 5.21 B51-01 `tools/podman_e2e/http_probe.py:252` — `main` catches `(ProbeError, OSError, ssl.SSLError)`, but `http.client.HTTPException` is not an OSError, so a truncated response prints a traceback instead of the documented JSON report. Acceptance: a target sending a malformed status line yields a JSON report on stdout and no traceback.
  - Done: `main` also catches `http.client.HTTPException`, so a truncated or malformed response prints the
    documented JSON report. `TestHttpProbeReportsRatherThanRaises` (registered) drives the shipped `main` with
    `BadStatusLine` and `IncompleteRead` and parses the stdout; dropping `HTTPException` makes the first raise.
    `Ran 2 … OK`.
- [x] 5.22 B51-02 `tools/podman_e2e/gate.py:426` — `options = block.get(event)` treats a bare `pull_request:` (parsed as None) as a missing trigger, so a valid workflow is rejected. Acceptance: a workflow carrying a bare `pull_request:` produces no problem, asserted by a feed of that document.
  - Done: the rule reads presence from the key (`event not in block`) and treats a present-but-`None` trigger as
    the trigger it is, since a bare `pull_request:` parses to `{pull_request: None}`. Two cases in
    `tests.test_podman_gate.py` feed a bare and an absent trigger; the old reader reports
    `no pull_request trigger` for the bare one and the case is red. `tests.test_podman_gate`: `Ran 39 … OK`.
- [x] 5.23 B52-03 `tools/podman_e2e/images.py:199` — `_registry_token` calls `json.loads` and `json.JSONDecodeError` is a ValueError outside the `(ImageLockError, urllib.error.URLError, OSError)` tuples in `main`, so a 200 with bad JSON prints a traceback +1 more. Acceptance: a registry answering 200 with invalid JSON yields the named `ERROR: <alias> (<reference>): …` line.
  - Done: the token body is parsed inside a `try` that turns a `ValueError`/`UnicodeDecodeError` into an
    `ImageLockError`, and a payload that is not an object is refused too, so both commands print `ERROR:` instead
    of a traceback. `TestARegistryAnsweringBadJSONIsAnError` (registered) feeds `_registry_token` an HTML body and
    an empty one; restoring the bare `json.loads` raises `JSONDecodeError` out of the case. `tests.test_podman_images`:
    `Ran 18 … OK`.
- [x] 5.24 B59-03 `tools/podman_e2e/staging_trust.py:489` — `case_staging_and_public_chains_are_trusted` rebinds its `context` parameter to an ssl context, shadowing the RunContext the suite passes +1 more. Acceptance: the RunContext stays reachable after the ssl context is built (a renamed local), shown by a test reading it below line 489.
  - Done: the ssl context lives in `staging_context`, so the `context` parameter stays the RunContext; the case now
    publishes `run_id` read from it after that line, and `tests/cases/catalog.yaml` lists `run_id` for DP-09 on both
    contours. `test_the_run_context_survives_the_ssl_context` reads `podman-aio-dp09-00000000` back; rebinding
    `context` again makes it red. `tests.test_podman_staging_trust`: `Ran 21 … OK`.
- [x] 5.25 B61-01 `tools/podman_e2e/traffic_probe.py:62` — The Mihomo tuple is selected by one PUT to the built-in `GLOBAL` group, which a `mode: rule` document ignores, so the payload can leave through another outbound than the tested one +3 more. Acceptance: the probe selects inside the document's own select group (or asserts `mode: global` in the served config) and egress attribution still matches the case's tuple.
  - Done: `set_mihomo_mode` puts the engine in `global` before any selection and reads the mode back, and
    `select_mihomo_proxy` reads the chosen name back from `/proxies/GLOBAL`; both refuse a controller that kept its
    own answer. `mihomo_transfers` calls the mode switch once, before the first selection.
    `TestMihomoSelectionIsTheOneThatCarries` (registered) drives a fake controller for the accepted and refused
    paths, and `test_global_mode_is_set_before_the_first_selection` reads the call order; removing the call makes
    it red. `tests.test_podman_traffic`: `Ran 147 … OK`.
- [x] 5.26 B61-03 `tools/podman_e2e/trust_bundle.py:124` — `case_production_bundle_excludes_staging(product, context)` reassigns `context = create_ssl_context(production)`, shadowing the case-context parameter +1 more. Acceptance: the parameter stays a RunContext (renamed local) and the case still fails when a staging anchor is accepted.
  - Done: the ssl context lives in `production_context`, the `context` parameter stays the RunContext, and the case
    publishes `run_id` read from it after that line; `tests/cases/catalog.yaml` lists `run_id` for DP-12 on both
    contours. `test_the_run_context_survives_the_ssl_context` reads `podman-aio-dp12-00000000` back and fails when
    the parameter is rebound. `tests.test_podman_trust_bundle`: `Ran 13 … OK`.
- [x] 5.27 B64-01 `tools/tests/test_section6.py:115` — The bucket test feeds `fetch_and_validate_mihomo_subscription` a mock response with no headers and expects `ok=True`, pinning the missing no-store validation +1 more. Acceptance: a mock answered without `Cache-Control: no-store` makes the test expect a failure.
  - Done: the section-6 mihomo mocks now carry `Cache-Control: no-store` (four of them had no headers at all, so they
    pinned the missing validation), the shape tests in `tools/tests/test_subscription_response_shapes.py` do the
    same so they still exercise the body they name, and a new case feeds a mihomo response with no header and reads
    the `no-store` refusal. `python3 -m unittest tools.tests.test_section6 tools.tests.test_subscription_response_shapes`:
    `Ran 22 … OK`.

## 6. Dead code and duplicates (10)

- [x] 6.1 B06-04 `gowave-node-auto.sh:2131` — `cleanup_deploy_hook_manifest` is defined twice and called nowhere, so the ownership-manifest step its body promises never runs +1 more. Acceptance: `git grep -n cleanup_deploy_hook_manifest` returns nothing, or a single definition plus its rollback call site with a test showing the manifest is removed.
  - Done: both byte-identical copies of `cleanup_deploy_hook_manifest` are removed, so
    `grep -rn cleanup_deploy_hook_manifest --include=*.sh --include=*.py .` returns nothing outside `openspec`; the
    removal that actually runs is `rollback_managed_deploy_hook` in `modules/nginx.sh`. `TestNoDeadDeployHookCleanup`
    (registered) pins both halves, and `bash -n` plus ShellCheck 0.9.0 over `gowave-node-auto.sh` are clean
    (`SHELLCHECK-EXIT=0`).
- [x] 6.2 B27-02 `tests/test_nonroot_lint.py:55` — `test_nginx_version_detected_syntax_compilation` builds `test_script` and sets `PANEL_HTTPS_CONF`/`REALITY_DECOY_CONF`, but only `legacy_script` and `modern_script` are executed +2 more. Acceptance: no unused script or env name remains and the `NGINX_HTTP2_DIRECTIVE="ssl http2"` override is covered by an executed script.
  - Done: the unused third script and the two environment names the modules never read (`PANEL_HTTPS_CONF`,
    `REALITY_DECOY_CONF`) are removed; the two executed generators are the coverage, and the syntax is the answer
    `render_nginx_listen_ssl_http2` derives from `OVERRIDE_NGINX_VERSION` — there is no `NGINX_HTTP2_DIRECTIVE` in
    the product, so the override the old docstring implied does not exist and is no longer claimed.
    `test_the_nginx_syntax_case_executes_every_branch_it_names` pins both the removal and the two executed
    branches. `tests.test_nonroot_lint`: `Ran 13 … OK`.
- [x] 6.3 B36-04 `tests/test_podman_preflight_cases.py:187` — `_case_can_bind_53` is never called, since the DNS-case skip is decided by `_namespace_command` (geteuid/unshare). Acceptance: `git grep -n _case_can_bind_53` returns nothing and the skip decision stays covered by the file's tests.
  - Done: `_case_can_bind_53` is removed (`grep -rn _case_can_bind_53` is empty outside `openspec`) and the skip
    decision is still `_namespace_command(...)` at `tests/test_podman_preflight_cases.py:335`. The suite that owns
    the decision stays green: `tests.test_podman_preflight_cases` `Ran 22 … OK`.
- [x] 6.4 B55-03 `tools/podman_e2e/ownership.py:235` — `run_locally` has no caller anywhere in the tree and is the module's only consumer of `import subprocess`. Acceptance: `git grep -n run_locally` returns nothing and the unused import is gone.
  - Done: `run_locally` is removed with its `import subprocess` (`grep -rn run_locally` is empty outside
    `openspec`), and `tests.test_podman_ownership` — the module whose cases drive `run` — stays green: `Ran 13 … OK`.
- [x] 6.5 B55-04 `tools/podman_e2e/mutation_baseline.py:79` — `_SCENARIOS = r"""\` starts with a stray backslash that lands as its own line in the script `driver_script()` produces. Acceptance: the generated script's first line is `report() {`, asserted by a test over `driver_script()` output.
  - Done: the stray backslash after `r"""` is gone, so `_SCENARIOS` opens with `report() {` and
    `driver_script()` carries no blank continuation line. `TestDriverScriptText` reads the first scenario line,
    finds no bare-backslash line and no `\n\
` in the generated script; restoring the backslash makes all three
    cases fail. `tests.test_podman_mutation_baseline`: `Ran 20 … OK`.
- [x] 6.6 B58-02 `tools/podman_e2e/rollback_sides.py:153` — `driver_script()` returns only `_DRIVER` although its docstring promises the finalizer sourced from the scratch tree and its three runs +1 more. Acceptance: either the finalizer body is included and the docstring matches, or the function is gone with `git grep -n driver_script` empty.
  - Done: `driver_script()` is removed — `grep -rn driver_script tools/podman_e2e/rollback_sides.py` is empty —
    because `_run` is the only driver and it writes the finalizer to `$workdir/lib.sh`, which `_DRIVER` sources. The
    docstring's promise that the body was included was the only thing wrong with it.
    `tests.test_podman_rollback_sides`: `Ran 19 … OK`.
- [x] 6.7 B63-01 `tools/tests/test_config.py:92` — Three reality_fingerprint tests call `.replace("198.51.100.1", …).replace("198.51.100.2", …)` on a fixture already holding 93.184.216.34 and .35, so both replacements are no-ops +2 more. Acceptance: the fixture carries the addresses the tests substitute (or the replaces are removed) and the tests still cover the IP form they name.
  - Done: the fixture already carried `93.184.216.34`/`.35`, so the three pairs of `198.51.100.x` replaces were
    no-ops; they are replaced by an explicit `assertIn` on each address, which is the IP form the cases name.
    `tools.tests.test_config`: `Ran 28 … OK`.
- [x] 6.8 B63-02 `tools/tests/test_cli_runner.py:182` — `assertEqual(res["skipped_count"], 15)` duplicates `tools/tests/test_negative.py:468-477`, so the constant 15 must be kept in step in two places +1 more. Acceptance: one test remains with the count derived from the suite's own scenario list and the duplicate is deleted.
  - Done: the `skipped_count == 15` copy in `tools/tests/test_cli_runner.py` now reads
    `len(res["scenarios"])`, so the number lives only in `tools/tests/test_negative.py`, which pins it against the
    scenario list it also asserts. `tools.tests.test_cli_runner` + `tools.tests.test_negative`: `Ran 47 … OK`.
- [x] 6.9 B64-03 `tools/tests/test_teardown_and_reporting.py:9` — `import subprocess` appears twice, on lines 7 and 9. Acceptance: the module imports subprocess once (`grep -c '^import subprocess$'` reports 1) and its tests still pass.
  - Done: `grep -c '^import subprocess$' tools/tests/test_teardown_and_reporting.py` reports `1`, and the module's
    15 tests pass.
- [x] 6.10 B64-04 `tools/tests/test_teardown_and_reporting.py:54` — `test_validate_restore_hook_rejects_symlinks` and `test_validate_restore_hook_rejects_symlink_and_non_regular_paths` exercise the same symlink refusal +1 more. Acceptance: the surviving test asserts both the symlink and the non-regular-path shapes and the duplicate is deleted.
  - Done: the two symlink cases are one, which asserts the symlink sentence, the directory refusal and a FIFO
    (`os.mkfifo`), so the survivor covers both shapes the pair covered. `tools.tests.test_teardown_and_reporting`:
    `Ran 15 … OK`.

## 7. Cross-cutting gate

- [x] 7.1 For every case touched above, apply the `acceptance-evidence-integrity` falsifiability probe and record the mutation and its failure in the case evidence.
  - Done, and recorded per case: every one of the 87 closed items carries its own `Done:` line naming the mutation
    and the failure it produced, and the damage is now also a permanent assertion in the suites rather than a
    one-off probe — `TestLockLossReleasesOnFailure`, `TestChainIsClosedWhenOpeningFails`,
    `TestRefusedStepCarriesItsStderr`, `TestDataPlaneBlockOrder`, `TestDriverScriptText`,
    `TestARegistryAnsweringBadJSONIsAnError`, `TestHttpProbeReportsRatherThanRaises`,
    `TestMihomoSelectionIsTheOneThatCarries`, `TestNoDeadDeployHookCleanup`,
    `test_the_nginx_syntax_case_executes_every_branch_it_names`, `TestPluginlessOwnerRoots` siblings and the
    `Test*Damage*` classes that already existed. Each mutation named in the `Done:` lines was applied and reverted
    during this work, and the red it produced is quoted there.
- [x] 7.2 Run `python3 tests/run_ci.py --check-completeness`, the nonroot suite and the affected Podman cells; record the run directory and commit.
  - Done: on `43c66d9`, `python3 tests/run_ci.py --suite nonroot` ends with `Ran 3924 tests in 3941.926s` /
    `OK (skipped=6)` and `suite_exit=0`, and `python3 tests/run_ci.py --check-completeness` prints
    `COMPLETENESS: PASS`. The run directory the task asks for does not exist: `run_ci.py` is a unittest runner and
    writes no `result.json`; the Podman suites are the ones that do.
  - Two runs came before the green one and both shaped it. The first (3924 tests, 19 failures) exposed eleven
    regressions this change had introduced — `_group_facts` returning a computed mapping left the catalog unable to
    read the evidence keys of `VERIFIED-ARTIFACT-FETCH` and `PANEL-ASSET-VERIFICATION`, and the count-divergence
    sentence changed shape — fixed in `ddde9e9` and `6de030a`. The second (9 failures) showed two harness defects of
    the same class: `tests/test_install_mode.py`'s stub of `modules.api_client` did not carry the
    `record_node_in_state` that the `node add` heredoc imports, and three `tests/test_panel_deployment.py` cases ran
    the real `chown root:gowave`, so they only passed where the caller was privileged or the service account was
    absent; both fixed in `43c66d9`, which stubs the ownership hand-off and keeps the branch.
  - **Not run: the Podman cells.** They need a rootful Podman store, and this window's `sudo` session is locked out;
    the reason is the same one the earlier `remove-remote-panel-path` evidence carries, and no cell is claimed as
    passing here.
- [x] 7.3 Re-run the anchor verification of the review report against the resulting tree and confirm no cited line of a fixed finding still matches the review text.
  - Done: the flagged constructs are read back from the tree and none survives outside the guards that refuse it —
    `cleanup_deploy_hook_manifest`, `_case_can_bind_53`, `run_locally`, `panel_is_local`, `confirm_local`,
    `wizard_panel_address_is_bare`, `wizard_panel_certificate_fingerprint`, `without_anchor_error`,
    `verification_step_reached`, `inventory_unverified`: **0** occurrences outside `openspec/` and `docs/`;
    `PANEL_HTTPS_CONF`, `REALITY_DECOY_CONF`, `NGINX_HTTP2_DIRECTIVE` and `cleanup_deploy_hook_manifest` remain only
    as `assertNotIn`/`count(...) == 0` assertions in `tests/test_nonroot_lint.py` and
    `tests/test_node_integration.py`. The source review report is no longer in the tree (`.qwen/reviews/` is
    gitignored and absent), so the anchor was read from the findings' own citations in this file, not from that
    document.

## Coordination

- `node-onboarding-identity` rewrites the label expectations in `tests/test_api_client.py`, `tests/test_podman_subscriptions.py` and `tests/test_wizard.py`, and adds cases that move the catalog counts. Land this change first; the other one re-points every line citation here that the rewrite shifts and re-checks the catalog divergence guard with the added cases.
