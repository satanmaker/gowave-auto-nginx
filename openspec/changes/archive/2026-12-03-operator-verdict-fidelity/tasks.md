# Tasks

## 1. Health reflects every managed listener (1)

- [x] 1.1 B05-02 `gowave-auto.sh:226` — `cmd_health` sets `ok=false` only in the Panel branch, so a down local Node listener on 127.0.0.1:3002 only warns on stderr while the summary still prints `Overall health status: HEALTHY` and the command exits 0 +1 more. Acceptance: a test that makes the local Node probe fail (stubbed port check or a disposable cell) asserts a non-zero exit and a summary that names the node, red today with exit 0 and HEALTHY.
  - Done: `cmd_health` marks the run unhealthy when a mode that runs a Node finds 127.0.0.1:3002 silent — the
    line is `[FAIL]` and `ok=false` — while Panel-only keeps its `[WARN]` and HEALTHY.
    `TestPanelOnlyHealthAndStatus.test_a_silent_node_in_a_node_mode_is_unhealthy` reads exit 1, the `[FAIL]` line
    and `Overall health status: UNHEALTHY`; the warning-only branch fails it with `0 != 1`. `tests.test_install_mode`:
    `Ran 32 … OK`.

## 2. State is authoritative (2)

- [x] 2.1 B08-01 `modules/install_args.sh:84` — `installation_mode_from_state` turns an unreadable or unparsable `state.json` into the literal `all-in-one` through both the heredoc's `|| echo "all-in-one"` and its inner `except Exception: mode = "all-in-one"`, and `cmd_domain_change` feeds that invented mode to `generate_stream_config` +2 more. Acceptance: a corrupted `state.json` makes the domain change refuse with a named state error and leaves the stream config untouched, red today as a generated config pointing reality and default traffic at 127.0.0.1:8443.
  - Done: `installation_mode_from_state` answers `all-in-one` only for an *absent* file; a file that exists and
    cannot be read, parsed or holds an unknown mode prints the reason on stderr and returns 1, and
    `cmd_domain_change` turns that into `Error: the installation mode cannot be read from …`, refusing before the
    stream config is touched. `TestDomainChangeRefusesAnUndeterminedAddress.test_an_unreadable_state_refuses_the_rename_before_any_config`
    writes `{not json`, keeps an existing stream config, and reads exit non-zero, the sentence, no `REACHED_END`
    and the config unchanged; restoring the `|| echo "all-in-one"` heredoc fails it. `tests.test_panel_deployment`
    and `tests.test_install_mode`: `Ran 72 … OK`.

- [x] 2.2 B08-02 `modules/migration.sh:322` — `migration_confirm_existing` returns 0 as soon as the inspection exits 0, so on a host with an intact ownership record the `Drift:`/`rendered.conflict` text captured in `report=$(migration_inspect_state …)` never reaches the operator and the run continues with `action=none` +3 more. Acceptance: a reissued `-0001` lineage on a host with an intact ownership record prints the drift report and stops for an explicit operator choice instead of a success status, red today with silent success.
  - Done: `migration_confirm_existing` no longer returns 0 the moment the inspection exits 0; it parses the report
    first and returns a silent success only when `rendered.conflict` is empty, so a drifted listener reaches the
    operator as the `Drift:` line and the run stops for an explicit choice. `ambiguity` alone stays a silent pass —
    an explicit host whose decoy names no apex of its own is the normal shape.
    `TestMigrationConfirmation.test_an_intact_record_with_a_drifted_listener_is_not_a_silent_success` renders a
    Panel vhost on another lineage, reads the `Drift:` sentence and a non-zero status; removing the guard makes it
    fail with `a drifted host was confirmed without asking`. `tests.test_migration`: `Ran 33 … OK`.

## 3. One DoT reporting contract (1)

- [x] 3.1 B10-03 `modules/security_report.py:119` — `schema()` rejects any control with `policy == 'off'` and a status other than `skipped`, while `assets/security/managed.py` writes `dot = {policy: 'off', status: 'failed'}` on a failed `verify_dns` under `GOWAVE_DOT_POLICY=off`, so a report its own producer reduces to ready is refused by every later consumer +1 more. Acceptance: a producer-to-validator round-trip of a report written under `GOWAVE_DOT_POLICY=off` with a failed verification validates, aggregates and survives resume reconciliation as `failed`, red today with `StateError('disabled control must be skipped')`.
  - Done: the validator refuses only a *verified* control under `policy: off` (a disabled feature cannot be
    verified) and accepts the `failed` status the producer writes when `verify_dns` finds port 853 still answering;
    `reduction` now treats `off`/`failed` as a finding, so the round-trip reads `failed` instead of `ready`.
    `TestDotPolicy.test_a_failed_check_under_a_disabled_policy_round_trips` drives the producer with a blocked
    transport under `policy='off'`, validates the report and reads readiness `failed`; restoring the old
    `status != 'skipped'` rule fails it with `StateError: disabled control must be skipped`. The old assertion that
    pinned that sentence now names the new one. `tests.test_dot_policy` + `tests.test_security_report`: `Ran 80 … OK`.

## 4. Stage budgets are measured (1)

- [x] 4.1 B11-01 `modules/ssh_bootstrap.sh:551` — `_ssh_phase` calls `ssh_bootstrap_phase_notice`, which records the new stage start, immediately before `_ssh_bootstrap_check_stage_timeouts`, whose `: > "$time_file"` erases it in the same transition, and captured runs bypass `phase_notice` for worker stages, so the `wizard.phase.timeout` notice can never fire +3 more. Acceptance: driving `_ssh_phase` through a shell stage that exceeds its budget prints the documented `Stage %s on %s exceeded its budget` notice naming the stage and host, and a captured run leaves worker stage starts in the time file, red today with an empty file.
  - Done: `_ssh_phase` now delegates to `ssh_bootstrap_phase_transition`, which judges the stage that just ended
    *before* recording the new one, so `_ssh_bootstrap_check_stage_timeouts` no longer truncates the start it was
    meant to judge; the loop variables of that check are `local` (the `read` was overwriting the caller's `id`,
    which left the announcement empty); the timeout line passes `id` then `node`, as the catalog's `Stage %s on %s`
    reads; a timeout survives the routine stage line that follows it; and a captured run records its worker stage
    starts and keeps them, since it has no operator to notify.
    `TestStageBudgetsAreMeasured` proves a 200-second `prepare_key` prints `Stage prepare_key on node.example.com
    exceeded its budget`, a stage inside budget stays silent, the entered stage is recorded, and a captured
    `hardening` marker lands in the time file. Restoring the old order fails the first case; the older assertion that
    pinned the swapped wording now reads the documented order. `tests.test_ssh_bootstrap`: `Ran 45 … OK`.

## 5. Verification fails closed (1)

- [x] 5.1 B11-02 `modules/verify_node_mtls.py:284` — the verifier prints `mTLS 1.3 control plane verification PASSED.` and exits 0 for `401 Unauthorized` while a JWT-signing or client-identity failure is swallowed by `except Exception: pass`, so an authorization path that was never exercised is reported as verified +2 more. Acceptance: a signing failure and a 401-without-token response both exit non-zero and print `unverified` (as `failed` and `mtls_only`), while an authenticated 200 still exits 0, red today with PASSED and exit 0 for the 401.
  - Done: `verify_node_mtls` publishes `MTLS_VERDICT=authenticated|mtls_only|failed` on every exit path, returns 0
    only for a 200, calls a 401 `unverified` (naming an absent or unsignable bearer), no longer swallows the signing
    error, and refuses a run whose client identity could not be read instead of falling back to the node certificate.
    `tools/live_vps/mtls.py` reads the published verdict first (a `mtls_only` run exits non-zero by design, so the
    exit status no longer decides). `TestMtlsVerifierPublishesItsVerdict` (registered) pins the three verdicts, the
    absence of the 200-or-401 pass and the signing-error reporting; restoring the old branch fails all three.
    `tests.test_node_integration`, `tests.test_live_vps_negative` and `tools.tests.test_section6`: `Ran 15 … OK` and
    the live wrapper's verdict mapping `Ran 19 … OK`. Not run: a live Master/Worker pair.

## 6. Incomplete inspection is not a mismatch (1)

- [x] 6.1 B12-01 `modules/wizard.sh:1866` — `_wizard_recheck_verified_node` leaves `reason` at `identity` for every non-2 failure of the association pipeline, so an unreachable Panel, a missing `STATE_FILE` or a `SystemExit(1)` inside the python branch is reported to the operator as a registration-identity mismatch +1 more. Acceptance: a recheck whose Panel inventory call fails reports `unreadable` and only a genuinely different UUID reports `identity`, red today with `identity` in both cases.
  - Done: `_wizard_recheck_verified_node` decides the verdict from the pipeline's own status — `0` passes to the
    TLS/security checks, `2` (a Panel that did not answer) is `unreadable`, anything else is `identity` — and the
    summary has a sentence for `unreadable` (EN and RU) that still counts the node as unverified, so the footer's
    "check that the Panel is serving" stays. `TestResumedOnboarding.test_a_recheck_that_cannot_read_the_panel_says_unreadable`
    reads the Panel sentence, `test_a_readback_with_another_uuid_is_an_identity_mismatch` keeps the mismatch, and
    three stale copies of the retired remote-Panel sentence were replaced by the new one; collapsing the verdict
    back to `identity` fails the first. `tests.test_wizard`: `Ran 193 … OK`.

## 7. Acceptance (2)

- [x] 7.1 Run the nonroot suite and the affected Podman/live cells; record the run directory and commit.
  - Done: on `bd6698b`, `python3 tests/run_ci.py --suite nonroot` ends with `Ran 3953 tests in 4023.149s` /
    `OK (skipped=6)` and `suite_exit=0`; the Podman cell `artifacts/podman-e2e/podman-multi-node-20261201T022325-1cf064d8`
    (`MN-INSTALL`, debian-13) reports `overall=PASS`, `{'PASS': 1}`. Not run: the live Master/Worker pair the mTLS
    wrapper needs, and the other three distributions.
- [x] 7.2 For each finding above, record the failing assertion observed before the fix and the passing assertion after it.
  - Done: each finding carries the assertion observed before its fix and the one after it in its own `Done:` line —
    1.1 `0 != 1` then exit 1 with `[FAIL]`; 2.1 the config rewritten from an invented mode then `installation mode
    cannot be read` with the config untouched; 2.2 `a drifted host was confirmed without asking` then the `Drift:`
    line and a non-zero status; 3.1 `StateError: disabled control must be skipped` then readiness `failed`;
    4.1 an empty stage file then `Stage prepare_key on node.example.com exceeded its budget`; 5.1 `PASSED` with
    exit 0 for a 401 then `MTLS_VERDICT=mtls_only` and exit 1; 6.1 `identity` for an unreachable Panel then the
    Panel sentence.

## Coordination

- `node-onboarding-identity` adds a reachability phase to `ssh_bootstrap_onboard_one` and the local-node branch, using the per-stage timing B11-01 repairs. Land this change first; the other one routes the new phase through the same stage tracking and re-runs `tests/test_ssh_bootstrap.py`.
