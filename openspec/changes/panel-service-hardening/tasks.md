# Tasks

## 1. The unit carries the policy

- [ ] 1.1 `modules/panel.sh:453-485` — `configure_panel_systemd` writes the base unit without a single sandbox directive, and `ProtectSystem`, `PrivateTmp`, `NoNewPrivileges`, `MemoryDenyWriteExecute` and `CapabilityBoundingSet` appear nowhere in the product code. Add upstream's exact set to the `[Service]` block, `UMask=0077` included, and no drop-in. Verify: a unit test renders the writer and asserts each directive, and it fails on today's writer (damage probe: remove one directive from the expected set and confirm the test reddens).
- [ ] 1.2 `modules/panel.sh:559` — `verify_panel_startup` waits for the listener and returns 0 on the first health answer. Extend it to read `systemctl show gowave.service -p <each directive>` and the database mode, compare them with the declared values, and return non-zero naming the first directive that differs. Verify: a test drives the shipped function with a fake `systemctl` that reports `ProtectSystem=full` and asserts the failure message names `ProtectSystem`; a second case with the full set returns 0.
- [ ] 1.3 `modules/panel.sh:266-276` — `retain_panel_data_ownership` already writes `0600`, but a host installed before this change keeps `0644` until something calls it. Verify: a test drives `secure_panel_directory` on a directory holding a `0644` database and asserts the result is `0600 gowave:gowave`, so an installation rerun is the documented repair path.

## 2. The manifest measures

- [ ] 2.1 `assets/backup/gowave-backup.sh:339` — the database entry hardcodes `"mode": "0640"` while measured modes are `0644`, `0660` and `0600`. Replace the literal with `stat -c '%a %U:%G'` taken from the staged file, and leave the `.env` entry alone because the installer writes that mode explicitly. Verify: a test creates a database with mode `0600`, runs the manifest path, and asserts the recorded mode is `0600`; the same test with `0640` records `0640`.
- [ ] 2.2 `tests/test_spec_statements.py` — add the guard this file exists for: `backup-recovery` no longer promises `0640 gowave:gowave`, and the Online Backup requirement states that the manifest records the observed mode. Verify: the guard is red against the pre-change spec text and green after, with a non-empty match set.

## 3. The first-start policy is observed, not assumed

- [ ] 3.1 `tests/cases/catalog.yaml` — add `AIO-06` with `requirement: Effective Panel service policy on the Master`, `live_scenario: Master reports the effective service policy`, the scenario text as `assertion`, `runs_in: [podman, live]`, `topology: [aio, multi-node]`, `gate: pre-push`, `driver: aio:case_panel_service_policy` and its evidence keys; name the case in `tests/cases/behaviors.yaml` and add it to the AIO row of `tests/cases/traceability.yaml`. Verify: `python3 -m tools.podman_e2e.catalog check` reports `CATALOG: PASS` and `python3 -m tools.podman_e2e.trace --strict` passes.
- [ ] 3.2 `tools/podman_e2e/aio.py` — implement `case_panel_service_policy`: read `systemctl show` for each directive, stat `/opt/gowave/gowave.db`, and require the declared values, the absence of `90-unprivileged.conf` and `0600 gowave:gowave`; register it beside `Case("AIO-04", …)` at `:10877`. Verify: `python3 -m unittest tests.test_podman_aio` passes, and the case is red on a product whose unit lacks the policy.
- [ ] 3.3 `tools/podman_e2e/aio.py` — second half of the same case: record the readings, trigger an in-panel update through the shipped helper, wait for the new build to serve, record again, and require equality of every value plus the database mode. Verify: the case is red when the before/after values differ (damage probe: change one value between the two readings) and green otherwise.
- [ ] 3.4 `tests/cases/` — run `python3 -m tools.podman_e2e.catalog generate` and commit the regenerated `tests/cases/PARITY.md` and catalog counts, then run the guards that bound the case inventory and the suite length (`tests/test_podman_catalog.py`, `tests/test_podman_docs.py`, `tests/test_podman_runner.py`). Verify: every guard passes with the regenerated numbers and `python3 tests/run_ci.py --check-completeness` prints `COMPLETENESS: PASS`.

## 4. Integration evidence

- [ ] 4.1 `bash -n` and `shellcheck --severity=error` over every changed script (`modules/panel.sh`, `assets/backup/gowave-backup.sh`). Verify: both exit 0 and the task records the exact command lines.
- [ ] 4.2 `python3 tests/run_ci.py --suite nonroot` to completion, quoting the run's own verdict line. Verify: the log ends with `OK` and the task quotes `Ran … OK` verbatim.
- [ ] 4.3 Run the All-in-One Podman cell on all four distributions and the multi-node cell, since `AIO-06` declares both topologies. Verify: each `result.json` names `AIO-06` PASS, and the All-in-One cell also shows the Panel still healthy and `systemd-analyze security` below the previous exposure level.

## 5. Coordination with the changes in flight

- [ ] 5.1 `spec-doc-alignment` (37/39) owns `MODIFIED` blocks in `live-vps-e2e`; this change only adds a requirement there. Confirm after its two validation tasks land that `openspec validate panel-service-hardening --strict` still passes and that the `live-vps-e2e` requirement list contains both its corrections and this addition. Verify: the strict validation is green and `grep -c '^### Requirement:'` on the merged spec equals the sum of the distinct requirements.
- [ ] 5.2 `node-api-prestart-isolation` (0/11) adds a second case to `tools/podman_e2e/aio.py` and the same five case artefacts. Whichever change lands second regenerates the catalog and the parity page. Verify: after both are applied, `python3 -m tools.podman_e2e.catalog check` is `CATALOG: PASS` and the case inventory holds both new ids.
