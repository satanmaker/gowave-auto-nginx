# Tasks

## 1. Apply and verify the service policy

- [x] 1.1 Record the full upstream policy against an immutable source revision and release; write its settings into the base unit, with the managed path in `ReadWritePaths`, without creating a drop-in or changing runtime-directory handling. Verify the rendered unit and prove the test fails when the writer omits the writable path or a required directive.
- [x] 1.2 Add install-only effective policy, invocation and database owner/mode checks, retaining the shared health-only behavior of `verify_panel_startup`. Verify matching values pass, unavailable read-back and missing writable path fail, and a mismatch such as `ProtectSystem=full` names the property and prevents install success. On resume, reject missing or mismatched live-process evidence without restart or checkpoint changes. Cover unchanged `channel` and `domain-change` health behavior on a legacy unit.
- [ ] 1.3 Add install restart decisions and SQLite file permission repair. Through the shipped install path, verify a legacy active Panel needing new startup inputs restarts once, a mode-only repair on an otherwise compliant Panel does not restart, a compliant unchanged rerun keeps the invocation, and an incompatible pre-existing drop-in prevents success without being removed. Assert effective policy, live health and `0600 gowave:gowave` for the database and existing sidecars, and document the operator-visible migration path.

## 2. Measure the archived database and enforce restore permissions

- [ ] 2.1 Read mode, owner and group from the final staged database when writing the manifest. Exercise the real snapshot and manifest path with source modes `0600` and `0640`; both archived members are `0600`, and their manifest metadata matches the archive members. Preserve the Format v1 representation and leave other entries unchanged.
- [ ] 2.2 Enforce `0600 gowave:gowave` on the temporary restored database before atomic publication and Panel startup, independent of archive metadata. Verify a new archive and an older valid Format v1 archive restore healthy with the same destination permissions, and existing integrity and rollback tests still pass. Update operator documentation of the staged and restored modes in the same group.

## 3. Observe fresh installations in all advertised runners

- [ ] 3.1 Add `AIO-06` to the catalog, behaviours and traceability, deriving its assertion from `Master reports the effective service policy`. Declare Podman drivers for AIO and Multi-Node, the live implementation, and evidence for the effective properties, active invocation, absence of the upstream drop-in and database owner/mode.
- [ ] 3.2 Register the read-only Master probe in both Podman suites and wire equivalent read-back into the live runner for both deployments without invoking update. Verify suite selection in both Podman topologies and exercise the live dispatch with the existing fake SSH/test harness; prove a missing writable path or wrong database mode makes the probe fail. Keep the existing `AIO-04` fresh-install assertion.
- [ ] 3.3 Regenerate derived catalog/parity and verify the catalog check, strict traceability and suite-inventory guards. Exercise a normal database write through the running Panel in disposable acceptance, and require evidence from the service rather than a root shell writing the file.

## 4. Prove real update compatibility in isolation

- [ ] 4.1 Select and document a fixed source/target release pair, immutable artifact and checksum references, and a reproducible update discovery fixture if needed. Prove the actual Panel offers the target and the shipped helper can verify it. Use a dedicated disposable Podman cell with a bounded timeout; do not mutate regular suite cells or any live VPS.
- [ ] 4.2 Run the actual in-panel request and record the serving source version, the new helper invocation and completion for this request, the serving target version and upstream drop-in creation. Compare normalized policy including writable paths and database owner/mode. Verify a no-op, missing helper completion, or changed property is not accepted. Report the exact pair and evidence in the run artifact.

## 5. Integration and coordination

- [ ] 5.1 Run `bash -n` and `shellcheck --severity=error` for each changed shell script. Run `python3 tests/run_ci.py --check-completeness` and `python3 tests/run_ci.py --suite nonroot`; record exact commands, exit codes and the suite's own verdict.
- [ ] 5.2 Run the first-install AIO probe on all four supported distributions and Multi-Node on a named distribution; cite each `result.json` with `AIO-06` PASS, the running invocation, database evidence and Panel health. Prove the live read-back on an authorized fresh Master run before claiming live acceptance; do not trigger a live update. Record the separate update cell verdict and do not infer coverage beyond the measured matrix.
- [ ] 5.3 Run `openspec validate panel-service-hardening --strict`, check that the existing `live-vps-e2e` scenarios owned by `spec-doc-alignment` are preserved, and reconcile the acceptance inventory with `node-api-prestart-isolation` if both changes have landed. Verify strict traceability and distinct case identities against the reviewed combined tree, without fixed case totals.
