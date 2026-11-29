# Tasks

## 1. Snapshot and journal carry the identity records

- [ ] 1.1 Extend the pre-change snapshot in `cmd_domain_change` (and `prepare_update_snapshot` where it already copies `state.json`) so it preserves the top-level `panelDomain`/`realityDomain`, the matching `nodes[]` entries and the Host payloads this installation owns. Add a test in `tests/` that asserts the snapshot restores those keys after a simulated failure, not only the NGINX and ACME trees.
- [ ] 1.2 Register the previous and target identity in the existing transaction journal before the first Panel write, so a SIGKILL between writes is visible to `recover`. Cover it with a unit test that parses the journal written by a stubbed rename.

## 2. Rewrite the persisted references — B05-01

- [ ] 2.1 Write `panelDomain` and `realityDomain` in `state.json` atomically (temporary sibling, `fsync`, `rename`, directory sync) and update only node entries whose `realityDomain` matches the previous REALITY domain. Leave remote edges untouched and print them.
- [ ] 2.2 Update every owned Panel Host record that names the old Panel or REALITY domain through the existing ownership pairing. Refuse on a conflicting record instead of creating a duplicate remark, and test the refusal path.
- [ ] 2.3 Recompile or patch the compiled profile through the Panel API and verify it reports the new domains; when the Panel cannot be reached, fail before the success banner.

## 3. Gate success on read-back and roll back otherwise

- [ ] 3.1 Re-read `state.json`, the Host list and the compiled profile after writing, and derive the subscription base and login URL from the new state. Print `Domain change completed and verified successfully` only when all agree.
- [ ] 3.2 Extend `rollback_domain_change` to restore the identity fields and Host payloads captured in 1.1, and assert in a test that a failed rename leaves the previous domains in state, Hosts and profile.
- [ ] 3.3 Add a negative test that fails on the current code: after a successful rename, `gowave-auto.sh user links` (or its underlying state read) names the new Panel domain and the Host records carry it. Run `bash -n` and ShellCheck on the changed scripts.

## 4. Acceptance

- [ ] 4.1 Prove the success path and one failure path in a disposable Podman All-in-One cell: a rename updates state, Hosts, profile and user links together; an unreachable Panel aborts before the success banner and the rollback restores the old identity.
- [ ] 4.2 Record the run directory and the commit it reviewed as the evidence for this change.
