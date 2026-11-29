# Tasks

## 1. The SIGTERM case observes the product — B54-01

- [ ] 1.1 Start the interrupted retry with a wrapper that writes the product PID (or its process group) to a file inside the container before exec, and signal exactly that PID/group instead of matching a command-line literal. Update `tools/podman_e2e/multi_node.py` around the `MN-COMPOSED-MIXED` interruption step.
- [ ] 1.2 Assert on the product's own exit status and on the compensation evidence, not on the `exec_bash` wrapper's status. Add a negative test: a product that traps SIGTERM and exits 0 must make the case fail.
- [ ] 1.3 Prove the case with a mutation probe: remove the product's SIGTERM handling and confirm the case goes red for the right reason; record both outcomes in the case evidence.

## 2. The subscription probe emits no credential values — B59-01

- [ ] 2.1 Replace `proxy_details` value copying in `tools/podman_e2e/subscription_probe.py` with counts, transport families and non-secret endpoint names. Mask by credential key (`password`, `uuid`, `token`, `key`, `secret`, `auth`) before any value reaches `facts`.
- [ ] 2.2 Add a unit test with an unknown credential field (a key the registry has never seen) and assert its value never appears in probe stdout. Extend the existing redaction test so the assertion reads the probe output, not only the exported report.
- [ ] 2.3 Grep the probe module and the live-VPS subscription probe for other `password`/`uuid`/`token` value copies and apply the same rule, so the class is closed rather than the reported instance.

## 3. Falsifiability gate for touched cases

- [ ] 3.1 For every case this change touches, revert the product branch or delete the guard it pins and confirm the case fails; record the probe in the case evidence. A case that stays green is fixed as part of this change.
- [ ] 3.2 Add the rule to the acceptance-case authoring guidance in the repository so new cases carry it: every assertion names the input that makes it red; evidence fields come from measurements.
- [ ] 3.3 The remaining findings of the vacuity class are carried by the `harness-hygiene` change, which owns their fixes under the same rule; do not duplicate them here.

## 4. Acceptance

- [ ] 4.1 Run the affected Podman cells and confirm the modified cases are green for the right reason; record the run directory and commit.
- [ ] 4.2 Confirm no credential value appears in the captured artifacts of that run.
