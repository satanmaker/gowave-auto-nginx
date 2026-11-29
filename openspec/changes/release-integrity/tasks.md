# Tasks

## 1. Node installer is verified by default (1 task)

- [ ] 1.1 B09-01 `modules/node.sh:317` — `install_local_node` runs the installer it fetched from the mutable `main` branch because `require_pinned_installer` defaults to `0` and `gowave-auto.sh` never sets it, so neither the pin nor `verify_node_installer_digest` is consulted (+2 more). Acceptance: a test drives `install_local_node` with the pinning switches unset against a stubbed fetch and asserts no execution happens before the digest check, is red on the current default, and turns green while `GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1` still warns and records the override.

## 2. One authoritative installer pin (1 task)

- [ ] 2.1 B47-01 `tools/podman_e2e/aio.py:9965` — the installer commit literal is duplicated and injected through `GOWAVE_NODE_INSTALLER_COMMIT`, so PINNED-INSTALLER-HOSTS compares the fixture against itself and never notices a product pin bump in `gowave-node-auto.sh` (+1 more). Acceptance: a test derives the expected pin from the product default instead of the env-injected literal, so editing only the product pin makes the case fail; red before the fix, green after.

## 3. Release is bound to a clean commit (1 task)

- [ ] 3.1 B62-01 `tools/prepare_release.py:39` — `prepare_release.py` archives the working tree: the commit argument is only regex-validated, never checked out or compared with `HEAD`, a dirty tree is not refused, yet the run prints the archive as built "from commit {commit}" (+2 more). Acceptance: a test runs a release build in a tree with an uncommitted tracked edit and asserts a refusal with no archive written, and a build from a committed tree records that commit and tree id; red before the fix, green after.

## 4. Release archive is reproducible (1 task)

- [ ] 4.1 B62-02 `tools/prepare_release.py:38` — `tarfile.open(archive_path, "w:gz")` writes the live gzip mtime and the worktree members' `mtime`/`uid`/`gid` with no `SOURCE_DATE_EPOCH` and no normalisation, so two builds of one commit differ (+1 more). Acceptance: a test builds the same commit twice and asserts identical SHA-256; it fails on the current writer and passes after the normalisation.

## 5. Status fidelity in the live runner (2 tasks)

- [ ] 5.1 B62-03 `tools/test_live_vps.py:563` — a phase prerequisite that is not PASS makes the runner `return 1` (its FAIL status) while the `finally` block records `INCOMPLETE`, and the verify/traffic/negative modes read Master admin credentials before the phase gate (+2 more). Acceptance: a test starts `--mode verify` on a run whose install is not PASS and asserts the documented INCOMPLETE exit status with `overall == "INCOMPLETE"` in `result.json` and no credential read; red before the fix, green after.

- [ ] 5.2 B62-04 `tools/test_live_vps.py:682` — the Traffic phase wraps the `v2ray-json` subscription fetch in a bare `except Exception: pass`, so `xray_raw_outbounds` stays empty, every Xray case drops out and the suite reports INCOMPLETE without a diagnostic (+1 more). Acceptance: a test makes the `v2ray-json` fetch fail and asserts the phase names the failing fetch in `result.json` instead of an unexplained INCOMPLETE; red before the fix, green after.

## 6. Pre-push gate refuses a dirty tree (1 task)

- [ ] 6.1 B62-05 `tools/pre_push_e2e.py:184` — `pre_push_e2e.py` prints `(tree: dirty)` from `repository_state()` and still judges the push with suites that ran against the dirty worktree (+1 more). Acceptance: a test modifies a tracked file and asserts the gate exits non-zero naming that path, while `--allow-dirty` passes and records the override in the run artifact; red before the fix, green after.

## 7. Acceptance (2 tasks)

- [ ] 7.1 Run the nonroot suite and the release build twice; record both SHA-256 values and the commit.
- [ ] 7.2 Record, per finding, the failing assertion observed before the fix.
