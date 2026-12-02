# Tasks

## 1. Node installer is verified by default (1 task)

- [x] 1.1 B09-01 `modules/node.sh:317` — `install_local_node` runs the installer it fetched from the mutable `main` branch because `require_pinned_installer` defaults to `0` and `gowave-auto.sh` never sets it, so neither the pin nor `verify_node_installer_digest` is consulted (+2 more). Acceptance: a test drives `install_local_node` with the pinning switches unset against a stubbed fetch and asserts no execution happens before the digest check, is red on the current default, and turns green while `GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1` still warns and records the override.
  - Done: `install_local_node` now requires the pin (`require_pinned_installer=1`); the floating fetch is reachable only through `GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1`, which prints a warning naming the mutable `main` branch and the line `GOWAVE_NODE_INSTALLER_OVERRIDE=floating …`; the branch URL is one module constant used by both. `verify_node_installer_digest` now refuses an absent digest instead of returning 0. New `TestDefaultInstallerIsDigestVerified` (6 tests) drives the real function against a stub `curl`: `python3 -m unittest tests.test_node_integration` → `Ran 155 tests in 9.2s OK` (this class plus 2.1's); `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS` (class assigned to `nonroot`).
  - Red form (module reverted to `0069c19`, same tests): `the default install fetched ['-fsSL', 'https://raw.githubusercontent.com/aaaSaZaN/gowave-node/main/install.sh', …]` (`AssertionError: …/gowave-node/7b3514d…/install.sh not found`), plus `AssertionError: "mutable 'main' branch" not found in ''` and two cases where the unverified installer was executed and the run exited 0. 5 of 6 failed; the sixth is the source guard on the manager, which was already true.
  - Not run: the Podman cells and `--suite nonroot` (7.1/7.2 are the operator's). The two tests that pinned the old default were re-anchored rather than relaxed: `TestFloatingInstallerTempFile` defines the floating URL the extracted slice now reads, and the gate case hands over explicitly empty pins to reach the missing-pin refusal.

## 2. One authoritative installer pin (1 task)

- [x] 2.1 B47-01 `tools/podman_e2e/aio.py:9965` — the installer commit literal is duplicated and injected through `GOWAVE_NODE_INSTALLER_COMMIT`, so PINNED-INSTALLER-HOSTS compares the fixture against itself and never notices a product pin bump in `gowave-node-auto.sh` (+1 more). Acceptance: a test derives the expected pin from the product default instead of the env-injected literal, so editing only the product pin makes the case fail; red before the fix, green after.
  - Done: the commit and digest now live in one table, `modules/node_installer_pin.sh`, read by `modules/node.sh`, by `gowave-node-auto.sh` (which lost its two literal defaults), by the manager's two payload calls in `gowave-auto.sh`, and by `tools/podman_e2e/aio.py` (`installer_pin()`), whose `PINNED-INSTALLER-HOSTS` case no longer injects `GOWAVE_NODE_INSTALLER_COMMIT` at all — the product's own default answers. `aio.py` edit is confined to that case and its expectations. New `TestInstallerPinTable` (4 tests): `python3 -m unittest tests.test_node_integration` → `Ran 155 tests in 9.2s OK`; `tests.test_podman_aio` → `Ran 438 tests in 96.7s OK`; `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`; `bash -n` + ShellCheck clean on the four touched scripts.
  - Red form: with `modules/node_installer_pin.sh` absent (all four consumers as at `0069c19`) the class reports `Ran 4 tests … FAILED (failures=4)`, each `AssertionError: False is not true : the installer pin table is missing: …/modules/node_installer_pin.sh`; with the table present and the consumers reverted, `Ran 4 tests … FAILED (failures=3)` with `AssertionError: '7b3514d1…' unexpectedly found in '#!/usr/bin/env bash\n# gowave-node-auto.sh …'` and the same for `aio.py`. The case's own guard is falsifiable: `test_the_guard_fails_when_one_reader_resolves_another_pin` bumps the commit in a product copy and the harness URLs stop naming the payload's commit.
  - Not run: the Podman cells (they belong to the merged tree); the harness change is proven by the product's `git archive`d tree, not by a container run.

## 3. Release is bound to a clean commit (1 task)

- [x] 3.1 B62-01 `tools/prepare_release.py:39` — `prepare_release.py` archives the working tree: the commit argument is only regex-validated, never checked out or compared with `HEAD`, a dirty tree is not refused, yet the run prints the archive as built "from commit {commit}" (+2 more). Acceptance: a test runs a release build in a tree with an uncommitted tracked edit and asserts a refusal with no archive written, and a build from a committed tree records that commit and tree id; red before the fix, green after.
  - Done: `prepare_release.py` refuses a tree with any uncommitted path (the refusal names every path), resolves the commit with `git rev-parse --verify <commit>^{commit}`, and builds from `git archive --format=tar <commit>` — the commit's whole tree, not the hand-listed folders — into a temporary sibling that is fsynced and renamed. The artifact name carries `{tag}-{commit[:12]}` and the sidecar records `# commit <40>` and `# tree <40>` beside the digest (`sha256sum -c` still verifies it).
  - Green: `python3 -m unittest tests.test_release_artifacts` → `Ran 10 tests in 2.8s OK` (both classes new and registered in `nonroot`); `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.
  - Red form (old tool): the CLI probe in a fixture repository with ` M modules/run.sh` printed `Creating reproducible release archive: gowave-auto-nginx-v1.0.0.tar.gz from commit 70bb2d3…` and exited 0 with the archive on disk; the same fixture now exits 1 naming the paths (`Error preparing release: the working tree has uncommitted changes … modules/run.sh`) and writes no `dist/`. In the unittest run on the old tool the dirty-tree, untracked-file and unknown-commit cases error with `AttributeError: module 'tools.prepare_release' has no attribute 'ReleaseRefused'`, and the artifact-naming case fails with `'b8a1e093b955' not found in 'gowave-auto-nginx-v1.2.3.tar.gz'`.
  - Not run: a release build of this repository's own commit — the worktree carries this change, so the tool refuses it by design; the two recorded builds are 7.1's.

## 4. Release archive is reproducible (1 task)

- [x] 4.1 B62-02 `tools/prepare_release.py:38` — `tarfile.open(archive_path, "w:gz")` writes the live gzip mtime and the worktree members' `mtime`/`uid`/`gid` with no `SOURCE_DATE_EPOCH` and no normalisation, so two builds of one commit differ (+1 more). Acceptance: a test builds the same commit twice and asserts identical SHA-256; it fails on the current writer and passes after the normalisation.
  - Done: members are normalised (`mtime` = `SOURCE_DATE_EPOCH` when set else the commit's committer time, `uid`/`gid` 0, `uname`/`gname` `root`, `pax_headers` cleared), sorted by name, and written through `gzip.GzipFile(filename="", mtime=0)` into `TAR_FORMAT`; an unreadable `SOURCE_DATE_EPOCH` is refused.
  - Green: `python3 -m unittest tests.test_release_artifacts` → `Ran 10 tests in 2.8s OK`; the two builds after a 1.2 s gap report one digest; member mtimes equal the commit's `%ct`, the gzip header's mtime field is 0.
  - Red form (old writer): `AssertionError: '570eb419…' != 'c46a7b9a…'` for the same commit built twice, `AssertionError: 1796156118 != 0 : the gzip mtime is what made two rebuilds differ`, and `['modules', 'modules/run.sh', 'assets', …] != ['LICENSE', 'assets', 'assets/site.html', 'modules', …]` for the sorted names.
  - Falsifiability: `test_the_writer_is_what_makes_two_builds_equal` swaps in an unnormalised writer and the two builds differ, so the equality is held by the writer rather than by the test.

## 5. Status fidelity in the live runner (2 tasks)

- [x] 5.1 B62-03 `tools/test_live_vps.py:563` — a phase prerequisite that is not PASS makes the runner `return 1` (its FAIL status) while the `finally` block records `INCOMPLETE`, and the verify/traffic/negative modes read Master admin credentials before the phase gate (+2 more). Acceptance: a test starts `--mode verify` on a run whose install is not PASS and asserts the documented INCOMPLETE exit status with `overall == "INCOMPLETE"` in `result.json` and no credential read; red before the fix, green after.
  - Done: every prerequisite gate (install, verify, traffic, negative, teardown baselines) now returns `prerequisite_exit_status(recorded_status)` — `1` for FAIL/ERROR/TEARDOWN_FAILED, `2` for INCOMPLETE/SKIP/UNKNOWN/absent, i.e. the same status the `finally` writes — and prints the recorded status it refused on. The Master's admin credential is read by `read_panel_credentials()` inside the verify, traffic and negative phases, after their gates, and only once.
  - Green: `python3 -m unittest tests.test_live_vps_status` → `Ran 9 tests in 0.02s OK`; the run is driven through the product's own `main` with the hosts, locks, CA bundle and Panel replaced, and the verdict is read from `result.json`. `tests.test_podman_runstate_cases`, `tests.test_podman_vision`, `tests.test_podman_skip_policy` and `tests.test_live_vps_negative` → `Ran 76 tests in 128.6s OK`.
  - Red form (runner reverted to `0069c19`): `AssertionError: 1 != 2 : INCOMPLETE is exit 2, which is what the artifact says`; `AssertionError: 1 != 2` for the run with no install record; `AssertionError: Lists differ: [<FakeSSHClient …>] != []` — the credential was read before the gate.
  - Not run: a live VPS pair (7.1/7.2 are the operator's, and `--mode verify` against a host belongs to the live contour).

- [x] 5.2 B62-04 `tools/test_live_vps.py:682` — the Traffic phase wraps the `v2ray-json` subscription fetch in a bare `except Exception: pass`, so `xray_raw_outbounds` stays empty, every Xray case drops out and the suite reports INCOMPLETE without a diagnostic (+1 more). Acceptance: a test makes the `v2ray-json` fetch fail and asserts the phase names the failing fetch in `result.json` instead of an unexplained INCOMPLETE; red before the fix, green after.
  - Done: the fetch is `fetch_v2ray_json_outbounds()`, which raises; the phase catches it once, records `describe_fetch_failure(error)` as `results.traffic.xray_subscription = {"status": "INCOMPLETE", "error": …}`, appends the case `XRAY-SUBSCRIPTION-FETCH` to `xray_results` and prints the line. No case disappears from the report.
  - Green: `python3 -m unittest tests.test_live_vps_status` → `Ran 9 tests in 0.02s OK`; the traffic phase is driven through `main` with only `urlopen` failing for the `v2ray-json` URL, and the verdict is read from `result.json` (`overall` INCOMPLETE, the fetch named in both the phase record and the case list).
  - Red form (runner reverted to `0069c19`): `AssertionError: 'v2ray-json' not found in '{"status": "INCOMPLETE", "xray_results": [], "mihomo_results": {"status": "PASS", "results": []}}' : the traffic record does not name the fetch that never answered`.
  - Not run: a live VPS pair; the failing fetch is produced by the stub, not by a Panel.

## 6. Pre-push gate refuses a dirty tree (1 task)

- [x] 6.1 B62-05 `tools/pre_push_e2e.py:184` — `pre_push_e2e.py` prints `(tree: dirty)` from `repository_state()` and still judges the push with suites that ran against the dirty worktree (+1 more). Acceptance: a test modifies a tracked file and asserts the gate exits non-zero naming that path, while `--allow-dirty` passes and records the override in the run artifact; red before the fix, green after.
  - Done: `repository_state()` now returns `(commit, dirty_paths)`, `dirty_paths()` reads the raw porcelain output (the stripped copy lost the first path's first character), and the gate refuses a dirty tree before the first suite, naming every path. `--allow-dirty` runs the suites, prints that it is judging N uncommitted paths, and every exit writes `artifacts/pre-push/pre-push-<commit12>-<utc>-<pid>.json` with `commit`, `tree`, `dirty_paths`, `override`, `topologies` and `verdict` (the directory is git-ignored, so a record never dirties the next tree). `tools/podman_e2e/gate_tiers.py` was adapted to the new tuple — the only edit outside the cited file, required because its `GATE-PREPUSH` driver patched the old two-string result — and its gate runs now write their record into a temp directory.
  - Green: `python3 -m unittest tests.test_podman_pre_push` → `Ran 20 tests in 0.37s OK`, including `TestTheGateRefusesARealDirtyTree`, which edits a tracked file in a throwaway repository and runs the real `_git`; `python3 -m unittest tests.test_podman_gate_tiers` → `Ran 12 tests in 165.3s OK`; `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.
  - Red form (gate reverted to `0069c19`, same fixture repository with ` M modules/node.sh`): `EXIT 0 | suites run: 2`, stdout `pre-push: judging 1072271… (tree: dirty) with aio, multi-node`, empty stderr — the push continued on code nobody was pushing. The new gate on the same tree: `EXIT 1 | suites 0`, stderr names `modules/node.sh`, and `--allow-dirty` gives `EXIT 0 | suites 2` with `{"override": "--allow-dirty", "dirty_paths": ["modules/node.sh"], "verdict": "passed", …}`.
  - Not run: a real pre-push hook invocation on a contributor's machine (it runs the Podman cells).

## 7. Acceptance (2 tasks)

- [x] 7.1 Run the nonroot suite and the release build twice; record both SHA-256 values and the commit.
  - Done: on `f018fde` (this branch merged into `spec/review-remediation`), the tree both runs describe:
    `python3 tests/run_ci.py --suite nonroot` → `Ran 4078 tests in 3991.777s`, `OK (skipped=6)`, `rc=0`
    (log `/tmp/nonroot-suite-5.log`).
    The two builds were made in a clean detached worktree of that commit, because this checkout carries the
    operator's untracked `artifacts/`, `docs/EXECUTION-PLAN.md` and `skills/` and the tool refuses a tree any
    uncommitted path describes:
    `git worktree add --detach /tmp/gowave-release f018fde && cd /tmp/gowave-release &&
    python3 tools/prepare_release.py v0.0.1 $(git rev-parse HEAD) /tmp/release-a` (then `/tmp/release-b` two
    seconds later) → both report `Tree: 58b1af0e1293b089bf2ffeba7075a58e27883928` and
    `SHA-256 Checksum: 28d8d131d9628bec10b08a647cac082ccc395f95716662ee3daf3decd0948581`, and
    `sha256sum` of both archives is that same digest. The artifact is
    `gowave-auto-nginx-v0.0.1-f018fdebfde6.tar.gz`, its sidecar carries `# commit
    f018fdebfde62fdc5fc7f4bc87d0fb8ac3b35ea8` and `# tree 58b1af0e1293b089bf2ffeba7075a58e27883928`.
  - Not run: the Podman cells — this task names the suite and the builds; the aio cell is re-run after this
    merge as part of the final acceptance.
- [x] 7.2 Record, per finding, the failing assertion observed before the fix.
  - Each finding's red form is recorded under its own task above, observed on the pre-fix code at `0069c19`:
    B09-01 — `the default install fetched ['-fsSL', 'https://…/gowave-node/main/install.sh', …]` and the
    unverified installer executed with exit 0; B47-01 — `AssertionError: False is not true : the installer pin
    table is missing` (4/4), then `'7b3514d1…' unexpectedly found in '#!/usr/bin/env bash…'` for
    `gowave-node-auto.sh` and `aio.py`; B62-01 — the CLI printed `Creating … from commit 70bb2d3…` and exited
    0 with the archive on disk while `modules/run.sh` was modified, and the unit cases died on
    `AttributeError: module 'tools.prepare_release' has no attribute 'ReleaseRefused'`;
    B62-02 — `'570eb419…' != 'c46a7b9a…'` for one commit built twice, `1796156118 != 0` for the gzip mtime,
    and unsorted member names; B62-03 — `AssertionError: 1 != 2 : INCOMPLETE is exit 2, which is what the
    artifact says` and `Lists differ: [<FakeSSHClient …>] != []` for the credential read before the gate;
    B62-04 — `'v2ray-json' not found in '{"status": "INCOMPLETE", "xray_results": []…}'`;
    B62-05 — the gate printed `EXIT 0 | suites run: 2` on a tree with ` M modules/node.sh`. The last three
    were re-run by me against the merged tree as part of this task.
