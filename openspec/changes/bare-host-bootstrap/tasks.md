# Tasks

## 1. The documented start works on a host without git or sudo

- [ ] 1.1 In `README.md` and `README.ru.md` replace the Quick start fenced block with the root-first form (`apt-get update && apt-get install -y git ca-certificates`, clone, `cd`, `./gowave-auto.sh`) and put the sudo-user and `su -` variants in prose so each page keeps exactly one executable block; update the expected token list in `tests/test_readme.py:92` in the same step. Verify: `python3 -m unittest tests.test_readme` passes, both pages carry the identical block, and the block names `ca-certificates` (on `debian:12` a `--no-install-recommends git` install fails the clone with `CAfile: none`, so dropping it is a regression, not a tidy-up).
- [ ] 1.2 Rewrite the installation section's "If Git is missing" fallback in both READMEs to the same root-first form (no `sudo`-only block) and adjust the sentence that sends a reader with a missing Git to that section. Add a `tests/test_readme.py` assertion that the fallback block and the Quick start block agree token for token. Verify: `python3 -m unittest tests.test_readme` passes; `grep -n 'sudo apt-get update' README.md README.ru.md` matches only the prose sentence that names `sudo` as a variant, never a fenced block.
- [ ] 1.3 Correct the requirements row in both READMEs: root (or `sudo`) access, and Git obtained by the Quick start's first line, with the installer bootstrapping the remaining runtime packages. Verify: `python3 -m unittest tests.test_readme` passes and the row's text is read back in the task result.

## 2. A mutating command refuses a non-root caller before it mutates

- [ ] 2.1 Add `require_root <action>` to `modules/preflight.sh`: exit `0` for `EUID 0`, otherwise write the three-line English refusal naming root, `sudo` and `su -` to stderr and return `1`. Verify: `bash -n modules/preflight.sh`, `shellcheck --severity=error modules/preflight.sh`, and a direct probe — as the current non-root user `bash -c 'source modules/preflight.sh; require_root probe'` returns `1` with the message, while the same probe under `sudo -n` prints nothing and returns `0`.
- [ ] 2.2 Call the guard in `cmd_install` after `preflight_require_inputs` and before `bootstrap_early_tools`, so the exit-`2` argument/terminal contract still answers first. Verify: as a non-root user `bash gowave-auto.sh install panel.example.com cover.example.com admin@example.com` exits `1` with the refusal, a `PATH`-first fake `apt-get` writes no marker file, and `bash gowave-auto.sh install` with no arguments and no terminal still exits `2` naming the missing arguments (`tests/test_wizard.py:1136-1163` stays green).
- [ ] 2.3 Call the guard in the mutating `node` subcommands — `add` (before `acquire_lock` and after its zero-argument usage hint), `rollback|remove`, `reapply` — and leave `node list` untouched. Verify: a non-root `node add worker-1 203.0.113.20 node1.example.net cover1.example.net` exits `1` with the refusal, and the existing `node list` behaviour is unchanged.
- [ ] 2.4 Call the guard in `switch_channel` (`modules/recovery.sh`), `cmd_domain_change`, `cmd_uninstall` and the `recover --boot-files|--boot-provision` branches, each before a prompt, a lock or a write. Verify: each command run as a non-root user exits `1` with the refusal and prints no prompt.
- [ ] 2.5 Add `TestRootPrecondition` to `tests/test_install_mode.py` and register the class in `tests/run_ci.py`: the refusal for `install` and `node add` (with a fake `apt-get` marker proving no package call), `status`/`health` still exit `0`, `node list` prints no refusal, and `restore` with no argument fails on its own usage instead of the guard. Verify: `python3 -m unittest tests.test_install_mode` passes, the class name appears in `tests/run_ci.py`, and the same tests pass under `--suite nonroot`.

## 3. Integration evidence

- [ ] 3.1 Run `bash -n` and `shellcheck --severity=error` over every changed script (`gowave-auto.sh`, `modules/preflight.sh`, `modules/recovery.sh`). Verify: both commands exit `0` and the task records the exact command lines used.
- [ ] 3.2 Run `python3 tests/run_ci.py --suite nonroot` to completion and record the verdict, the run directory and the number of tests executed. Verify: the run's own verdict line is quoted, not a log tail.
- [ ] 3.3 Run the documented four commands inside each base image pinned in `tests/cases/images.lock.yaml` — `debian:12`, `debian:13`, `ubuntu:24.04`, `ubuntu:26.04`: the APT line installs Git and `ca-certificates`, the clone lands, and `bash gowave-auto.sh` with stdin closed exits `2` with its usage text; then run `install` as uid 1000 in at least one image and record the refusal with no `apt-get` marker. Verify: one transcript per image is quoted with the tag and `PRETTY_NAME`, and the report names arm64 as not measured.

## Workflow follow-up

- `openspec validate bare-host-bootstrap --strict` before commit.
- Commit only the paths this change touches, on the current branch, and archive after merge.
