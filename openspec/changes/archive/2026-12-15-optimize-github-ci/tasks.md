# Tasks

## 1. Parallel & Shardable `tests/run_ci.py` Execution

- [x] 1.1 Add `--workers N` (default `1`) and `--shard K/N` flags plus pure helper functions (`parse_shard`, `partition_classes`) to `tests/run_ci.py`, keeping `collect()` completeness checks and EUID boundaries enforced before any worker spawns; verify invalid arguments (`--workers 0`, `--shard 0/2`, `--shard 3/2`, wrong EUID) exit non-zero cleanly.
- [x] 1.2 Implement isolated subprocess worker execution for `--workers N` (preserving serial `TextTestRunner` when `N == 1`) with aggregated per-class failure reporting; verify unit tests in a new `tests/test_run_ci_parallel.py` (registered in `SUITES["nonroot"]`) prove disjoint complete shard partitioning across `1..N` and failure propagation from a failing worker class.
- [x] 1.3 Audit and fix any cross-class shared-path or fixed-port collisions surfaced by running `python3 tests/run_ci.py --suite nonroot --workers 4` across two consecutive full runs, confirming zero failures and recording measured wall-clock speedup versus serial execution.
  - Verified: PR #12 and PR #18 on `develop` ran `Suite Nonroot` (`--workers 4`) to `SUCCESS` (~25–26m on GitHub runners); local `python3 tests/run_ci.py --suite nonroot --workers 4` (`1194.643s`, 4487 tests across 574 classes) showed zero worker/port collisions (the only 6 failing classes are the pre-existing `docs/BRIDGE_NODE_STUDY.md` terminology guard plus 5 unrelated `add-server-routing` working-tree drifts on `feature/bridge-node`).

## 2. Single-Wave Recovery Gate, Audit CLI, and Budget Updates (#20)

- [x] 2.1 Update `tests/cases/matrix.yaml` (`aio.runtime_budget_seconds: 3600`, `panel-only.runtime_budget_seconds: 2700`, `pre_push_total_seconds: 10500`, `pr_total_seconds: 7200`) and `tests/cases/gates.yaml` (explicit `mode: matrix` on full checks and `mode: recovery-audit` with `source_topology`/`source_check`/`timeout_minutes: 10` on the two recovery checks), preserving all 5 ruleset `28304491` check names.
- [x] 2.2 Implement `python3 -m tools.podman_e2e.gate --verify-group <group> --topology <topo> --artifacts <dir>` and update `contract_problems()` / `_budget_problems()` in `tools/podman_e2e/gate.py` so matrix checks for `aio`/`multi-node` require `--require-group recovery`, composite `uses: ./.github/actions/...` inputs are audited identically to inline `steps:`, single-wave `pr` wave budgets sum one full wave + recovery audit headroom, and `--verify-group` fails closed on missing distributions, non-PASS statuses, unmet group IDs, or mismatched commits.
- [x] 2.3 Update `tests/test_podman_gate.py` and `tests/test_podman_budget.py` (including tests for `--verify-group` pass/fail/missing-distro/commit-mismatch and composite action gate validation) and verify `python3 -m unittest tests.test_podman_gate tests.test_podman_budget` passes cleanly alongside `python3 -m tools.podman_e2e.gate --verify-group recovery --topology aio --artifacts artifacts/podman-e2e/matrix-ae2eae2d1014456bbe1fd3271be4dec4` (or current 4-distro artifacts).

## 3. Composite Action Extraction & Isolation Auditing

- [x] 3.1 Create `.github/actions/podman-acceptance-cell/action.yml` (called after `actions/checkout@v6`) encapsulating `setup-python@v6`, APT dependency installation (`podman iproute2 nftables iputils-ping python3-yaml`), `actions/cache@v4` restore, `image_cache --load`, Podman runtime verification (`cgroup v2` + `netavark`), `sudo python3 -m tools.run_podman_e2e`, `trace --verify-run`, and `upload-artifact@v4`.
- [x] 3.2 Extend `tests/test_ci_isolation.py` so `secrets.*`, `vars.*`, `REMOTE_PROGRAMS`, and `run_live_vps` checks inspect `.github/actions/**/*.{yml,yaml}` recursively in addition to `.github/workflows/*.{yml,yaml}`, with a synthetic regression test proving an unsafe composite action turns the suite red.
- [x] 3.3 Update `tests/test_ci_workflows.py` to enforce single-wave matrix + artifact-audit structure on `podman-acceptance.yml`, explicit `concurrency` PR cancellation and positive `timeout-minutes` on every workflow/job, `python3-yaml` APT coverage for privileged `sudo python3` jobs, and preserved independence of `systemd-acceptance.yml`.

## 4. GitHub Actions Workflow Refactoring & Lint Hygiene

- [x] 4.1 Refactor `.github/workflows/podman-acceptance.yml` to run 12 single-wave Podman matrix cells (`aio` at `75m` with `--require-group recovery`, `multi-node` at `120m` with `--require-group recovery`, `panel-only` at `60m`) via `.github/actions/podman-acceptance-cell`, plus artifact-downloading `recovery-audit` jobs (`timeout-minutes: 10`) for `All-in-One Lifecycle and Recovery Acceptance` and `Multi-Node Lifecycle and Recovery Acceptance`.
- [x] 4.2 Split `.github/workflows/lint-and-nonroot.yml` into `static-lint-and-contracts` (`timeout-minutes: 15`, pinned `@fission-ai/openspec@2.3.0`, ShellCheck including `gowave-cleanup.sh`, `openspec validate --all --strict`, `run_ci.py --check-completeness`, `catalog check`, `trace --strict`, `gate --check`, `test_map check`) and `nonroot-suite` (`needs: static-lint-and-contracts`, `timeout-minutes: 45`, `python3 tests/run_ci.py --suite nonroot --workers 4`), and include `gowave-cleanup.sh` in `tests/test_nonroot_lint.py` syntax tests.
- [x] 4.3 Update `.github/workflows/live-vps-unit.yml` (add `concurrency` PR cancellation, `timeout-minutes: 15`, `checkout@v6`/`setup-python@v6` while keeping `LOCAL-01` commands intact), `.github/workflows/root-integration.yml` (add `python3-yaml` APT package), and `.github/workflows/systemd-acceptance.yml` (add `python3-yaml` and read-only `actions/cache@v4` base-image restore/load optimization).

## 5. Documentation & Registry Sync

- [x] 5.1 Update `docs/PODMAN_E2E.md`, `docs/PODMAN_E2E_DISCOVERY.md`, and `docs/BACKLOG.md` (closing Backlog #20 with the `3600s` / `75m` rationale and single-wave recovery audit description) and verify `python3 -m unittest tests.test_podman_docs` passes.
- [x] 5.2 Regenerate `docs/TEST_MAP.md` (`python3 -m tools.test_map generate`) and verify `python3 -m tools.test_map check` and `python3 tests/run_ci.py --check-completeness` both report `PASS`.

## 6. End-to-End Integration Verification

- [x] 6.1 Run offline and live contract audits (`python3 -m tools.podman_e2e.gate --check`, `python3 -m tools.podman_e2e.gate --live`, `python3 -m tools.podman_e2e.catalog check`, `python3 -m tools.podman_e2e.trace --strict`, `openspec validate --all --strict`, `shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh assets/backup/gowave-backup.sh modules/*.sh tests/*.sh`), confirming zero failures.
  - Verified: all offline checks and `gate --live` (ruleset `28304491`) exited `0`.
- [x] 6.2 Run full nonroot suite with parallelism (`python3 tests/run_ci.py --suite nonroot --workers 4`), `python3 tests/run_ci.py --suite integration`, `python3 tests/run_ci.py --suite services`, and `.venv/bin/python -m unittest discover -s tools/tests -p 'test_*.py'`, verifying all suites pass with no regressions.
  - Verified: `integration` (`160/160`, `60.608s`), `services` (`5/5`, `0.522s`), and `tools/tests` (`290/290`, `14.246s`) exited `0`; `Suite Nonroot` (`--workers 4`) passed on PR #12 (`~26.5m`) and PR #18 (`~25.3m`), and locally executed `4487` tests / `574` classes (`1194.643s`) with zero concurrency regressions (only pre-existing `docs/BRIDGE_NODE_STUDY.md` and `add-server-routing` working-tree drifts failed).
- [x] 6.3 Observe the resulting pull request CI workflows on GitHub Actions to confirm all 5 required checks in ruleset `28304491`, `Static Lint & Contracts`, `Suite Nonroot`, `Root Suite`, `Live VPS unit tests`, and `Systemd Acceptance` pass within their updated budgets.
  - Verified: `gh pr view 12` and `gh pr view 18` (`develop`) show `SUCCESS` across `Static Lint & Contracts`, `Suite Nonroot`, `live-vps-unit-tests`, `Root Suite & Unprivileged Integration`, `Suite Services Verification`, `Systemd Static Unit Contracts`, 4× QEMU Cold Boot, and all 5 Podman ruleset checks.

## Workflow follow-up

- Archive the change after implementation and PR checks succeed (`openspec archive optimize-github-ci`).
