# Proposal

## Why

GitHub Actions CI currently wastes ~40% of heavy container minutes per pull request while exposing PR merges to timeout exhaustion and slow lint feedback:

1. **Duplicate full-suite Podman matrices (`20` cells instead of `12`)**: In [podman-acceptance.yml](.github/workflows/podman-acceptance.yml), `aio-lifecycle-recovery` (4 distros) and `multi-node-lifecycle-recovery` (4 distros) re-run the exact same full 132-case `aio` and 145-case `multi-node` suites solely to pass `--require-group recovery`. Every `pull_request` into `develop` executes 20 systemd/Podman cells instead of 12, while `tests/cases/gates.yaml` and GitHub ruleset `28304491` lock those 5 check names as required merge gates.
2. **All-in-One budget starvation (Backlog #20)**: In GitHub Actions run `47269404461`, `aio` on `ubuntu-24.04` exhausted its `2700s` (`45m`) budget at `2767s`, leaving 73 cases `INCOMPLETE` — before `default-hysteria2` added 2 more data-plane cases and Hysteria2 lifecycle/rollback assertions. Meanwhile, `panel-only` (8 cases) over-allocates `4500s` (`90m` timeout).
3. **Single-process `nonroot` unit bottleneck and slow lint feedback**: `tests/run_ci.py --suite nonroot` runs all `4,307` unit tests across `119` modules serially in one Python process (historical measurement in [lint-and-nonroot.yml](.github/workflows/lint-and-nonroot.yml): `2,677` tests took `3,031s` / 51m — and the suite has grown +61% since then, approaching its `90m` job timeout). Static checks (ShellCheck, OpenSpec, completeness) sit in the same job, while `gowave-cleanup.sh` is omitted from CI ShellCheck and `@fission-ai/openspec` is installed unpinned.
4. **Workflow duplication and minor hygiene gaps**: `.github/workflows/podman-acceptance.yml` repeats identical 45-line runner setup/image-load/verify/upload blocks five times (~225 duplicated lines); `sudo python3` invocations run against system Python rather than `actions/setup-python`'s `pip install PyYAML`; `live-vps-unit.yml` lacks `concurrency` cancellation and `timeout-minutes`; and `systemd-acceptance.yml` pulls base images fresh without reusing cached base tarballs.

## What Changes

- **Single-wave Podman matrix with artifact-backed recovery verification**:
  - Run `aio-podman-acceptance` and `multi-node-podman-acceptance` once per distribution with `--require-group recovery` enabled across `push` (`develop`), `pull_request` (`develop`), and `workflow_dispatch`.
  - Eliminate the 8 duplicate Podman cells (`aio-lifecycle-recovery` and `multi-node-lifecycle-recovery` matrices) while preserving all **5** required check names in GitHub ruleset `28304491` without manual ruleset disruption.
  - Convert `All-in-One Lifecycle and Recovery Acceptance` and `Multi-Node Lifecycle and Recovery Acceptance` into fast (<1 min) audit jobs (`needs: aio-podman-acceptance` / `needs: multi-node-podman-acceptance`) that download all 4 distribution `result.json` artifacts and run `python3 -m tools.podman_e2e.gate --verify-group recovery --topology <topo> --artifacts <dir>` to prove every distribution passed at one commit and declared+passed every ID in `groups.required_ids("recovery", topology)`.
  - Extend `tools/podman_e2e/gate.py` and `tests/cases/gates.yaml` schema to validate both `matrix` checks and `recovery-audit` checks (refusing missing `--require-group recovery` on source matrices, missing distribution artifacts, mismatched commits, or skipped failure checks).
- **Right-sized acceptance budgets and timeouts (incorporates Backlog #20)**:
  - Raise `topologies.aio.runtime_budget_seconds` from `2700` to `3600` and job `timeout-minutes` from `60` to `75` (preserving `>= 900s` headroom).
  - Right-size `topologies.panel-only.runtime_budget_seconds` from `4500` to `2700` and job `timeout-minutes` from `90` to `60` (still >2.5× its `1079s` baseline).
  - Re-align `runtime_budget.pre_push_total_seconds` (`9600` -> `10500`) and single-wave `runtime_budget.pr_total_seconds` (`12600` -> `7200`) in `tests/cases/matrix.yaml` and `tools/podman_e2e/gate.py`.
- **Parallel & shardable `tests/run_ci.py` and fast-fail lint/nonroot split**:
  - Add `--workers N` (class-level process-pool parallelism) and `--shard K/N` (deterministic disjoint partitioning with completeness proof) to `tests/run_ci.py`, preserving serial `--workers 1` default and strict EUID privilege separation.
  - Split `lint-and-nonroot.yml` into a fast `Static Lint & Contracts` job (1–2 min fail-fast: ShellCheck including `gowave-cleanup.sh`, pinned `@fission-ai/openspec` `validate --all --strict`, `run_ci.py --check-completeness`, `catalog check`, `trace --strict`, `gate --check`, `test_map check`) and a parallelized `Suite Nonroot` job (`--workers 4`, dependent on fast static pass so broken lint/contracts never spend 15+ minutes running `nonroot`).
  - Include `gowave-cleanup.sh` in `tests/test_nonroot_lint.py` syntax checks.
- **Composite action extraction & workflow isolation/hygiene**:
  - Extract duplicated Podman runner setup, base-image restore/load, runtime check (`cgroup v2` + `netavark`), suite execution, `trace --verify-run`, and artifact upload into a local composite action `.github/actions/podman-acceptance-cell/action.yml`, and teach `tools/podman_e2e/gate.py` to audit resolved action inputs alongside job steps.
  - Extend `tests/test_ci_isolation.py` to scan `.github/actions/**/*.{yml,yaml}` under the exact same isolation invariants as `.github/workflows/` (no `secrets.*`, `vars.*`, `REMOTE_PROGRAMS`, or `run_live_vps`).
  - Add `concurrency` (`cancel-in-progress: true` on PRs), explicit `timeout-minutes`, and `actions/checkout@v6`/`setup-python@v6` to `live-vps-unit.yml` without modifying its `LOCAL-01` credential-free commands.
  - Explicitly install `python3-yaml` via APT wherever `sudo python3` executes (`podman-acceptance.yml` / composite action, `root-integration.yml`) so system Python matches `setup-python` dependencies, and evaluate/enable read-only base-image cache reuse in `systemd-acceptance.yml`.
- **Non-goals (explicitly excluded)**:
  - No `push` triggers on feature branches and no `paths:` / `paths-ignore:` filters on required-check workflows.
  - No scheduled/nightly workflows (`test_ci_isolation.py` keeps schedules disallowed).
  - No reduction of the 4-distribution acceptance matrix (`debian-12`, `debian-13`, `ubuntu-24.04`, `ubuntu-26.04`) or removal of required checks from ruleset `28304491`.
  - No changes to `main-release-guard.yml`, live VPS execution policy, or Docker Hub credentials/secrets.

## Capabilities

### New Capabilities
- `ci-pipeline`: Fast-fail static lint and contract verification, class-parallel and deterministically shardable `tests/run_ci.py` execution, local composite action security auditing, deterministic system-Python dependencies, and PR concurrency/timeout hygiene across GitHub Actions workflows.

### Modified Capabilities
- `podman-e2e`: Single-wave four-distribution Podman acceptance matrices running with `--require-group recovery` and artifact-backed recovery-gate audit jobs (`--verify-group`), plus updated `aio` (`3600s` / `75m`), `panel-only` (`2700s` / `60m`), and single-wave tier budgets (#20).

## Impact

- **CI Runner & Entrypoint**: `tests/run_ci.py`, `tools/podman_e2e/gate.py`, `tests/cases/gates.yaml`, `tests/cases/matrix.yaml`
- **Workflows & Actions**: `.github/workflows/podman-acceptance.yml`, `.github/workflows/lint-and-nonroot.yml`, `.github/workflows/live-vps-unit.yml`, `.github/workflows/root-integration.yml`, `.github/workflows/systemd-acceptance.yml`, `.github/actions/podman-acceptance-cell/action.yml`
- **Unit & Contract Tests**: `tests/test_ci_isolation.py`, `tests/test_ci_workflows.py`, `tests/test_podman_gate.py`, `tests/test_podman_budget.py`, `tests/test_nonroot_lint.py`, plus new unit tests for `tests/run_ci.py` `--workers`/`--shard` and registered suites
- **Documentation**: `docs/PODMAN_E2E.md`, `docs/PODMAN_E2E_DISCOVERY.md`, `docs/BACKLOG.md` (closing #20), `docs/TEST_MAP.md`
