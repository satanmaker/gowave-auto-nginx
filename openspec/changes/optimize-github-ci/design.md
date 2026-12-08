# Design

## Context

See [proposal.md](proposal.md) for motivation and baseline measurements (`4,523` unit tests across `130` modules; `nonroot: 4,307`; `20` Podman cells per PR; AIO `ubuntu-24.04` hitting `2767s > 2700s` in run `47269404461`; ruleset `28304491` enforcing five required checks).

Three structural constraints shape the design:
1. **Merge-gate coupling across three authorities**: [tests/cases/gates.yaml](../../../tests/cases/gates.yaml), [.github/workflows/podman-acceptance.yml](../../../.github/workflows/podman-acceptance.yml), and GitHub ruleset `28304491` must stay equal under `python3 -m tools.podman_e2e.gate --check` and `--live`, and no required-check workflow may declare `paths:` or `paths-ignore:`.
2. **Isolation & independence contracts**: [tests/test_ci_isolation.py](../../../tests/test_ci_isolation.py) forbids secrets/variables, remote tools, schedules, and non-read-only permissions across every workflow YAML; [tests/test_ci_workflows.py](../../../tests/test_ci_workflows.py) and `LOCAL-01` pin the independence of `systemd-acceptance.yml` (`multi-node-podman`, `qemu-cold-boot`) and `live-vps-unit.yml`.
3. **Host-interpreter privilege split**: Jobs running `sudo python3 ...` (such as `tools.run_podman_e2e` and `--suite root`) invoke `/usr/bin/python3`, whereas `actions/setup-python` + `pip install` populates a separate toolchain interpreter under `/opt/hostedtoolcache`.

## Goals / Non-Goals

**Goals:**
- Cut PR Podman acceptance compute from `20` container cells to `12` cells (eliminating the `8` redundant recovery matrix cells) while preserving all `5` GitHub ruleset `28304491` required status checks.
- Fix AIO `runtime_budget_seconds` starvation (Backlog #20: `2700s` -> `3600s`, `60m` -> `75m`) and align `panel-only` (`4500s` -> `2700s`, `90m` -> `60m`) and single-wave tier budgets.
- Cut `lint-and-nonroot.yml` PR feedback latency by isolating a ~1–2 min fail-fast `Static Lint & Contracts` job ahead of a `--workers N` parallelized `Suite Nonroot` job.
- Eliminate ~225 lines of repeated YAML in `podman-acceptance.yml` via a local composite action audited by both `test_ci_isolation.py` and `gate.py`.
- Close deterministic runner gaps (`python3-yaml` APT install for `sudo python3`, `gowave-cleanup.sh` lint coverage, pinned `@fission-ai/openspec@2.3.0`, and PR `concurrency`/timeout on `live-vps-unit.yml`).

**Non-Goals:**
- Changing GitHub ruleset `28304491` contexts (keeps zero-downtime compatibility on PR merge).
- Reducing the 4-distribution matrix (`debian-12`, `debian-13`, `ubuntu-24.04`, `ubuntu-26.04`) or combining `systemd-acceptance.yml` into `podman-acceptance.yml`.
- Adding feature-branch `push` triggers, `paths:` filters, scheduled CI runs, or Docker Hub credentials.

## Decisions

### 1. Single-Wave Podman Execution + Artifact-Backed Recovery Audit

**Decision:** Pass `--require-group recovery` directly on `aio-podman-acceptance` and `multi-node-podman-acceptance` (covering both `push` to `develop`, `pull_request` to `develop`, and `workflow_dispatch`), remove the separate `aio-lifecycle-recovery` and `multi-node-lifecycle-recovery` container matrices, and convert `All-in-One Lifecycle and Recovery Acceptance` and `Multi-Node Lifecycle and Recovery Acceptance` into lightweight artifact-audit jobs (`needs: aio-podman-acceptance` / `needs: multi-node-podman-acceptance`) running:
```bash
python3 -m tools.podman_e2e.gate --verify-group recovery --topology <topology> --artifacts downloaded-artifacts
```

**Why this works cleanly without ruleset churn:**
- `--require-group recovery` adds **zero** extra test execution time: `tools/podman_e2e/runner.py` already executes all recovery cases in a normal `aio` or `multi-node` run; `--require-group` merely asserts after completion that every ID in `groups.GROUP_CASES["recovery"][topology]` was declared and passed, recording a `required_groups` audit block in `result.json`.
- Keeping the 5 check names as lightweight `recovery-audit` jobs preserves all 5 required status checks in ruleset `28304491` without needing manual GitHub UI/ruleset edits during rollout.
- Running `--verify-group` against all 4 downloaded distribution `result.json` artifacts independently proves: (a) all 4 distributions finished `overall == "PASS"` at one commit SHA, and (b) none of the distributions omitted or failed any recovery case ID.

**Contract schema updates (`tests/cases/gates.yaml` & `tools/podman_e2e/gate.py`):**
- Add explicit `mode` on each entry in `gates.yaml` (`mode: matrix` for full topology checks, `mode: recovery-audit` with `source_topology` and `source_check` for the two recovery checks).
- Update `gate.py`:
  - `aio` and `multi-node` `matrix` checks MUST include `--require-group recovery` in `suite_run_text` (even if `aio-podman-acceptance` itself runs on `push` to `develop` too).
  - `recovery-audit` checks MUST depend (`needs:`) on the corresponding primary matrix job (not duplicate it), keep `if: always() && (github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch')`, download all 4 distribution artifacts, and invoke `python3 -m tools.podman_e2e.gate --verify-group recovery --topology <topo>`.
  - `gate.py --verify-group <group> --topology <topo> --artifacts <dir>` scans all runs under `<dir>`, requires exactly the 4 pinned distributions (`target_image.DISTRIBUTIONS`), requires one shared non-empty git commit SHA, checks `overall == "PASS"`, checks `groups.unmet(groups.required_ids(group, topology), ...)` on each distribution's `result.json`, and checks `trace.run_count_problems` + recorded `required_groups` verdict.

**Alternatives considered:**
1. *Delete the 2 recovery checks from ruleset `28304491` and `gates.yaml`*: requires synchronizing a live GitHub Ruleset API edit outside the PR diff and leaves a window where either `develop` rejects PRs waiting on deleted checks or loses recovery check attribution. Artifact-backed audit achieves the full 40% runner savings atomically in Git with zero ruleset outage; ruleset simplification can always be done as a trivial follow-up later if desired.

### 2. Local Composite Action for Podman Cells + Recursive Isolation Auditing

**Decision:** Extract the repeated 45-line cell workflow body in `.github/workflows/podman-acceptance.yml` into `.github/actions/podman-acceptance-cell/action.yml` with explicit inputs:
- `distribution` (required)
- `topology` (required)
- `require-group` (optional, default `""`)
- `artifact-prefix` (required)

Callers run `actions/checkout@v6` first (so GitHub Actions can resolve the local composite action), and inside `podman-acceptance-cell/action.yml`, perform: `setup-python@v6`, APT install (`podman iproute2 nftables iputils-ping python3-yaml`) before any privileged Python invocation, cache restore (`actions/cache@v4`), `sudo python3 -m tools.podman_e2e.image_cache --load`, Podman runtime verification (`cgroup v2` + `netavark`), `sudo python3 -m tools.run_podman_e2e --distribution <d> --topology <t> [--require-group <g>]`, `trace --verify-run`, and `upload-artifact@v4`.

**Auditing updates so extraction cannot weaken checks:**
- `tests/test_ci_isolation.py` scans both `.github/workflows/*.{yml,yaml}` and `.github/actions/**/*.{yml,yaml}` so any step inside a composite action is subject to the exact same prohibitions on `secrets.*`, `vars.*`, `run_live_vps`, `live_vps_config.env`, and `REMOTE_PROGRAMS`.
- `tools/podman_e2e/gate.py` inspects either inline `steps:` or local composite `uses: ./.github/actions/...` `with:` inputs when verifying `--topology`, `--distribution`, `--require-group`, and `artifact-prefix`.

**Alternatives considered:**
- *Reusable workflow (`workflow_call`)*: cannot eliminate per-matrix YAML cleanly inside the same check-naming pattern without altering check context names (`caller / callee`). A local composite action preserves exact matrix job names (`All-in-One Podman Acceptance (${{ matrix.distribution }})`).

### 3. Class-Level Process Parallelism (`--workers`) and Deterministic Sharding (`--shard`) in `tests/run_ci.py`

**Decision:** Keep `SUITES` completeness validation (`collect()`) as the single authoritative gate, and add two orthogonal partitioning mechanisms to `tests/run_ci.py`:
1. **`--workers N` (default `1`)**:
   - When `N == 1`, behavior is unchanged (`unittest.TextTestRunner`).
   - When `N > 1`, `run_ci.py` still runs `collect()` once up front (proving zero unassigned/stale classes and zero duplicate test IDs), builds an ordered list of `(class_id, method_count)` from `SUITES[suite]`, and dispatches each `TestCase` class as an isolated unit to a bounded `concurrent.futures.ProcessPoolExecutor` / multiprocessing worker pool (passing `--worker-class <module.Class>` or `multiprocessing` `spawn`/`fork` entrypoint — prefer explicit subprocess or `spawn` worker with unbuffered class-level summary so C/stdout buffering and module-global mocks never bleed across classes!).
   - **Why subprocess/spawn per class batch (or persistent worker subprocesses reading class IDs)**: Several tests mutate `sys.path`, `sys.modules`, or env vars (`test_ci_isolation.py`, `test_wizard.py`); running classes in fresh worker Python processes guarantees zero cross-class state contamination, and **every worker emits structured pass/fail + test count**, aggregated at the end into a single clear failure summary and non-zero exit if any class fails or a worker crashes.
2. **`--shard K/N` (optional)**:
   - Deterministically sorts the suite's class IDs and partitions them into `N` contiguous or round-robin buckets (greedy LPT by method count or stable `(index % N) == (K - 1)` — note modulo / LPT over deterministically sorted `TestCase` classes guarantees `sum(len(shard_K)) == len(suite)` and zero intersection). Prefer weight-balanced deterministic assignment (seeded by fixed `(len(tests), class_id)` sort) so all shards have balanced runtime while staying 100% pure and testable.
   - Expose `--list-shard` / helper function `partition_classes(class_tests, shard_index, shard_count)` so unit tests directly assert that the disjoint union of shards `1..N` equals the full suite for every `suite` and `N in (1..8)`.

**Collision safety gate for `nonroot` under `--workers 4`:**
- Before enabling `--workers 4` in `lint-and-nonroot.yml`, run full `python3 tests/run_ci.py --suite nonroot --workers 4` repeatedly locally to verify zero temp-dir (`tempfile.TemporaryDirectory` vs fixed paths in `/tmp`), port, or fixture races (recall we just saw a fixed loopback DNS fixture race in Podman E2E!). Fix any shared `/tmp` literal path or port collision discovered during that stress run in its own scoped unit test.

**Alternatives considered:**
- *Split `nonroot` into two GitHub matrix shards only, keeping `--workers 1`*: spends 2 VM boots and still leaves each shard ~25–30 minutes long, whereas `--workers 4` utilizes all 4 vCPUs on GitHub's standard `ubuntu-24.04` runner inside a single VM (~15–20 min wall clock). Supporting `--shard K/N` as well keeps GitHub sharding trivial if `nonroot` ever grows another 2×.

### 4. Fast-Fail Split in `lint-and-nonroot.yml`

**Decision:** Split `lint-and-nonroot.yml` into two jobs with clear responsibility:
1. **`static-lint-and-contracts`** (`Static Lint & Contracts`, `timeout-minutes: 15`):
   - `apt-get install`: `shellcheck sqlite3 tar gzip openssl curl`
   - `pip install`: `PyYAML`
   - `npm install -g @fission-ai/openspec@2.3.0` (pinned!)
   - Run `shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh assets/backup/gowave-backup.sh modules/*.sh tests/*.sh` (+ advisory checks)
   - Run `openspec validate --all --strict`
   - Run `python3 tests/run_ci.py --check-completeness`
   - Run `python3 -m tools.podman_e2e.catalog check`
   - Run `python3 -m tools.podman_e2e.trace --strict`
   - Run `python3 -m tools.podman_e2e.gate --check`
   - Run `python3 -m tools.test_map check`
2. **`nonroot-suite`** (`Suite Nonroot`, `needs: static-lint-and-contracts`, `timeout-minutes: 45`):
   - Installs runtime CLI deps (`shellcheck sqlite3 tar gzip openssl curl` — needed by tests that invoke `bash`/`shellcheck`/`sqlite3`/`openssl`/`openspec` inside `nonroot`, or check if `test_nonroot_lint.py` uses `openspec`; either skip `openspec` if `test_openspec_validation` stays fast & installs `@fission-ai/openspec@2.3.0`, keeping `needs: static-lint-and-contracts`).
   - Runs `python3 tests/run_ci.py --suite nonroot --workers 4`.

**Why `needs: static-lint-and-contracts`:** Static checks complete in ~1–2 minutes; gating `nonroot-suite` behind them ensures broken ShellCheck, OpenSpec, `TEST_MAP.md`, or missing `run_ci.py` registration fails in <2 minutes without wasting ~15 minutes of `nonroot` compute. (Because `lint-and-nonroot.yml` has no required status check in ruleset `28304491`, renaming/splitting jobs breaks zero branch protection rules.)

### 5. Budget & Timeout Reconciliation (`matrix.yaml` + `gates.yaml`)

| Check / Topology | Current Budget / Timeout | New Budget / Timeout | Headroom | Rationale |
|---|---:|---:|---:|---|
| `aio` (`All-in-One Podman Acceptance`) | `2700s` / `60m` | `3600s` / `75m` | `900s` | Solves Backlog #20 (`2767s > 2700s` in run `47269404461`) + `default-hysteria2` (+2 cases) |
| `multi-node` (`Multi-Node Podman Acceptance`) | `6300s` / `120m` | `6300s` / `120m` | `900s` | Measured up to ~3800–4200s on slower runners |
| `panel-only` (`Panel-only Podman Acceptance`) | `4500s` / `90m` | `2700s` / `60m` | `900s` | Measured 180–1079s (still >=2.5× margin) |
| `aio-lifecycle-recovery` (`recovery-audit`) | `2700s` / `60m` (full matrix) | N/A / `10m` audit | — | Downloads 4 `result.json`s + runs `gate --verify-group` |
| `multi-node-lifecycle-recovery` (`recovery-audit`) | `6300s` / `120m` (full matrix) | N/A / `10m` audit | — | Downloads 4 `result.json`s + runs `gate --verify-group` |
| `runtime_budget.pre_push_total_seconds` | `9600s` | `10500s` | — | `aio (3600) + multi-node (6300) = 9900s` <= `10500s` |
| `runtime_budget.pr_total_seconds` | `12600s` | `7200s` | — | Single concurrent wave `max(full) = 6300s` (no second recovery wave!) |

### 6. Workflow Hygiene (`live-vps-unit.yml`, `root-integration.yml`, `systemd-acceptance.yml`)

- **`live-vps-unit.yml`**: add top-level `concurrency` (`group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}`, `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`), job `timeout-minutes: 15`, and upgrade `actions/checkout@v6` + `actions/setup-python@v6`. Keep `permissions: {contents: read}`, single job, and exact `LOCAL-01` pip/unittest commands untouched (`tests/test_ci_isolation.py` + `LOCAL-01` remain green).
- **`root-integration.yml`**: add `python3-yaml` to `sudo apt-get install` so `sudo python3 tests/run_ci.py --suite root` reliably uses APT-managed `PyYAML` on system Python rather than implicitly relying on `setup-python` vs system `python3`. Also extend `tests/test_ci_workflows.py` to enforce `concurrency` and `timeout-minutes > 0` across all workflows in `.github/workflows/`.
- **`systemd-acceptance.yml`**: reuse the `actions/cache@v4` base-image cache (`key: gowave-base-images-${{ hashFiles('tests/cases/images.lock.yaml') }}`, read-only restore; if hit, `sudo python3 -m tools.podman_e2e.image_cache --load /tmp/gowave-base-images`) in `multi-node-podman` / `qemu-cold-boot` where images overlap `images.lock.yaml`, reducing anonymous Docker Hub pulls cleanly without coupling `systemd-acceptance.yml` to `podman-acceptance.yml`. Add `python3-yaml` where `sudo python3` runs.

## Risks / Trade-offs

- **Cross-test interference under `run_ci.py --workers 4`** -> *Mitigation*: Run each worker chunk in fresh isolated processes (not threads) and execute stress runs locally on all 4,307 `nonroot` tests with `--workers 4` to catch and isolate any shared `/tmp` or fixed-port assumptions before enabling in CI.
- **`actions/download-artifact@v4` permissions/naming across matrix jobs** -> *Mitigation*: Each cell uploads uniquely named `podman-<topo>-<distro>-${{ github.run_id }}-${{ github.run_attempt }}`; audit jobs download matching prefix pattern with `merge-multiple: false` and `--verify-group` explicitly asserts all 4 distribution names exist (preventing silent partial downloads).
- **Tight coupling across `gate.py`, `test_podman_gate.py`, `test_ci_workflows.py`, `test_podman_budget.py`, and `test_podman_docs.py`** -> *Mitigation*: Update contract parser, unit tests, `matrix.yaml`, `gates.yaml`, and docs atomically and keep `python3 tests/run_ci.py --check-completeness` + `python3 -m tools.podman_e2e.gate --check` passing at every step.
- **Pinned `@fission-ai/openspec@2.3.0` becoming stale on spec upgrades** -> *Mitigation*: Explicitly document the pin in `lint-and-nonroot.yml` and validate against local CLI version `2.3.0`.

## Migration Plan

1. Implement `tests/run_ci.py` parallelism/sharding and audit/fix any `nonroot` test isolation issues locally.
2. Implement `gate.py --verify-group`, `gates.yaml` (`matrix` / `recovery-audit` modes), and `matrix.yaml` budget updates (#20) + composite action support.
3. Add `.github/actions/podman-acceptance-cell/action.yml` and update workflows + `test_ci_isolation.py` / `test_ci_workflows.py` / `test_nonroot_lint.py` / docs / `TEST_MAP.md`.
4. Verify locally (all suites, `gate --check`, `gate --live`, `gate --verify-group` on saved 4-distro artifacts) and then verify on the live PR checks into `develop`.
5. Rollback is a clean single-commit `git revert` because ruleset `28304491` check names do not change.
