# ci-pipeline Specification

## Purpose

Defines observable execution guarantees, fast-fail static linting, parallel test partitioning, composite action isolation, and workflow concurrency/timeout hygiene for repository CI pipelines without exposing target credentials or weakening merge gates.

## Requirements

### Requirement: Parallel and deterministically shardable CI test runner
`tests/run_ci.py` SHALL support class-level parallel execution (`--workers N`) and deterministic sharding (`--shard K/N`) across any registered suite while enforcing EUID privilege boundaries and complete class coverage.

#### Scenario: Parallel worker execution matches serial pass/fail verdict <!-- terminology-guard: allow -->
- **WHEN** `tests/run_ci.py --suite nonroot --workers 4` executes all registered classes in parallel
- **THEN** every registered `TestCase` class executes once across worker processes with zero test collisions <!-- terminology-guard: allow -->
- **AND** any worker failure, error, or unexpected exit produces a non-zero exit code naming the failing class <!-- terminology-guard: allow -->

#### Scenario: Deterministic sharding partitions every suite cleanly
- **WHEN** `tests/run_ci.py --suite <name> --shard K/N` runs for every index `1 <= K <= N`
- **THEN** the union of executed `TestCase` classes equals the exact complete registry for that suite with zero overlap and zero omitted classes
- **AND** `N >= 1` and `1 <= K <= N` are validated before execution starts

#### Scenario: Invalid worker or shard arguments fail closed <!-- terminology-guard: allow -->
- **WHEN** `--workers < 1`, malformed `--shard`, or incompatible privilege context is supplied
- **THEN** `tests/run_ci.py` exits non-zero before launching any worker process or test case <!-- terminology-guard: allow -->

### Requirement: Fast-fail static lint and contract gate separated from full unit execution
Repository lint CI SHALL run fast static lint and contract checks (`shellcheck` including `gowave-cleanup.sh`, pinned OpenSpec validation, `--check-completeness`, catalog/trace/gate/test-map audits) separately from full `nonroot` unit execution so static defects fail fast without waiting for heavyweight test runs.

#### Scenario: Static lint defect fails quickly without running full nonroot
- **GIVEN** a pull request modifies a shell script with a `shellcheck` error or breaks `test_map` / `catalog` / `gate` / `openspec` checks
- **WHEN** `lint-and-nonroot.yml` runs on the pull request
- **THEN** the fast static lint and contract job fails and reports the exact violation without spending runner minutes on the full `nonroot` suite
- **AND** `tests/test_nonroot_lint.py` includes `gowave-cleanup.sh` in its Bash syntax gate

#### Scenario: OpenSpec CLI installation in CI uses a pinned version
- **WHEN** CI installs `@fission-ai/openspec` for strict specification validation
- **THEN** the workflow pins an explicit `@fission-ai/openspec@<version>` release rather than an unpinned floating tag

### Requirement: Workflow hygiene, bounded execution, and concurrency cancellation
Every PR-gated workflow SHALL declare PR `concurrency` cancellation, explicit positive `timeout-minutes` on every job, zero feature-branch `push` triggers, and no `paths:`/`paths-ignore:` filters on required merge gates, while `live-vps-unit.yml` SHALL preserve its `LOCAL-01` credential-free single-job contract.

#### Scenario: Superseding pull-request commit cancels stale runs across all PR workflows
- **WHEN** a new commit is pushed to an open pull request targeting `develop`
- **THEN** every PR-triggered workflow, including `live-vps-unit.yml`, cancels any in-progress run for the same PR concurrency group

#### Scenario: Unbounded CI job fails workflow contract validation
- **WHEN** any job in any `.github/workflows/*.yml` omits `timeout-minutes` or declares a non-positive timeout
- **THEN** the workflow contract unit tests fail naming the workflow and job

#### Scenario: Live VPS unit workflow preserves LOCAL-01 isolation
- **WHEN** `live-vps-unit.yml` is audited after adding concurrency cancellation and a bounded timeout
- **THEN** it keeps read-only `contents: read` permissions, zero secrets/environment references, one job, and the exact `LOCAL-01` pip install and unittest discovery commands

### Requirement: Composite action isolation and deterministic system Python dependencies
Local composite actions under `.github/actions/` SHALL pass the same secret-free and remote-command isolation checks as workflows, and jobs running privileged `sudo python3` commands SHALL install `python3-yaml` explicitly for the system Python interpreter.

#### Scenario: Composite action introducing a secret or remote tool fails isolation tests
- **GIVEN** a `.github/actions/*/action.yml` file references `secrets.`, `vars.`, `run_live_vps`, or a remote-execution binary such as `ssh`
- **WHEN** `tests/test_ci_isolation.py` runs
- **THEN** the test fails naming the composite action file and prohibited construct

#### Scenario: Privileged Python commands do not depend on user-site pip
- **WHEN** a CI job invokes `sudo python3` on scripts importing `yaml`
- **THEN** the job installs `python3-yaml` via the system package manager before calling `sudo python3`

### Requirement: Nonroot CI executes Cascade validation with pinned Xray

Набор `nonroot` в GitHub Actions SHALL выполнять обе проверки каскадного профиля реальным Xray, версия и SHA-256 которого закреплены в матрице тестов. Подготовка SHALL обходиться без секретов, плавающих версий, запросов к GitHub Releases API и зависимости от домашнего каталога разработчика.

#### Scenario: Clean runner validates profiles using the pinned binary

- **WHEN** `Suite Nonroot` запускается на чистом исполнителе
- **THEN** перед запуском набора проверяются SHA-256 артефакта и версия извлечённого Xray по матрице; путь к бинарнику передаётся явно через `GOWAVE_TEST_XRAY_BIN`
- **AND** обе проверки профиля выполняются, а ошибка подготовки или пропуск любой из них не позволяет заданию завершиться успешно.

#### Scenario: Local compiler checks work without Xray

- **WHEN** локально запускается набор без явно заданного `GOWAVE_TEST_XRAY_BIN`
- **THEN** проверки компилятора выполняются без Xray, а две проверки реальным ядром явно сообщают причину пропуска
- **AND** если путь задан, но бинарник отсутствует или не запускается, это ошибка настройки, а не пропуск.
