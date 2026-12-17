# Дельта podman-e2e

## ADDED Requirements

### Requirement: Runtime-mode acceptance probes are shipped with the harness

В режиме `--runtime-archive` контейнерные пробы каскада и серверной маршрутизации и их зависимости от стенда SHALL разрешаться из `/harness` без доступа к дереву исходников. Пробы SHALL оставаться вне продуктового архива.

#### Scenario: An isolated runtime layout can execute the probes

- **WHEN** стенд готовит `/repo` из продуктового архива и отдельный `/harness`
- **THEN** контейнерные точки входа проб и их зависимости доступны по фактическим путям запуска и импорта без подстановки дерева исходников.

#### Scenario: Missing support file is detected before container acceptance

- **WHEN** дешёвая контрактная проверка получает раскладку, в которой отсутствует контейнерная проба каскада или серверной маршрутизации либо её зависимость от стенда
- **THEN** проверка завершается ошибкой и называет недоступный путь или импорт без развёртывания GoWave.

## MODIFIED Requirements

### Requirement: Independent topology CI gates

The framework MUST publish separate required CI checks for All-in-One, Multi-Node, Panel-only, and All-in-One/Multi-Node Lifecycle and Recovery. Each traffic-plane matrix MUST run once with `--require-group recovery`, and the two recovery checks MUST verify recovery completeness from the primary matrix artifacts. Missing, skipped, or incomplete checks MUST prevent an overall PASS.

#### Scenario: One topology job is absent or incomplete

- **WHEN** CI evaluates a change requiring product-level Podman acceptance
- **THEN** All-in-One, Multi-Node, Panel-only, and their corresponding Lifecycle and Recovery checks report as separate required checks
- **AND** a missing, skipped, blocked, or incomplete job or distribution cell prevents an overall acceptance PASS

#### Scenario: Single-wave matrix proves both full suite and recovery contract without duplicate execution

- **WHEN** `podman-acceptance.yml` runs for All-in-One or Multi-Node on a `push` or `pull_request` to `develop`
- **THEN** each traffic-plane matrix invokes `--require-group recovery` directly in its single four-distribution run
- **AND** the corresponding Lifecycle and Recovery check downloads all four distribution `result.json` artifacts and runs `python3 -m tools.podman_e2e.gate --verify-group recovery` to confirm every distribution passed at one commit and declared and passed every ID in the recovery group

#### Scenario: Deleted or failing recovery case fails the recovery audit check

- **GIVEN** any distribution's downloaded `result.json` omits a recovery case ID, reports a non-PASS status for one, or records a different repository commit SHA
- **WHEN** the Lifecycle and Recovery audit job evaluates the matrix artifacts
- **THEN** the audit command exits non-zero naming the distribution and unmet recovery case or commit mismatch, keeping the required status check red

#### Scenario: Contract audit rejects unaligned single-wave recovery gates

- **WHEN** `python3 -m tools.podman_e2e.gate --check` audits `tests/cases/gates.yaml` against `.github/workflows/podman-acceptance.yml` and local composite actions
- **THEN** it fails if a traffic-plane matrix omits `--require-group recovery`, if a recovery audit check fails to download and verify all four distribution artifacts of its source matrix, or if any check loses commit/completeness enforcement

#### Scenario: Recovery audit requires routing and Cascade recovery cases

- **WHEN** CI проверяет группу `recovery` существующих матриц
- **THEN** All-in-One требует `AIO-SERVER-ROUTING-NEG`, а Multi-Node требует `MN-CASCADE-2SERVER` и `MN-CASCADE-2SERVER-NEG` в дополнение к прежним сценариям
- **AND** Panel-only остаётся без отдельной группы восстановления; дополнительные прогоны не запускаются.

### Requirement: Pre-push and pull-request acceptance gate

The full All-in-One and Multi-Node suites MUST run automatically before every push and as separate required pull-request checks, without live credentials and within the runtime budgets declared in `tests/cases/matrix.yaml` (`>= 3600s` / `75m` for All-in-One, `3600s` / `75m` for Panel-only, and single-wave PR tier total). A run that exceeds its budget or omits cases MUST report INCOMPLETE and MUST NOT pass.

#### Scenario: Pre-push run blocks a regressed change

- **GIVEN** a contributor has installed the documented pre-push entrypoint
- **WHEN** a change breaks a covered behavior
- **THEN** the affected topology reports FAIL with its case IDs
- **AND** the push is blocked until the suite passes or the run is explicitly bypassed outside the gate

#### Scenario: Budget overrun is not a truncated pass

- **WHEN** the declared runtime budget is exhausted before every case ran
- **THEN** the suite reports INCOMPLETE naming the unexecuted cases
- **AND** no aggregate job may convert that run into PASS

#### Scenario: Raised All-in-One budget prevents slow-runner exhaustion

- **WHEN** All-in-One runs its full case set including Hysteria2 on a slower CI runner that exceeds `2700s` but finishes within `3600s`
- **THEN** the suite completes all remaining cases inside its `3600s` runtime budget before the `75`-minute workflow timeout
- **AND** `gate --check` continues verifying at least `900s` headroom between `runtime_budget_seconds` and job `timeout-minutes` for every required check

#### Scenario: Panel-only budget leaves time for evidence publication

- **WHEN** GitHub Actions запускает полную ячейку Panel-only с каскадом
- **THEN** бюджет прогона составляет `3600s`, предел задания — `75m`, а проверка контракта подтверждает запас не менее `900s`.

#### Scenario: Cascade case ceiling does not mask an incomplete run

- **WHEN** исполняется один из шести сценариев `PO-CASCADE-*` или `MN-CASCADE-2SERVER*`
- **THEN** стенд применяет меньший из двух пределов: `1200s` на сценарий и остаток бюджета прогона
- **AND** исчерпание любого предела даёт `INCOMPLETE` с указанием сработавшего ограничения; провал продуктовой проверки остаётся `FAIL`
- **AND** для остальных сценариев действующие правила классификации таймаута не меняются.
