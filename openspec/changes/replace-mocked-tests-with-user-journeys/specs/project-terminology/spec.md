# Spec Delta

## MODIFIED Requirements

### Requirement: Automated Terminology Guard in CI
CI SHALL запускать самостоятельную проверку терминологии без зависимости от `tests/run_ci.py` и unit-классов. Она MUST проверять скрипты, модули, assets, действующие документы, workflow, навыки, основные спецификации OpenSpec, тесты и tools, отклоняя запрещённые термины вне узкого явного технического списка исключений и замороженных исторических путей.

#### Scenario: Legacy term introduced in active files fails CI
- **WHEN** запрещённый EN/RU-термин из действующего глоссария появляется вне явного списка исключений в активных файлах (`*.sh`, `*.py`, `README*`, `AGENTS.md`, действующие `docs/`, `openspec/specs/`, `tests/cases/`, `.github/workflows/`, `.agents/skills/`)
- **THEN** самостоятельная команда проверки завершается ненулевым исходом в быстром контуре CI и называет файл, строку и термин; удаление старых тестов не отключает проверку.

#### Scenario: Legitimate technical tokens and excluded historical paths remain allowed
- **WHEN** файл содержит явно разрешённое техническое выражение об архитектуре NGINX, параллельном исполнении CI, проверке плавающих git-веток, XTLS/Xray либо находится в явно исключённом историческом пути
- **THEN** проверка сохраняет действующий узкий список технических исключений и замороженных путей без ложного отказа и без расширения исключения на произвольный соседний текст
- **AND** сохраняются технические исключения `master process`, `to the master:`, `worker_processes`, `worker_connections`, `worker generation`, `worker process`, `max_workers`, `--workers`, git-литерал `"master"`, `xtls-rprx-vision`, `XTLS/Xray-core`, `github.com/XTLS/`; ссылки на удалённые исполнители не становятся новой исполняемой зависимостью <!-- terminology-guard: allow -->
- **AND** сохраняются замороженные пути `openspec/changes/`, `openspec/changes/archive/`, `docs/TRIAGE-*.md`, `docs/research/`, `docs/NETBIRD_*.md`, `docs/DECOY_ROTATION_EVALUATION.md`, `TECHNICAL_AUDIT.md`, `XRAY_CORE_PIN_SWAP_STUDY.md`.

#### Scenario: Marked normative prohibition lists and negative self-tests pass without exempting prose
- **WHEN** `docs/GLOSSARY.md`, `openspec/specs/project-terminology/spec.md` или отрицательные входы проверки содержат явно размеченные списки запретов либо поддерживаемые inline-маркеры
- **THEN** проверка разрешает только размеченные строки, а не весь файл, и отклоняет неразрешённый термин в обычном тексте того же документа с указанием файла и строки.

### Requirement: Canonical bilingual Cascade routing vocabulary and guard exemptions
Глоссарий и самостоятельная проверка терминологии SHALL закреплять `Cascade` / «Каскад», `Entry node` / «Входная нода», `Exit node` / «Выходная нода», `Trunk` / «Магистраль» и запрещать устаревшие синонимы (`Bridge` / «Мост») в действующей документации. Исторический документ остаётся в `FROZEN`, технические сетевые выражения — в `TECHNICAL`. <!-- terminology-guard: allow -->

#### Scenario: Glossary and CI terminology guard pass with frozen research and Podman bridge exemptions
- **WHEN** глоссарий и действующее дерево проверяются самостоятельной командой терминологического аудита в CI
- **THEN** проверка применяет канонические термины к действующей документации и спецификациям, исключает `docs/BRIDGE_NODE_STUDY.md` через `FROZEN` и не отклоняет сетевые выражения из `TECHNICAL`. <!-- terminology-guard: allow -->
