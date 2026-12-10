# Design

## Context

См. мотивацию в [proposal.md](proposal.md). В текущей кодовой базе одновременно живут три терминологических слоя:

1. **Историческая пара `master` / `worker`** — в скриптах, 3 heredoc-копиях внутри `gowave-node-auto.sh`, 20 модулях `modules/`, ассетах (`assets/backup/gowave-backup.sh`, `assets/security/managed.py`, `assets/security/firewall_image.py`), конфигах NGINX, JSON-схемах (`state.json`, `security-report.json`, `security-report-aggregate.json`, recovery journal), `tools/`, `tests/`, `.github/workflows/` и `.agents/skills/`.
2. **Более поздняя модель `Panel` / `Node` / `local-node`** — уже используемая в `gowave-auto.sh node add`, `modules/deployment_state.py`, `backup_type` (`panel`/`node`) и upstream GoWave.
3. **Разнобой доменов, прикрытия и `XTLS`/`Vision`** — `cover apex` / `camouflage` / `decoy` / `static cover` для двух разных сущностей (сайт-прикрытие и домен REALITY) и `XTLS domain` в UI против `--vision-domain` / `GOWAVE_VISION_DOMAIN` в CLI.

Поскольку проектом пользуется только сопровождающий и обратная совместимость со старыми установками не требуется, рефакторинг выполняется как **однопроходный чистый срез** без legacy-алиасов, двойного чтения схем или миграционных прослоек.

```text
ЦЕЛЕВАЯ ОНТОЛОГИЯ (2 КОМПОНЕНТА x 3 РАСКЛАДКИ СЕРВЕРОВ)
==========================================================================

Компоненты:
  +------------------+      mTLS :3002       +------------------+
  |      Panel       | --------------------> |       Node       |
  | (gowave.service) |  управляет конфигом   | (gowave-node +   |
  |  UI, API, SQLite |  всех нод одинаково   |    Xray-core)    |
  +------------------+                       +------------------+

Серверы и роли:
  [Panel-only]              [All-in-One (AIO)]         [Node server / Remote node]
  +------------------+      +------------------+       +------------------+
  | Panel server     |      | Panel server     |       | Node server      |
  | - Panel + NGINX  |      | - Panel + NGINX  |       | - NGINX          |
  | - (без Node)     |      | - Local node     |       | - Remote node    |
  +------------------+      +------------------+       +------------------+
```

## Goals / Non-Goals

**Goals:**
- Зафиксировать единственный источник истины — двуязычный глоссарий `docs/GLOSSARY.md` (EN + RU + список запрещённых терминов).
- Перевести всю кодовую базу, машинные контракты, UI/i18n, документацию, активные спецификации OpenSpec и тестовый харнесс на каноническую терминологию за один проход.
- Убрать `cover apex`, `camouflage`, `decoy` и метки `XTLS domain`, сведя их к однозначным `Cover domain`, `Cover site` («сайт-прикрытие»), `REALITY domain` и `Vision domain` / `Vision`.
- Закрепить результат новым автоматическим тестом-стражем `tests/test_terminology_guard.py` в `tests/run_ci.py`.

**Non-Goals:**
- Поддержка обратной совместимости со старыми именами env-переменных, старыми JSON-полями на диске или старыми именами конфигов NGINX на уже развёрнутых серверах.
- Изменение архитектуры портов (`3000`, `3001`, `3002`, `7443`, `8443`, `8444`, `9443`), протокольных профилей Xray, значения `xtls-rprx-vision` или логики upstream `gowave` / `gowave-node`.
- Переписывание исторических архивов в `openspec/changes/archive/`.
- Переименование дистрибутивных процессов NGINX (`master process`, `worker_processes`, `worker_connections`, `worker generation`), где `master`/`worker` — собственные термины NGINX.

## Decisions

### 1. Опорная онтология: `Panel` / `Node` + размещение (`Local node` / `Remote node`)
- **Выбор:** использовать названия компонентов `Panel` («Панель») и `Node` («Нода»), для машин — `Panel server` («Сервер панели») и `Node server` («Сервер ноды»), для размещения ноды — `Local node` («Локальная нода») и `Remote node` («Удалённая нода»). В русском тексте везде использовать **«нода»** (вместо «узел» / «воркер»), слово **«сервер»** для VPS, а слово **«мастер»** оставить строго за `Мастер настройки` (`Setup Wizard`, во всех падежах). Слово **Host** закрепить за записью в Panel API (`Host record` / «запись Host»); в `docs/GLOSSARY.md` явно разграничить, что для VPS в прозе используется `Panel server`/`Node server`/`server` («сервер»), тогда как технические протокольные и SSH-конструкции (HTTP `Host` header, SSH `host key`, `known_hosts`, а также устоявшиеся в заголовках спеков формы `Per-host`/`on fresh host`) сохраняют своё техническое значение.
- **Альтернативы:** модель `Controller` / `Edge`; сохранение русского слова «узел». Отклонены: `Panel` и `Node` уже совпадают с upstream GoWave и подкомандами `gowave-auto.sh node add`, а «нода» естественно сочетается с «мультинодовой схемой» и `gowave-node`.

### 2. Домены, сайт-прикрытие и Vision
- **Выбор:**
  - `Panel domain` («домен панели») и `Node domain` («домен ноды»);
  - `REALITY domain` («домен REALITY») — SNI для VLESS REALITY и fallback на сайт-прикрытие (в примерах документации отличать от `Cover domain`, например `cdn.example.com`);
  - `Cover site` («сайт-прикрытие») — статический многофайловый сайт из `assets/cover-sites/`;
  - `Cover domain` («домен сайта-прикрытия») + опциональный `www` — публичный домен на сервере панели, отдающий сайт-прикрытие (вместо непонятного `cover apex`): **обязателен** в интерактивном плане нового сервера панели в Setup Wizard (`setup-wizard`) и **опционален** через `GOWAVE_COVER_DOMAIN` при позиционной CLI-установке (`traffic-routing`, без вывода по умолчанию);
  - `Vision domain` («домен Vision», при первом упоминании `VLESS TLS Vision`) — вместо метки `XTLS domain` в мастере настройки, полностью согласовано с `--vision-domain` и `GOWAVE_VISION_DOMAIN`; транспортный токен подписки в `modules/api_client.py` и `subscription-labels` переименовывается из `VLESS-XTLS` в `VLESS-VISION` для сквозной согласованности.
- **Альтернативы:** оставить `XTLS` для одного профиля и `Vision` для CLI. Отклонено, так как `xtls-rprx-vision` применяется в обоих профилях (REALITY Vision и TLS Vision) и двойное именование одного поля порождало путаницу.

### 3. Полная карта замен машинных контрактов (чистый срез без legacy-алиасов)

| Категория | Было | Станет | Где меняется |
| --- | --- | --- | --- |
| Env | `GOWAVE_WORKER_DOMAIN` | `GOWAVE_NODE_DOMAIN` | `gowave-auto.sh`, `gowave-node-auto.sh`, `README*`, `tests/`, `tools/` |
| Env | `GOWAVE_WORKER_PRIMARY_CERT_DIR` | `GOWAVE_NODE_PRIMARY_CERT_DIR` | `gowave-auto.sh`, `gowave-node-auto.sh`, `tests/` |
| Env | `GOWAVE_WORKER_INTERACTIVE_DEPLOYMENT` | `GOWAVE_NODE_INTERACTIVE_DEPLOYMENT` | `gowave-auto.sh`, `gowave-node-auto.sh`, `tests/` |
| Env | `GOWAVE_WORKER_LEASE_TOKEN` | `GOWAVE_NODE_LEASE_TOKEN` | `gowave-auto.sh`, `gowave-node-auto.sh`, `tests/` |
| Env (Podman) | `GOWAVE_PODMAN_MASTER_ADDRESS` | `GOWAVE_PODMAN_PANEL_ADDRESS` | `modules/address.sh`, `tools/podman_e2e/topology.py`, `tests/test_podman_{address,topology}.py` |
| Env (`live_vps`, 22 шт.) | `MASTER_*`, `WORKER_*`, `EXPECTED_MASTER_EGRESS_IP`, `EXPECTED_WORKER_EGRESS_IP` | `PANEL_*`, `NODE_*`, `EXPECTED_PANEL_EGRESS_IP`, `EXPECTED_NODE_EGRESS_IP` | `tools/live_vps_config.env.example`, `tools/live_vps/config.py`, `tools/live_vps/*.py`, `docs/LIVE_VPS_TESTING.md`, `tests/` |
| `state.json` | role `"master"` / `"worker"`, ключ `"workerDomain"` | `"panel"` / `"node"`, ключ `"nodeDomain"` | `modules/nginx.sh`, `modules/migration.sh`, `modules/api_client.py`, `gowave-auto.sh`, `tests/` |
| `security-report.json` | `role: "worker"`, `master_sources` | `role: "node"` (`aio` / `panel-only` / `node`), `panel_sources` | `assets/security/managed.py`, `modules/firewall.sh`, `modules/security.sh`, `modules/security_report.py`, `gowave-node-auto.sh`, `tests/` |
| Security CLI | `--worker-security-readback` | `--node-security-readback` | `assets/security/managed.py`, `modules/security.sh`, `tests/` |
| Aggregate report | ключи `"master"`, `"workers"`, `decided_by: "master"`, stdin `{"workers"}` | `"panel"`, `"nodes"`, `decided_by: "panel"`, stdin `{"nodes"}` | `modules/security_report.py`, `modules/security.sh`, `tests/` |
| Aggregate CLI & code | `--master`, `--workers`, `WORKER_READBACK_FAILED` | `--panel`, `--nodes`, `NODE_READBACK_FAILED` | `modules/security_report.py`, `modules/security.sh`, `tests/` |
| Recovery journal | `rollback_sides` ключ `"worker"` | `"node"` (`{"node", "api"}`) | `modules/recovery.py`, `gowave-auto.sh`, `tools/podman_e2e/rollback_sides.py`, `tests/` |
| Node before-image & ownership | `worker-targets-before-image`, `.worker-targets.`, `worker-install-ownership.json`, `.worker-ownership.` | `node-targets-before-image`, `.node-targets.`, `node-install-ownership.json`, `.node-ownership.` | `gowave-node-auto.sh` (все 3 копии), `tools/podman_e2e/ownership_targets.py`, `tests/` |
| Machine binding & SSH wire | `gowave-worker-binding-v1`, `GOWAVE-WORKER-STAGE:{hardening,acme,verification}` | `gowave-node-binding-v1`, `GOWAVE-NODE-STAGE:{hardening,acme,verification}` | `modules/ssh_bootstrap.sh`, `modules/wizard.sh`, `gowave-node-auto.sh`, `tests/` |
| ACME `TX_ID` & lock | `master_install`, `^worker_install_[A-Za-z0-9._-]{1,100}$` | `panel_install`, `^node_install_[A-Za-z0-9._-]{1,100}$` | `gowave-auto.sh`, `gowave-node-auto.sh` (8 точек проверки в 3 копиях), `modules/nginx.sh`, 7 модулей `tools/podman_e2e/`, `tests/` |
| NGINX (remote node, 7 конфигов) | `00-worker-acme-challenge.conf`, `00-bootstrap-worker-acme.conf`, `00-gowave-worker-log-formats.conf`, `gowave-worker-https.conf`, `gowave-worker-decoy.conf`, `gowave-worker-vision-fallback.conf`, `gowave-worker-stream.conf` | `00-node-acme-challenge.conf`, `00-bootstrap-node-acme.conf`, `00-gowave-node-log-formats.conf`, `gowave-node-https.conf`, `gowave-node-cover.conf`, `gowave-node-vision-fallback.conf`, `gowave-node-stream.conf` | `gowave-node-auto.sh` (все 3 копии), `tools/podman_e2e/`, `tests/` |
| NGINX `log_format` & vars (node) | `gowave_worker_http_refusal`, `$gowave_worker_http_refused`, `gowave_worker_refusal`, `gowave_worker_cover` | `gowave_node_http_refusal`, `$gowave_node_http_refused`, `gowave_node_refusal`, `gowave_node_cover` | `gowave-node-auto.sh` (все 3 копии), `tests/`, `tools/` |
| NGINX (Panel cover & log) | `/etc/nginx/conf.d/gowave-decoy.conf`, `/var/log/nginx/gowave-decoy-access.log`, `DECOY_ACCESS_LOG` | `/etc/nginx/conf.d/gowave-cover.conf`, `/var/log/nginx/gowave-cover-access.log`, `COVER_ACCESS_LOG` | `gowave-auto.sh`, `modules/nginx.sh`, `modules/migration.sh`, `gowave-node-auto.sh`, `tools/podman_e2e/`, `tests/` |
| Plan & migration vars | `GOWAVE_PLAN_CAMOUFLAGE_NAME`, `GOWAVE_PLAN_NODE_CAMOUFLAGE`, `rendered.decoy_names`, `NODE_INPUT_WORKER_DOMAIN`, `PREFLIGHT_WORKER_*` | `GOWAVE_PLAN_COVER_NAME`, `GOWAVE_PLAN_NODE_COVER`, `rendered.cover_names`, `NODE_INPUT_NODE_DOMAIN`, `PREFLIGHT_NODE_PAYLOAD_*` (компонент `node-payload`; существующие `PREFLIGHT_NODE_*` / `node` остаются для `node add`) | `modules/draft.sh`, `modules/wizard.sh`, `modules/recovery.sh`, `modules/migration.sh`, `modules/preflight.sh`, `gowave-auto.sh`, `tests/` |
| Panel API & подписки | `GoWave MVP Unified Profile - {local_node_name}`, `GoWave Worker {name} Profile`, `VLESS-XTLS` | `GoWave Node {name} Profile`, `VLESS-VISION` | `gowave-auto.sh:1119,2030,2039`, `modules/api_client.py:78`, `tests/`, `tools/` |
| E2E CLI, matrix & `live_vps` runtime | `--worker-vision`, `matrix.yaml` (`nodes: [master, worker]`, `vision_combinations: [neither, master-only, worker-only, both]`), `/run/live_vps_worker_lease`, `/run/live_vps_strace/worker_dispatch.trace`, ключи отчётов `master_*`/`worker_*`/`is_decoy`/`cover_apex` | `--node-vision`, `matrix.yaml` (`nodes: [panel, node]`, `vision_combinations: [neither, panel-only, node-only, both]`), `/run/live_vps_node_lease`, `/run/live_vps_strace/node_dispatch.trace`, ключи `panel_*`/`node_*`/`is_cover`/`cover_domain` | `tools/run_podman_e2e.py`, `tools/check_acceptance_gate.py`, `tests/cases/matrix.yaml`, `tools/podman_e2e/*.py`, `tools/live_vps/*.py`, `tests/` |
| Файлы тестов и E2E (6 шт.) | `tools/podman_e2e/worker_journal.py`, `tests/test_podman_worker_{journal,state,subscriptions}.py`, `tests/test_worker_{journal_reconcile,rollback_intent}.py` | `tools/podman_e2e/node_journal.py`, `tests/test_podman_node_{journal,state,subscriptions}.py`, `tests/test_node_{journal_reconcile,rollback_intent}.py` | `tools/podman_e2e/`, `tests/`, `tests/run_ci.py`, `docs/TEST_MAP.md` |
| Case ID в каталоге (36 шт.) | `DECOY-01`, `NGX-DECOY-ROUTE`, `MN-WORKER-*`, `NGX-WORKER-ACME80`, `PODNET-MASTER-ADDR`, `MN-DP-master-*`, `MN-DP-worker-*`, `WRK-01..06` | `COVER-01`, `NGX-COVER-ROUTE`, `MN-NODE-*`, `NGX-NODE-ACME80`, `PODNET-PANEL-ADDR`, `MN-DP-panel-*`, `MN-DP-node-*`, `NODE-01..06` | `tools/podman_e2e/catalog.py`, `tests/cases/*`, `tools/podman_e2e/*`, `tests/`, `.agents/skills/podman-run/SKILL.md` |

*(Примечание: имя каталога `assets/cover-sites/cover-reality` сохраняется, т.к. это конкретный asset ID и он уже не использует `worker`/`decoy`/`camouflage`; `packaging/runtime-files.txt` перечисляет его по точному пути. `docs/GLOSSARY.md` в `packaging/runtime-files.txt` добавлять не требуется, т.к. каталог `docs/` относится к документации репозитория, а не к runtime-комплекту.)*

### 4. Работа с тремя payload-heredoc копиями в `gowave-node-auto.sh`
- **Выбор:** согласно `AGENTS.md §3.7`, любые массовые правки в `gowave-node-auto.sh` (где блоки `node-targets-before-image`, `00-gowave-worker-log-formats.conf`, `gowave-worker-stream.conf` и helper-функции продублированы в трёх payload-heredoc секциях: строки ~792/1258/1724, ~3083/3549/4015 и ~4983/5277/6670/7162) выполняются с предварительным подсчётом точного числа вхождений и с последующим паритетным тестом между копиями + `bash -n` + `shellcheck --severity=error`.

### 5. Автоматический страж терминологии (`tests/test_terminology_guard.py`)
- **Выбор:** добавить новый `unittest`-модуль `tests/test_terminology_guard.py`, зарегистрированный в `tests/run_ci.py` (suite `nonroot`), чтобы не оставлять правило на уровне «совета в документе» (`AGENTS.md §6.3`).
- **Что проверяет страж (line-by-line scan):**
  - периметр сканирования: `*.sh`, `*.py`, `README*`, `AGENTS.md`, активные `docs/*.md`, `openspec/specs/**/*.md`, `tests/cases/*`, `.github/workflows/*.yml`, `.agents/skills/**/SKILL.md`;
  - запрет `master`, `worker`, `воркер`, `cover apex`, `camouflage`, `decoy`, `XTLS domain` / `Домен XTLS`, а также `VLESS-XTLS` во всех проверяемых файлах (кроме явного allowlist);
  - запрет русских слов и основ: `мастер` вне явного контекста полной формы `Мастер настройки` во всех 5 падежах (`Мастер настройки`, `мастера настройки`, `мастеру настройки`, `мастером настройки`, `мастере настройки` без учёта регистра первой буквы — голое `мастер` запрещается), `узел` (и падежные формы `узл*` в значении сервера/ноды), `камуфляж*`, `заглушк*`, `маскировочн*`, `апекс*`;
- **Узкие размеченные исключения для нормативных перечней и самотестов (без исключения файлов целиком):**
  - документы `docs/GLOSSARY.md`, `openspec/specs/project-terminology/spec.md` и `tests/test_terminology_guard.py` **нельзя исключать из сканирования целиком**;
  - в Markdown разрешаются только явно размеченные блоки `<!-- terminology-guard: allow-legacy-list-start -->` ... `<!-- terminology-guard: allow-legacy-list-end -->` (например, колонка/раздел запрещённых синонимов в `docs/GLOSSARY.md`) и однострочные пометки `<!-- terminology-guard: allow -->` на нормативных запретах;
  - в Python-тестах (`tests/` и `tools/tests/`) разрешаются строки с явным суффиксом `# terminology-guard: allow` (фикстуры самотестов в `tests/test_terminology_guard.py` и негативные регрессионные `assertNotIn(...)` вроде `test_nonroot_lint.py`, `test_spec_statements.py`, `test_wizard.py`, `tools/tests/test_cli_runner.py`);
  - самотесты стража обязаны проверять оба случая на одном документе: размеченный блок/строка проходит проверку, а появление `worker` в обычной неразмеченной прозе того же документа вызывает отказ с указанием файла и номера строки.
- **Явный узкий технический allowlist и исключённые пути:**
  - термины процессов и директив NGINX (`master process`, `to the master:` в `gowave-auto.sh:192`, `worker_processes`, `worker_connections`, `worker generation`, `worker process`);
  - терминология параллельного пула потоков/субпроцессов CI-раннера (`tests/run_ci.py:610-981` и `tests/test_run_ci_parallel.py`: `--workers`, `--worker-class`, `--worker-suite`, `--worker-result`, `--worker-dir`, `max_workers`, `WORKER_CLASS_TIMEOUT_SECONDS`, `_run_worker_class`, `gowave-ci-workers-`, `PARALLEL WORKER FAILURES`, сообщения `Worker timed out...`/`worker produced no result file`, `max_workers` в `tools/run_podman_e2e.py` и `tests/test_podman_topology.py`, `--workers` в `.github/workflows/lint-and-nonroot.yml` и `docs/DISTRIBUTION_ACCEPTANCE.md`, `TestRunCiParallel` в `docs/TEST_MAP.md`);
  - защита от плавающей git-ветки `"master"` в `tools/live_vps/config.py:346`;
  - протокольные и внешние идентификаторы (`xtls-rprx-vision`, `XTLS/Xray-core`, `github.com/XTLS/`, внешние URL/CLI третьих утилит; при этом `master CA` в `openspec/specs/backup-recovery/spec.md:32` переименовывается в `Panel CA` в волне 5.2);
  - явно исключённые исторические, исследовательские и in-flight пути: `openspec/changes/archive/`, незаархивированные `openspec/changes/` (активные незавершённые изменения вроде `optimize-github-ci`, `separate-source-and-distribution`), `docs/TRIAGE-*.md`, `docs/research/`, `docs/NETBIRD_*.md`, `docs/DECOY_ROTATION_EVALUATION.md`, `TECHNICAL_AUDIT.md` и `XRAY_CORE_PIN_SWAP_STUDY.md`. Все активные файлы кода, документации, `.github/workflows/`, `.agents/skills/` и `openspec/specs/` проверяются полностью.

## Risks / Trade-offs

- **[Risk] Расхождение между 3 heredoc-копиями в `gowave-node-auto.sh` или пропуск строковых ассертов в тестах** → Mitigation: предварительный `rg -c` перед каждой правкой, паритетные тесты `test_node_integration.py` / `test_firewall.py` / `test_preflight.py`, прогон полного `python3 tests/run_ci.py` и `bash -n` / `shellcheck --severity=error`.
- **[Risk] Ложные срабатывания стража терминологии на легитимные технические термины (NGINX `worker`, протокол `xtls-rprx-vision`, исторические ссылки)** → Mitigation: строгий построчный matcher + минимальный документированный allowlist прямо в `tests/test_terminology_guard.py`, проверяемый при полном прогоне `tests/run_ci.py`.
- **[Risk] Поломка сквозных сценариев при переименовании 5 NGINX-конфигов, `security-report.json`, `state.json` и recovery-журнала** → Mitigation: обязательная приёмка на живых Podman-стендах (`aio`, `panel-only`, `multi-node`) после обновления `tools/podman_e2e/` и `tests/`.
- **[Risk] Конфликт или рассогласование `TEST_MAP.md` и `README`/`AGENTS` тестов** → Mitigation: в `tests/run_ci.py` уже есть `test_test_map.TestTestMap`, `test_readme.TestReadme`, `test_agents_map.TestAgentsArchitectureMap`; обновляем имена классов тестов в `SUITES` синхронно с `docs/TEST_MAP.md` и проверяем ими же.

## Migration / Verification Plan

1. **Волна 1 — Глоссарий:** создать `docs/GLOSSARY.md` (включая семантическую границу `host`/`хост`) и ссылки из `README.md`, `README.ru.md`, `AGENTS.md` (с сохранением паритета inline-идентификаторов в `README.md`/`README.ru.md`).
2. **Волна 2 — Машинные контракты и ядро (Bash + Python):** переименовать env-переменные (`GOWAVE_NODE_*`, `GOWAVE_PODMAN_PANEL_ADDRESS`), JSON-ключи (`"panel"`/`"node"`, `"nodeDomain"`, `decided_by: "panel"`, stdin `{"nodes"}`), CLI-флаги, `gowave-node-binding-v1`, `GOWAVE-NODE-STAGE:*`, `panel_install`/`node_install_*`, `gowave-cover.conf`/`gowave-cover-access.log`, 7 удалённых NGINX-конфигов и 4 `log_format`/переменные (во всех 3 heredoc-копиях `gowave-node-auto.sh`), `node-install-ownership.json`, `GOWAVE_PLAN_*COVER*`/`rendered.cover_names`, профиль `GoWave Node {name} Profile`, токен подписки `VLESS-VISION` и функции/переменные в `gowave-auto.sh`, `gowave-node-auto.sh`, `gowave-cleanup.sh`, `assets/` и 20 файлах `modules/`. Проверить профильные unit-тесты + `bash -n` + `shellcheck --severity=error` (`test_spec_statements` откладывается до синхронизации спек в волне 5.2).
3. **Волна 3 — Локализация, UI и `docs/SETUP_WIZARD.md` (в одной сцепке):** перевести EN/RU-тексты в `modules/i18n.sh`, `modules/wizard.sh` и `docs/SETUP_WIZARD.md` (включая полную форму «Мастер настройки» во всех 5 падежах), обновить `tests/test_wizard.py` (включая `TestWizardDocumentation`) и `tests/test_install_order.py`, прогнать их.
4. **Волна 4 — Тесты, каталог кейсов и E2E-харнесс:** переименовать `worker_journal.py` → `node_journal.py` и 5 тестовых файлов `tests/test_*worker*.py` → `*node*`; обновить `--node-vision`, `tools/podman_e2e/`, `tools/check_acceptance_gate.py`, 22 env-переменные `PANEL_*`/`NODE_*` и runtime-пути/ключи в `tools/live_vps/`, `tests/cases/matrix.yaml`, 36 Case ID (`tools/podman_e2e/catalog.py` и `tests/cases/*`), `tests/` (включая `test_spec_statements.py` и `# terminology-guard: allow` на негативных `assertNotIn`), синхронизировать `SUITES` в `tests/run_ci.py`. Прогнать профильные unit-тесты и `tools/tests` (полный `run_ci.py --suite nonroot` запускается после синхронизации спек и генераторов в волне 6).
5. **Волна 5 — Активная документация, синхронизация OpenSpec и 4 генератора:** обновить `README.md`, `README.ru.md` (включая заголовок из `tests/test_readme.py:302`), `AGENTS.md`, активные `docs/*`, `.github/workflows/`, `.agents/skills/`; синхронизировать все 6 дельта-спек в `openspec/specs/` (`openspec-sync-specs`), обновить `## Purpose` в `traffic-routing` и `panel-node-integration`, нормализовать остальные 6 спек (`interactive-deployment`, `lifecycle-management`, `backup-recovery` включая `Panel CA`, `protocol-profiles`, `podman-e2e`, `live-vps-e2e`), **сохранив нетронутыми старые заголовки `#### Scenario:` в 5 `MODIFIED`-дельтах до шага архивации** (чтобы не сломать `openspec validate --all --strict`). Запустить 4 детерминированных генератора (`python3 -m tools.podman_e2e.catalog generate`, `python3 -m tools.podman_e2e.catalog behaviors --write`, `python3 -m tools.podman_e2e.trace --markdown`, `python3 tools/test_map.py generate`) и проверить `openspec validate --all --strict`, `test_readme`, `test_agents_map`, `test_test_map`, `test_podman_behaviors`, `test_podman_traceability`, `test_spec_statements` (кроме `newest` до архивации).
6. **Волна 6 — Страж, архивация и полная приёмка (без тупиков валидации):** добавить `tests/test_terminology_guard.py` в `tests/run_ci.py`, обновить `docs/TEST_MAP.md` через `test_map.py generate`. Архивация через `openspec archive unify-terminology-and-glossary --skip-specs` выполняется **до** финального прогона `run_ci.py --suite nonroot` — это одновременно снимает коллизию `openspec validate --all --strict` (`diffScenarioNames`) и переключает `test_the_newest_archived_deltas_all_landed_in_the_specs` на текущую дату. Сразу после архивации нормализовать оставшиеся legacy-заголовки `#### Scenario:` в `openspec/specs/` (не меняя заархивированные `### Requirement:` заголовки) и перегенерировать `tests/cases/traceability.yaml` / `docs/PODMAN_E2E_TRACEABILITY.md`, затем прогнать финальную приёмку: `openspec validate --all --strict`, `bash -n`, `shellcheck --severity=error`, `python3 tests/run_ci.py --suite nonroot`, сборочные тесты (`test_release_artifacts`, `test_distribution_verification`) и rootful Podman E2E (`aio`, `panel-only`, `multi-node`).
