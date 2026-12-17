# Повторное ревью спецификации `openspec/changes/add-server-routing`

## Вердикт: **существенный прогресс после первичного ревью, но спека ещё не готова к реализации в коде**

После первичного ревью ([REVIEW.md](REVIEW.md)) изменение качественно переработано: вместо 5 черновиков (114 строк) оформлены 12 OpenSpec-артефактов (включая 8 дельт в `specs/*/spec.md`), закрыты продуктовые развилки из первичного обзора (единый каталог RU/CN/IR без `entry_bypass`, порядок внедрения до `add-cascade-routing`, `AsIs` + `routeOnly: true` + `DIRECT.settings.finalRules`, безопасная грамматика собственных правил, защита Exit-магистрали) и выполнен стыковочный diff в [openspec/changes/add-cascade-routing/](../add-cascade-routing/).

Все 3 блока `## MODIFIED Requirements` (`panel-node-integration`, `lifecycle-management`, `backup-recovery`) построчно сверены с базовыми спецификациями в [openspec/specs/](../../specs/) — ни один существующий сценарий при слиянии не потерян.

Однако независимая проверка обновлённых артефактов по текущей кодовой базе, базовым спецификациям, незакоммиченному diff `add-cascade-routing/` и закреплённому `Xray 26.11.9` выявила **3 критических** и **4 высоких** контрактных блокера, а также ряд средних несостыковок.

---

## Что проверено фактически (и что не запускалось)

- Все 13 файлов в [openspec/changes/add-server-routing/](.) (`proposal.md`, `design.md`, `tasks.md`, `.openspec.yaml`, `REVIEW.md` и все 8 дельт `specs/*/spec.md`).
- Все 7 базовых спецификаций в [openspec/specs/](../../specs/).
- Незакоммиченный `git diff` в [openspec/changes/add-cascade-routing/](../add-cascade-routing/) (`proposal.md`, `design.md`, `specs/cascade-routing/spec.md`, `tasks.md`).
- Реальная кодовая база: [modules/xray_core.sh](../../../modules/xray_core.sh), [gowave-node-auto.sh](../../../gowave-node-auto.sh), [modules/node.sh](../../../modules/node.sh), [modules/api_client.py](../../../modules/api_client.py), [modules/recovery.py](../../../modules/recovery.py), [modules/recovery.sh](../../../modules/recovery.sh), [modules/deployment_state.py](../../../modules/deployment_state.py), [modules/draft.sh](../../../modules/draft.sh), [modules/wizard.sh](../../../modules/wizard.sh), [gowave-auto.sh](../../../gowave-auto.sh), [assets/backup/gowave-backup.sh](../../../assets/backup/gowave-backup.sh), все 6 шаблонов `assets/xray/*.json`, [tools/podman_e2e/multi_node.py](../../../tools/podman_e2e/multi_node.py), [tools/podman_e2e/topology.py](../../../tools/podman_e2e/topology.py), [docs/GLOSSARY.md](../../../docs/GLOSSARY.md), [docs/BRIDGE_NODE_STUDY.md](../../../docs/BRIDGE_NODE_STUDY.md), [tests/test_api_client.py](../../../tests/test_api_client.py), [tests/test_services.py](../../../tests/test_services.py), [tests/test_node_integration.py](../../../tests/test_node_integration.py), [tests/cases/matrix.yaml](../../../tests/cases/matrix.yaml).
- Прогнанные команды:
  - `openspec validate add-server-routing --strict` → `rc=0` (`Change 'add-server-routing' is valid`).
  - `openspec validate add-cascade-routing --strict` → `rc=0` (`Change 'add-cascade-routing' is valid`).
  - `python3 -m unittest tests/test_terminology_guard.py tests/test_spec_statements.py -v` → 15/16 passed; **0 нарушений** в `add-server-routing/` (1 предсуществующее падение в [docs/BRIDGE_NODE_STUDY.md:12, 325](../../../docs/BRIDGE_NODE_STUDY.md#L12)).
  - Живая проверка `Xray 26.11.9` (`676eaf6`, `xray run -test`): конфиг с 10 RU-суффиксами `domain:`, `domain:ir`, `AsIs`, `sniffing.routeOnly: true` на `vless` + `hysteria` и `freedom.settings.finalRules` (9 приватных CIDR + публичный CIDR + IPv6 CIDR + одиночные IPv4/IPv6 `203.0.114.30`/`2001:db8::1`) → `rc=0`.
- **Не запускались:** живой стенд GoWave Panel v1.4.1 (задача 4.2 остаётся открытой), повторное скачивание релизных ZIP Xray v26.11.9 для пересчёта SHA-256 `.dat` из [design.md:124](design.md#L124), полный `python3 tests/run_ci.py`, Podman E2E и Live VPS E2E.

---

## 1. Критические блокеры (требуют правки спеки до кода)

### 1.1. Невыполнимый межобластной контракт preflight в `backup-recovery`
Где: [specs/backup-recovery/spec.md:13-29](specs/backup-recovery/spec.md#L13-L29), [design.md:108](design.md#L108), [tasks.md:20](tasks.md#L20) vs [assets/backup/gowave-backup.sh:47-67, 435-482, 595-626, 697-705](../../../assets/backup/gowave-backup.sh#L47-L67).

Спека требует проверять «итоговое сочетание профиля, управляемого состояния и доступных геоданных» до остановки служб и отказывать при отсутствии категории. В реальном `gowave-backup.sh` области физически разделены:
1. **`restore --type node` на сервере удалённой ноды:** на сервере ноды **нет ни `gowave.db`, ни `state.json`** (они только на сервере Панели). Восстановление ноды не может знать активный профиль Панели.
2. **`restore --type panel` на `panel-only` и `multi-node`:** на сервере Панели **нет `.dat` удалённых нод** и нет SSH-доступа к ним (на `panel-only` нет и `/opt/gowave-node/`). Отказ из-за отсутствия локальных `.dat` для профилей удалённых нод сломает валидный restore Панели. Даже на AIO `backup --type panel` (дефолт) не несёт `.dat` (они в `node` scope), поэтому при disaster recovery на чистый AIO-сервер нужно чётко определить порядок (проверка локальных `.dat` на AIO при наличии локальной политики vs явная подсказка сначала восстановить/допоставить `.dat`).
3. **Недоопределены детали БД, опциональности и отката:**
   - `NODE_REQUIRED_MEMBERS` ([gowave-backup.sh:66](../../../assets/backup/gowave-backup.sh#L66)) должен остаться `["opt/gowave-node/.env"]`: `.dat` в `backup --type node` обязаны быть **опциональными** (иначе сломается бэкап нод на `XRAY_SERVER_VERSION=latest` или до backfill).
   - `PANEL_REQUIRED_MEMBERS` ([L65](../../../assets/backup/gowave-backup.sh#L65)) требует только `opt/gowave/gowave.db` (`state.json` опционален). Нужно описать, как резолвится «итоговое состояние», если архив содержит `gowave.db` без `state.json`, и какие таблицы/колонки `gowave.db` инспектируются (в [add-cascade-routing/design.md:151](../add-cascade-routing/design.md#L151) уже зафиксировано, что в GoWave v1.4.1 `user_version = 0` и 41 таблица, в т.ч. `config_profiles` и `nodes`, но конкретные проверяемые колонки не указаны).
   - Откат `restore --type node` ([gowave-backup.sh:622-626, 697-705](../../../assets/backup/gowave-backup.sh#L622-L626)) сейчас снимает и восстанавливает **только `.env`** — нужно явно включить снимок и откат (включая удаление новопривнесённых) `geosite.dat`/`geoip.dat`.

**Правка:** разделить preflight строго по `--type panel` (согласованность `gowave.db` ↔ `state.json.serverRouting`, проверка локальных `.dat` только для Локальной ноды на AIO + предупреждение для удалённых нод) и `--type node` (проверка `.dat` из архива/хоста без доступа к Panel DB/state, опциональность `.dat` при бэкапе, откат `.dat` вместе с `.env`).

---

### 1.2. Порядок шагов `node add` / Мастера настройки противоречит проверке `.dat` и `rw-core run -test` до записи профиля *(упущено в первом проходе)*
Где: [design.md:89](design.md#L89), [specs/panel-node-integration/spec.md:25-29](specs/panel-node-integration/spec.md#L25-L29), [specs/setup-wizard/spec.md:6-10](specs/setup-wizard/spec.md#L6-L10) vs [gowave-auto.sh:958, 1207-1214, 2028-2165](../../../gowave-auto.sh#L2028-L2165).

- В AIO `cmd_install` локальная нода ставится **до** API-провизионирования ([gowave-auto.sh:958](../../../gowave-auto.sh#L958) → [L1207](../../../gowave-auto.sh#L1207)), поэтому `rw-core` и `.dat` уже лежат на диске.
- Но в `cmd_node add` для **новой удалённой ноды** порядок **обратный**: сначала на Панели выполняются `compile_config_profile` и `provision_config_profile` ([gowave-auto.sh:2029-2039](../../../gowave-auto.sh#L2029-L2039)), и **только потом** на [L2155](../../../gowave-auto.sh#L2155) уходит `gowave-node-auto.sh remote_payload` по SSH, который впервые устанавливает `gowave-node`, `rw-core`, `geosite.dat` и `geoip.dat`.
- В момент создания профиля (L2039) на свежем сервере удалённой ноды **физически ещё нет ни `rw-core`, ни `.dat`** — выполнить требование «проверить `.dat`, категории и кандидата `rw-core run -test` на целевой ноде до записи профиля» буквально невозможно.

**Правка:** явно задать хореографию для `node add` / Мастера настройки с выбранным геопресетом — например, **двухфазно**: `node add` регистрирует базовый профиль → `remote_payload` ставит закреплённые `rw-core` + `.dat` → **до отзыва временного SSH-ключа** (`ssh_bootstrap`) прогоняется `rw-core run -test` на ноде, выполняется `PATCH` профиля с политикой, readback и запись `state.json.serverRouting` (либо откат обеих сторон через `finalize_failed_node_add`).

---

### 1.3. Таблица компиляции смешивает обычную и каскадную ноды + прямой конфликт с `add-cascade-routing/design.md`
Где: [design.md:53-75](design.md#L53-L75), [specs/server-routing/spec.md:50-51](specs/server-routing/spec.md#L50-L51), [specs/protocol-profiles/spec.md:6](specs/protocol-profiles/spec.md#L6), [specs/podman-e2e/spec.md:9-10](specs/podman-e2e/spec.md#L9-L10) vs [add-cascade-routing/design.md:83-108](../add-cascade-routing/design.md#L83-L108).

1. **Обычная (некаскадная) нода не может буквально выполнить строки 3–5 таблицы [design.md:62-64](design.md#L62-L64) и [server-routing/spec.md:51](specs/server-routing/spec.md#L51):**
   - На обычной ноде ([modules/api_client.py:601-640](../../../modules/api_client.py#L601-L640)) `DIRECT` — outbound `[0]`, пользователи синхронизируются Панелью динамически через gRPC без перекомпиляции профиля, а у каждого пользователя свой случайный UUIDv4 (свои байты 6–7 `16384..20479`). Статический список `user` + одна `vlessRoute` на обычной ноде сломает всех новых пользователей из Web UI.
   - Нужно явно разделить **два режима единого компилятора**:
     - *Обычная нода (0 каскадов)*: `outbounds = [DIRECT (с settings.finalRules), BLOCK]`; правила: SSRF + BitTorrent → `BLOCK`, клиентские `inboundTag` + `block_domains`/`block_ips` → `BLOCK`, клиентские `inboundTag` + домены/IP пресета и `direct_*` → `DIRECT` (без `user`/`vlessRoute`).
     - *Входная нода с каскадами (`1..N`)*: `outbounds = [BLOCK, cascade-trunk-*, DIRECT (с settings.finalRules)]`; правила: SSRF + BitTorrent → `BLOCK`, клиентские `inboundTag` + `block_domains`/`block_ips` → `BLOCK`, для каждого каскадного маршрута `inboundTag` + непустой `user` + `vlessRoute` + домены/IP политики → `DIRECT`, каскадные маршруты → `cascade-trunk-*`, прямые маршруты → `DIRECT` (причём для прямых VLESS/HY2 правила генерируются **на пару `(user, original_vlessRoute)`** или по уникальной исходной метке, а не одним массивом `user` с одной `vlessRoute`).
2. **Прямой конфликт в незакоммиченном [add-cascade-routing/design.md:83-108](../add-cascade-routing/design.md#L83-L108):**
   - Из таблицы правил каскада **полностью выпал шаг 2 (`block_domains`, `block_ips` → `BLOCK`)**, а в `DIRECT.settings.finalRules` ([L108](../add-cascade-routing/design.md#L108)) перечислены только 9 приватных CIDR **без `block_ips`**. При реализации по `add-cascade-routing/design.md` собственные запреты входной ноды пропадут после добавления каскада.
3. **Недоопределены точный формат `finalRules` и переход «включена ↔ выключена»:**
   - В `add-server-routing/design.md:75` не приведена JSON-схема `DIRECT.settings.finalRules` (`[{"action": "block", "ip": [<9 приватных CIDR>, ...block_ips]}]`). При этом по [tools/podman_e2e/topology.py:52-59](../../../tools/podman_e2e/topology.py#L52-L59) встроенный `defaultBlockPrivateRule` в Xray 26.11.9 действует для `vless`/`trojan`/`shadowsocks`, но не для `hysteria` — поэтому явный список 9 приватных CIDR в `finalRules` обязателен всегда.
   - Не определён точный предикат «политика включена» (`preset != "off" || any(custom lists)`) и поведение при `routing disable`: возвращает ли обычная нода `domainStrategy: IPIfNonMatch` + `sniffing.routeOnly: false` (из `assets/xray/*.json`), тогда как каскадная нода обязана сохранить `AsIs` + `routeOnly: true` + `finalRules` + `BLOCK` `[0]`.
4. **Standalone Podman-приёмка ([podman-e2e/spec.md:9-10](specs/podman-e2e/spec.md#L9-L10), [tasks.md:24](tasks.md#L24)):**
   - На обычной ноде без каскада `DIRECT` — единственный разрешающий выход, поэтому внешний получатель не отличит совпадение RU → `DIRECT` от несовпадения → default `DIRECT`. Нужно зафиксировать, чем именно standalone 4.1 доказывает раздельное доменное/IP-сопоставление (наблюдение сработавшего правила/тега в логах Xray + живые пробы `block_domains`/`block_ips`/`finalRules` через получатель + изолированный тест pinned Xray с двумя выходами).

---

## 2. Высокие блокеры (пробелы машинных контрактов)

### 2.1. Post-PATCH «проверка трафика по ожидаемому выходу» в продакшн-CLI невыполнима в общем виде — но в репозитории уже есть рабочий механизм readback (`gowave-node v1.1.7`)
Где: [design.md:106](design.md#L106), [specs/server-routing/spec.md:90-95](specs/server-routing/spec.md#L90-L95), [specs/lifecycle-management/spec.md:31](specs/lifecycle-management/spec.md#L31).

- На сервере **`panel-only`** нет бинарника `rw-core`/`xray` ([design.md:89](design.md#L89)), в продакшне нет гарантированного `default-user` и контролируемого внешнего получателя (а хардкод публичных сайтов ломает офлайн/изолированные сети и вызывает ложные откаты), а на обычной ноде без каскада геопресет не меняет IP выхода.
- **Проверено по кодовой базе:** в [tools/podman_e2e/multi_node.py:648-740](../../../tools/podman_e2e/multi_node.py#L648-L740) уже реализован точный контракт readback для `gowave-node v1.1.7`: нода публикует `/run/gowave-node/connection.json` (mode `0600`: `socket`, `token`, `pid`) и отдаёт фактически загруженный в `rw-core` JSON-конфиг по Unix-сокету `GET /internal/get-config?token=<token>` (с fallback на `/run/gowave-node/xray.json` для старых версий).
- Поскольку `routing set` уже имеет локальный доступ (на AIO) или разовую доверенную SSH-сессию (на удалённой ноде), **детерминированная post-PATCH верификация в CLI** должна опираться именно на: (1) сверку `/computed-config`, (2) чтение реально применённого конфига с ноды через `/run/gowave-node/connection.json` → `GET /internal/get-config` (сверка `routing` + `outbounds`), (3) проверку активного `gowave-node.service` / PID `rw-core` и отсутствия ошибок загрузки `.dat`/категорий в journald после PATCH, (4) статус подключения ноды в Панели; а **живые клиентские трафиковые пробы** — вынести в `podman-e2e` и каскадную проверку с контролируемым получателем.

---

### 2.2. Быстрый путь закреплённого ядра требует проверки `.dat` без скачивания, но SHA-256 `.dat` не внесены в единую таблицу пинов
Где: [specs/panel-node-integration/spec.md:6, 9, 19](specs/panel-node-integration/spec.md#L6-L20), [design.md:87, 124](design.md#L87), [modules/xray_core.sh:19-23](../../../modules/xray_core.sh#L19-L23), [gowave-node-auto.sh:5503-5507, 5605-5642](../../../gowave-node-auto.sh#L5503-L5507), [tests/test_node_integration.py:2719-2760](../../../tests/test_node_integration.py#L2719-L2760).

- Сейчас в таблице пинов (`modules/xray_core.sh`, `gowave-node-auto.sh`, `tests/cases/matrix.yaml` и parity-тесте `_parity_problems`) закреплены только SHA-256 ZIP-архивов. Без добавления `GOWAVE_PINNED_XRAY_GEOSITE_SHA256` и `GOWAVE_PINNED_XRAY_GEOIP_SHA256` (сами значения уже сняты в [design.md:124](design.md#L124)) быстрый путь не сможет проверить подлинность `.dat` без повторной загрузки ZIP.
- Требование «без ненужной замены исправного ядра» ([specs/panel-node-integration/spec.md:6](specs/panel-node-integration/spec.md#L6)) важно также из-за `ETXTBSY` на работающем `rw-core` — в `pinned_xray_deliver` нужно явно отделить доставку `.dat` от замены `rw-core`.
- В [modules/node.sh:346-356](../../../modules/node.sh#L346-L356) при `local_node_is_serving == 0` `install_pinned_xray_core` **не вызывается вообще**. Нужно зафиксировать: доустанавливает ли повторный `install` недостающие `.dat` без рестарта Локальной ноды, или backfill идёт только через `node reapply` / `routing set`.

---

### 2.3. Неполный CLI-контракт `routing`, SSH-режимы и конфликт неroot-статуса с `0600` `state.json`/`journal.json`
Где: [design.md:89, 112](design.md#L89), [specs/lifecycle-management/spec.md:6, 11, 13-15](specs/lifecycle-management/spec.md#L6-L15), [specs/server-routing/spec.md:101-106](specs/server-routing/spec.md#L101-L106).

1. **Нет SSH-флагов и разделения интерактивной/неинтерактивной SSH-аутентификации:** `state.json` не хранит `sshUser`/`sshPort` ([gowave-auto.sh:2083-2103](../../../gowave-auto.sh#L2083-L2103)). В `routing set` отсутствуют `--ssh-user`, `--ssh-port`, привязка к валидации против ведущего `-` ([openspec/specs/lifecycle-management/spec.md:364-379](../../specs/lifecycle-management/spec.md#L364-L379)), а также явное разделение: неинтерактивный CLI (`--yes` / без TTY) использует pre-pinned `known_hosts` + ключ/агент (как `node reapply` на [gowave-auto.sh:2352-2361](../../../gowave-auto.sh#L2352-L2361)), а интерактивный Мастер настройки — временный ключ `ssh_bootstrap.sh` с таймером и отзывом.
2. **Неясно, нужен ли SSH для `routing disable` и `routing set --preset off` без геокатегорий:** аварийное выключение политики на удалённой ноде при недоступном SSH не должно безосновательно блокироваться, если геоданные не требуются (или нужно явно оговорить, что readback через SSH обязателен и при `disable`).
3. **Не заданы схема `--rules-file` и резолв `<node>`:** формат (JSON/YAML), имена ключей, семантика пропущенного ключа внутри `--rules-file` (сохранить прежний список vs сбросить в `[]`), идентификация `<node>` (имя, UUID или оба; имена с пробелами вида `"NL 1"`).
4. **Неroot `routing status` и `gowave-auto.sh status` vs `0600` права на `state.json` и `journal.json` *(упущено в первом проходе)*:**
   - И `state.json` ([modules/api_client.py:1408](../../../modules/api_client.py#L1408)), и `journal.json` ([modules/recovery.py:152](../../../modules/recovery.py#L152)) создаются с режимом **`0600 root:root`**.
   - Текущая `routing_status_lines()` ([gowave-auto.sh:276-295](../../../gowave-auto.sh#L276-L295)) при `PermissionError` молча подставляет `state = {}` и печатает `preset: none`.
   - Для `routing status <node>` и `gowave-auto.sh status` нужно явно зафиксировать: не вызывать `require_root`, но при нечитаемом `state.json`/`journal.json` **не маскировать это под `off` и отсутствие незавершённого журнала** — возвращать ошибку чтения (`exit 1` в `routing status` по базовому `Unreadable deployment state is refused instead of inferred`, и явную строку «нечитаемо без root» в `cmd_status`).
5. **Приоритет `exit 2` vs `require_root` (`exit 1`) и синхронизация базового требования:** [openspec/specs/lifecycle-management/spec.md:545-578](../../specs/lifecycle-management/spec.md#L545-L578) (`Mutating subcommands require root before the first mutation`, сценарий `The argument contract still answers first`) требует фиксированного перечня команд и ответа `2` до `require_root`. Дельта это базовое требование не обновляет.

---

### 2.4. Контракт recovery-журнала `server_routing` не стыкуется с `recover --boot-files` / `--boot-provision` и `prune_snapshots`
Где: [design.md:106](design.md#L106), [specs/lifecycle-management/spec.md:30-35](specs/lifecycle-management/spec.md#L30-L35), [modules/recovery.py:18-32, 172-215](../../../modules/recovery.py#L18-L32), [modules/recovery.sh:454, 524](../../../modules/recovery.sh#L454), [modules/api_client.py:1504](../../../modules/api_client.py#L1504).

1. `recover_boot_files()` ([L454](../../../modules/recovery.sh#L454)) перехватывает голые `APPLYING`/`VERIFYING`/`ROLLBACK_REQUIRED` файловым откатом `gowave.db`/NGINX, а `recover_boot_provision()` ([L524](../../../modules/recovery.sh#L524)) ловит только `^PROVISION_` и `^NODE_ADD_`; `rollback_provisioning()` ([modules/api_client.py:1504](../../../modules/api_client.py#L1504)) и `record_rollback_sides()` ([modules/recovery.py:189](../../../modules/recovery.py#L189)) разрешают только `provision`/`node_add`. Нужны явные префиксные состояния `SERVER_ROUTING_*` и обработка в `--boot-provision` (после старта Панели, т.к. откат профиля требует loopback Panel API).
2. При перезагрузке у boot-recovery нет разового SSH-доступа к удалённой ноде — нужно явно развести, что откат профиля через API + `state.json` выполним при старте Панели, а откат/верификация на удалённой ноде в случае сбоя требует `rollback_sides` (и отметить, что добавленные `.dat` на удалённой ноде старому профилю не мешают).
3. Центрального блокатора конфликтующих мутаций по незавершённому `journal.json` в `gowave-auto.sh` сейчас нет (проверяется только `wizard_resume_require_recovery` на [L566](../../../gowave-auto.sh#L566)) — нужно явно перечислить команды, получающие этот гард (`install`, `node add|reapply|remove`, `domain-change`, `channel`, `routing set|disable`).
4. `prune_snapshots()` ([modules/recovery.py:215](../../../modules/recovery.py#L215)) учитывает только каталоги `update-*`, `restore-*`, `pre-channel-*`; нужно определить именование снимков `server_routing` и защиту снимка активного незавершённого журнала от удаления.

---

## 3. Средние замечания и несостыковки

1. **Смешение `update`/`channel` Панели с обновлением Xray-ядра ([design.md:91, 104](design.md#L91), [lifecycle-management/spec.md:6, 20](specs/lifecycle-management/spec.md#L6), [tasks.md:13](tasks.md#L13)):**
   - В [gowave-auto.sh:3220-3260](../../../gowave-auto.sh#L3220-L3260) нет CLI-подкоманды `update` (в `specs/lifecycle-management/spec.md:6` слово `update` перекочевало из старой базовой [openspec/specs/lifecycle-management/spec.md:238](../../specs/lifecycle-management/spec.md#L238)). Внутрипанельное обновление (`gowave-update.service`) и `channel` ([modules/recovery.sh:550](../../../modules/recovery.sh#L550)) не меняют Xray-ядро и профили — они сохраняют политику невмешательством, а совместимость `XRAY_SERVER_VERSION` проверяется в `install`, `node add`, `node reapply` и `routing set`.
2. **Интеграция с `modules/deployment_state.py`, `modules/draft.sh` и меню ([design.md:114](design.md#L114), [setup-wizard/spec.md:5-18](specs/setup-wizard/spec.md#L5-L18)):**
   - `ANSWER_FIELDS` ([modules/deployment_state.py:51-55](../../../modules/deployment_state.py#L51-L55)) — строгий allowlist; нужно назвать новое поле (напр. `server_routing_preset`), уточнить, что при отсутствии ответа оно не пишется в JSON (как `routing_preset` в [modules/draft.sh:155-166](../../../modules/draft.sh#L155-L166), что сохраняет `plan_digest` старых черновиков), не задаётся для локального сервера `panel-only`, и уточнить, работает ли путь «меню → Мастер настройки маршрутизации» без создания черновика `deployment_state.py` (где `kind in {'install', 'node_add'}` на [L172](../../../modules/deployment_state.py#L172)).
3. **Схема `state.json.serverRouting` и жизненный цикл при `node remove` ([design.md:102](design.md#L102)):**
   - Зафиксировать стиль ключей (`camelCase` как во всём `state.json` vs `snake_case` из `design.md:51`), представление после `routing disable` (удаление записи `<node_uuid>` vs запись `preset: "off"`), очистку/обработку осиротевших ключей при `node remove`/`node rollback` (сейчас [gowave-auto.sh:2209-2279](../../../gowave-auto.sh#L2209-L2279) `state.json` не правит), и чтение клиентских `inboundTag` компилятором из реальных входов профиля (т.к. `node add` на [L2030](../../../gowave-auto.sh#L2030) передаёт `f"GoWave Node {name} Profile"` как `node_name`).
4. **Детали `tasks.md`, Podman-фикстур и валидации:**
   - **Задача 4.2** ([tasks.md:25](tasks.md#L25), поведение живой GoWave Panel v1.4.1 на битой категории при PATCH) стоит в самом конце, хотя является **ранним гейтом** (раздел 0/1) до реализации отката.
   - **Задача 4.1** ([tasks.md:24](tasks.md#L24)): в [tools/podman_e2e/topology.py:67](../../../tools/podman_e2e/topology.py#L67) подсеть data-plane выделяется динамически из 4 кандидатов (`203.0.114.0/24`, `198.51.101.0/24`, `192.0.3.0/24`, `203.0.115.0/24`), а DNS и echo-получатель уже есть — test-only `geoip.dat` должен строиться динамически под выделенный префикс (или включать все 4 блока).
   - **Задача 2.1** ([tasks.md:11](tasks.md#L11)): существующие unit-тесты в [tests/test_node_integration.py:2522-2635](../../../tests/test_node_integration.py#L2522-L2635) собирают синтетический `Xray.zip` только с `xray` (без `.dat`) и тестируют fast-path только с `rw-core` — их нужно обновить вместе с parity-тестом `_parity_problems`.
   - **Задача 4.4** ([tasks.md:27](tasks.md#L27)): кроме 5 артефактов `tests/cases/`, по [.agents/skills/acceptance-case/SKILL.md:32-41](../../../.agents/skills/acceptance-case/SKILL.md#L32-L41) при добавлении кейсов нужно обновлять литералы счётчиков в `tests/test_podman_docs.py`, [docs/PODMAN_E2E_DISCOVERY.md](../../../docs/PODMAN_E2E_DISCOVERY.md) и `tests/test_podman_catalog.py`.
   - **Грамматика ([design.md:81](design.md#L81)):** уточнить канонизацию одиночных IP (`1.1.1.1` vs `1.1.1.1/32` при дедупликации), допустимость однометочных TLD (`domain:ru`), запрет `*.ru` и лимит размера `--rules-file`.
   - **Термины и язык при архивации:** `Cascades`, `Trunk`, `Exit` ([specs/server-routing/spec.md:9, 16, 39](specs/server-routing/spec.md#L9)) ещё отсутствуют в [docs/GLOSSARY.md](../../../docs/GLOSSARY.md); 3 блока `## MODIFIED Requirements` при архивации заменят английские требования русским текстом внутри английских `openspec/specs/*` (сознательное решение оператора по [REVIEW.md:12](REVIEW.md#L12)).

---

## Открытые вопросы и пробелы верификации

- **Реакция живого GoWave Panel v1.4.1 на битую геокатегорию в `PATCH /api/config-profiles/{uuid}` (задача 4.2):** не проверялась экспериментально; неизвестно, отклоняет ли Панель профиль синхронно на PATCH или принимает его и ломает `rw-core` асинхронно на ноде, и какие поля/ошибки видны в `GET /api/nodes/{uuid}` и `/internal/get-config` после неудачного рестарта `rw-core`.
- **Точные имена столбцов `config_profiles` и `nodes` в SQLite-БД GoWave v1.4.1:** в [add-cascade-routing/design.md:151](../add-cascade-routing/design.md#L151) подтверждены имена 9 таблиц и `user_version = 0`, но точная схема колонок (для SQL-инспекции активных профилей в preflight `gowave-backup.sh`) не проверялась на живой БД v1.4.1.
- **Независимый пересчёт SHA-256 `geosite.dat`/`geoip.dat` из релизных ZIP `Xray v26.11.9`:** контрольные суммы из [design.md:124](design.md#L124) не перепроверялись повторной загрузкой архивов из сети.
- **Поведение встроенного `defaultBlockPrivateRule` Xray 26.11.9 на `hysteria` inbound:** в [tools/podman_e2e/topology.py:52-59](../../../tools/podman_e2e/topology.py#L52-L59) отмечено, что встроенное правило действует для `vless`/`trojan`/`shadowsocks`; живым сквозным тестом трафика на `hysteria` inbound это не проверялось (хотя явные 9 CIDR в `DIRECT.settings.finalRules` закрывают этот риск независимо от встроенного поведения).

---

## Рекомендуемый минимальный план правок перед стартом реализации

1. **Выполнить задачу 4.2 на живом/контейнерном стенде GoWave Panel v1.4.1 + `gowave-node v1.1.7`:** зафиксировать синхронный vs асинхронный отказ PATCH на битой категории, ответ `GET /internal/get-config` при сбое и точные имена колонок `config_profiles`/`nodes` в `gowave.db`.
2. **Развести preflight `backup-recovery`** на `--type panel` (БД ↔ `state.json`, локальные `.dat` только на AIO, предупреждение для удалённых нод) и `--type node` (опциональные `.dat` при бэкапе, валидация и откат `.dat` вместе с `.env` без доступа к Panel DB/state).
3. **Определить двухфазную хореографию `node add` / Мастера настройки** для свежей удалённой ноды с геопресетом (до отзыва временного SSH-ключа после `remote_payload`).
4. **Разделить таблицу компиляции** на обычную ноду (без `user`/`vlessRoute`) и каскадную входную ноду (per-user исходные метки для прямых VLESS/HY2), зафиксировать JSON-схему `DIRECT.settings.finalRules` и поведение `AsIs`/`routeOnly` при `disable`, а также **вернуть `block_domains`/`block_ips` + `block_ips` в `finalRules`** в [add-cascade-routing/design.md:83-108](../add-cascade-routing/design.md#L83-L108).
5. **Заменить недостижимую трафиковую пробу в продакшн-CLI** на детерминированный post-PATCH readback через `/run/gowave-node/connection.json` → `GET /internal/get-config` + проверку `rw-core`/journald/API, и уточнить доказательство геопресета в standalone Podman-приёмке (4.1).
6. **Добавить SHA-256 `geosite.dat`/`geoip.dat` в единую таблицу пинов** (`modules/xray_core.sh`, `gowave-node-auto.sh`, `matrix.yaml`, `_parity_problems`) и зафиксировать поведение повторного `install` при `local_node_is_serving == 0`.
7. **Дооформить машинные контракты:** `--ssh-user`/`--ssh-port` и разделение CLI vs wizard SSH, необходимость SSH для `disable`, схему `--rules-file` и `state.json.serverRouting`, fail-closed неroot-чтение `0600` `state.json`/`journal.json`, `exit 2` до `require_root` + обновление `Mutating subcommands require root`, `SERVER_ROUTING_*` в `--boot-provision` + гард мутаций + `prune_snapshots`, `ANSWER_FIELDS` в `deployment_state.py`, вычистить смешение с `update`/`channel` и перенести задачу 4.2 в ранний гейт.
