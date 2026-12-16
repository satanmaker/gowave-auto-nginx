# Ревью спецификации `add-cascade-routing` (актуализация после переработки `acf8d45`)

> Обновляет и заменяет предыдущее ревью этого файла после переработки спецификации в коммите `acf8d45`.

## Вердикт: спецификация **НЕ ГОТОВА к реализации в коде**

Проверены все 14 файлов изменения [openspec/changes/add-cascade-routing/](.), сопоставлены с базовыми спецификациями в [openspec/specs/](../../specs/) и актуальной кодовой базой, а также выполнены живые тесты на закреплённом бинарнике `Xray 26.11.9` (`676eaf6`).

Формально `openspec validate add-cascade-routing` проходит (`rc=0`), но в спецификации есть **6 критических блокеров** (включая допущения, уже опровергнутые живым `Xray 26.11.9`) и ряд существенных интеграционных разрывов.

---

## 1. Критические блокеры

### 1.1. Сломанный контракт `vlessRoute` для прямых подключений и коллизия с UUIDv4
- **Где:** [design.md](design.md#L66-L69), [design.md](design.md#L102-L105), [specs/cascade-routing/spec.md](specs/cascade-routing/spec.md#L58), [L71-L73](specs/cascade-routing/spec.md#L71-L73), [L106-L110](specs/cascade-routing/spec.md#L106-L110).
- **Что показал живой тест `Xray 26.11.9` (`676eaf6`):**
  - Для стандартного RFC 4122 UUIDv4 (`11111111-2222-4333-8444-555555555555`) Xray извлекает из байтов 6–7 значение `0x4333 = 17203` — **и для VLESS (`[vless-in -> OUT_17203]`), и для Hysteria2 (`[hy2-in -> OUT_17203]`)**. Это не `0` и не «отсутствие метки».
  - `"vlessRoute": "0"` матчит только `0x0000` (и строковый не-UUID пароль HY2), но не реальные UUIDv4.
  - В правилах `user: [42]` падает с `rc=23` (`unknown format of a string list: [42]`) — нужны строки `["42"]`.
  - Пустой `user: []` в Xray матчит **всех** пользователей (спека правильно запрещает генерацию правила при пустом списке, но это нужно подкрепить строгим инвариантом).
- **Почему это ломает дизайн:**
  1. Правило `6a` ([design.md:103](design.md#L103): *«совместимый вход VLESS/HY2 + user + отсутствие метки → DIRECT»*) без явного `vlessRoute` пропустит в `DIRECT` выведенные, чужие и произвольные метки; а с `"vlessRoute": "0"` заблокирует всех прямых пользователей с UUIDv4.
  2. Диапазон выделения каскадных меток `1..65535` пересекается с диапазоном байтов 6–7 RFC 4122 UUIDv4 (`0x4000..0x4FFF` = `16384..20479`), поэтому случайный прямой пользователь может совпасть с каскадной меткой.
- **Как закрыть в спеке:**
  - Зафиксировать строковый тип `user: ["<id>"]` и исключить `16384..20479` из пула каскадных меток.
  - Выбрать и зафиксировать один из двух рабочих вариантов для правила `6a`:
    - **Вариант А:** per-user правила с точными байтами 6–7 исходного UUID пользователя (`user: ["<id>"], vlessRoute: "<exact_u16>"`) — строго блокирует любые неизвестные метки, включая подмену внутри `16384..20479`, и работает даже для не-UUIDv4;
    - **Вариант Б:** диапазон `"vlessRoute": "16384-20479"` для прямого доступа — проще по числу правил, но тогда спека должна явно определить `16384..20479` как пространство прямых UUIDv4-подключений (иначе подмена байтов 6–7 внутри этого диапазона нарушает буквальный сценарий [specs/cascade-routing/spec.md:71-73](specs/cascade-routing/spec.md#L71-L73)).

### 1.2. Нерешённая синхронизация Web UI Панели ↔ Xray `user: [...]` и необратимый `BLOCK`-first на Entry
- **Где:** [design.md](design.md#L68), [L135](design.md#L135), [L183](design.md#L183), [specs/cascade-routing/spec.md](specs/cascade-routing/spec.md#L121).
- **Проблема:** механизм оставлен открытым («До реализации подтвердить способ согласования...»). Пока список `user: [...]` компилируется только CLI:
  - новый пользователь, созданный в Web UI Панели, молча блокируется на Entry до запуска `cascade reapply`;
  - отзыв каскадного сквада в Web UI (при сохранении прямого сквада на той же Entry) не отзывает доступ к каскаду до `cascade reapply`;
  - после удаления последнего каскада ([design.md:183](design.md#L183)) запрет возврата `DIRECT`-first навсегда оставляет Entry со статическим `user: [...]` — хотя при 0 активных каскадов блокировать выведенные метки можно без списка пользователей, поставив перед `DIRECT` явное правило `inboundTag + vlessRoute: "<retired_1>,<retired_2>,..." -> BLOCK`;
  - в [modules/api_client.py](../../../modules/api_client.py) сегодня нет `list_users()` с пагинацией, и не задана политика включения/исключения пользователей в статусах `DISABLED`/`EXPIRED`.

### 1.3. Невыполнимый Step 7 на `panel-only`, тупик пустого сквада и противоречие по pre-check `.dat`
- **Где:** [design.md](design.md#L68), [L157-L159](design.md#L157-L159), [specs/cascade-routing/spec.md](specs/cascade-routing/spec.md#L113-L117).
- **Три проблемы:**
  1. На сервере `panel-only` нет бинарника Xray (`/opt/gowave-node/rw-core`), а stdlib Python не говорит по VLESS+REALITY+Vision / Hysteria2. Не указано, какой клиентский бинарник и какой целевой эндпоинт (включая изолированный Podman без интернета) использует Step 7.
  2. При добавлении каскада к действующей установке новый каскадный сквад создаётся с 0 пользователей → по [design.md:68](design.md#L68) правило `5a` не генерируется → Step 7 не под кем пробовать каскад до публикации.
  3. [specs/cascade-routing/spec.md:113](specs/cascade-routing/spec.md#L113) требует проверять готовность `.dat` **до** включения bypass, но `cascade add` не использует SSH. Живой тест на `Xray 26.11.9` показал, что при отсутствии `geosite.dat` Xray **падает при старте** (`rc=23`: `failed to open geosite.dat`). То есть схема [design.md:158-159](design.md#L158-L159) фактически сначала пушит ломающий профиль на живую Entry (прерывая прямой трафик на шаге 6, а не 7), причём не указано, отдаёт ли `GET /api/nodes/{entry_uuid}` в GoWave v1.4.1 текст этой ошибки для различения отсутствия `.dat` от сетевого сбоя.

### 1.4. Недоопределённый и внутренне противоречивый preflight `restore --type panel`
- **Где:** [design.md](design.md#L149), [L170](design.md#L170), [specs/backup-recovery/spec.md](specs/backup-recovery/spec.md#L12-L21), [assets/backup/gowave-backup.sh](../../../assets/backup/gowave-backup.sh#L504-L527), [L746-L752](../../../assets/backup/gowave-backup.sh#L746-L752).
- **Проблемы:**
  1. Не зафиксирована SQLite-схема `gowave.db` (таблицы/колонки GoWave v1.4.1) и точный критерий «неподдерживаемой схемы БД».
  2. **Парадокс докаскадного архива:** если бэкап `B0` сделан до первого каскада (в нём у Entry профиль `DIRECT`-first), а позже была выдана/удалена метка `1002`, то даже сохранение `1002` в `state.json` при восстановлении `B0` всё равно позволит `gowave.service` запушить `DIRECT`-first профиль на Entry. Нужно явно зафиксировать, что либо такие докаскадные архивы отклоняются, либо описать безопасный механизм.
  3. Не задана схема реестра выведенных меток в `state.json` (нужна привязка минимум к `(entry_node_uuid, vless_route_id) -> exit_node_uuid`, а не плоский список чисел).
  4. [assets/backup/gowave-backup.sh:746-752](../../../assets/backup/gowave-backup.sh#L746-L752) сейчас целиком перезаписывает `state.json` из архива — чтобы сохранить метки, выданные *после* создания архива, нужен явный **merge** живого реестра в восстанавливаемый `state.json` (и валидация результата merge против архивной БД). Также для `.dat` в `node`-бэкапе нужно явно покрыть все 4 этапа: `create_node_backup`, pre-restore снимок, восстановление и `rollback_restore`.

### 1.5. Повторные `gowave-auto.sh install` и `node add` тихо разрушают активные каскады
- **Где в коде:** [gowave-auto.sh](../../../gowave-auto.sh#L1196-L1236) (`install`), [gowave-auto.sh](../../../gowave-auto.sh#L2028-L2080) (`node add`), [modules/api_client.py](../../../modules/api_client.py#L969-L972) (`provision_hosts`), [L1360](../../../modules/api_client.py#L1360) (`reapply_node_identity`).
- Спека защищает каскады при `node reapply`, `domain-change`, `channel` и обновлениях, но **пропускает идемпотентный повторный `install` и `node add`**:
  1. Повторный `node add` на существующей Entry перекомпилирует профиль и **перезаписывает `BLOCK`-first, `AsIs`, `finalRules`, `routeOnly: true` и `cascade-trunk-*` обратно в `DIRECT`-first / `IPIfNonMatch` / `routeOnly: false`**.
  2. Повторный `node add` безусловно вызывает `client.generate_x25519()` ([gowave-auto.sh:2028](../../../gowave-auto.sh#L2028)), ротируя REALITY-ключи Entry/Exit и ломая все Trunk-магистрали.
  3. Повторный `node add`, повторный `install` на локальном Exit и `reapply_node_identity` перезаписывают `internalSquads.squads = [squad_uuid]` на прямых Host, стирая привязку каскадных сквадов.

### 1.6. Нет порядка шагов и политики отката для `cascade remove` / `cascade reapply` + противоречие в откате `cascade add`
- **Где:** [design.md](design.md#L153-L160), [specs/cascade-routing/spec.md](specs/cascade-routing/spec.md#L117).
- **Проблемы:**
  1. Транзакционная хореография описана только для `cascade add`; для `cascade remove` и `cascade reapply` порядок шагов и компенсации отсутствует. При откате `cascade remove` после `DELETE` (Host, сквад, служебный пользователь) повторный `POST` выдаст **новые UUID** (а для служебного пользователя — новый `vlessUuid`, ломающий Trunk на остальных Entry). Нужен fail-safe порядок удаления (профиль Entry → каскадные Host → обновление прямых Host/клиентский сквад → служебный пользователь Exit в самом конце) и явный контракт компенсации.
  2. Противоречие в откате `cascade add`: [specs/cascade-routing/spec.md:117](specs/cascade-routing/spec.md#L117) требует всегда восстанавливать профили *«without catch-all `DIRECT`»*, но если это **первый** каскад на обычной Entry и сбой произошёл до публикации Host, before-image профиля **был** `DIRECT`-first — его восстановление безопасно и требуется правилом «отменить только собственные изменения» ([design.md:160](design.md#L160)).

---

## 2. Серьёзные интеграционные разрывы и пробелы контракта

- **Неполные CLI и `state.json` для `custom`:** в [design.md:143, 149](design.md#L143-L149) есть только `--direct-entry` / `direct_entry`, но нет `--direct-exit` / `--no-direct-exit` и поля `direct_exit` в `state.json` — невозможно задать `cascade + direct-entry` без `direct-exit` и воспроизвести выбор в `cascade reapply`. Также не заданы валидация/автогенерация `--id`.
- **Свежая установка vs действующая (`default-user` и `hostUuids`):** первый `node add` ([gowave-auto.sh:2058-2079](../../../gowave-auto.sh#L2058-L2079)) уже создаёт `Default MVP Squad`, прикрепляет туда `default-user` и создаёт 5–6 прямых Entry Host. В спеке не определено, как Мастер настройки предотвращает избыточное создание `Default MVP Squad` на свежей установке и как разводятся `nodes[entry].hostUuids` vs `cascades[id].managed_host_uuids` для `verify_node_associations()` и [modules/resume_reconcile.py](../../../modules/resume_reconcile.py#L386-L418).
- **4-кортеж `host_ownership` и `provision_internal_squad`:**
  - В [modules/api_client.py:787-792](../../../modules/api_client.py#L787-L792) и [modules/resume_reconcile.py:392, 412](../../../modules/resume_reconcile.py#L392) зашита распаковка 3 элементов и инвариант 1-к-1 покрытия `inbound_uuid` (ломается при `1..N` каскадах и при отсутствии прямого `trojan-grpc` Host).
  - [design.md:70](design.md#L70) требует точного сравнения тегов `==` в `provision_internal_squad`, но эта функция ([modules/api_client.py:897-923](../../../modules/api_client.py#L897-L923)) принимает готовые `inbound_uuids` и с тегами не работает.
- **`require_root`, `main_menu()`, `cmd_status()`, `modules/draft.sh`, `routing_preset`:**
  - Не обновлена базовая спека `lifecycle-management` (`require_root` до `acquire_lock` для `cascade add|remove|reapply`; доступность `cascade status` без root при `0600` `state.json`). В [gowave-auto.sh:2244-2269](../../../gowave-auto.sh#L2244-L2269) (`node remove|rollback`) нужно ставить проверку `state.json` после `require_root`.
  - [specs/lifecycle-management/spec.md:6, 11](specs/lifecycle-management/spec.md#L6-L11) требует добавить `cascade` в интерактивное меню и сводку в `gowave-auto.sh status`, но в [tasks.md](tasks.md) пропущены `main_menu()`, `cmd_status()` и `Usage:`.
  - `modules/wizard.sh` читает/пишет черновики через [modules/draft.sh](../../../modules/draft.sh), который отсутствует в `Impact` и `tasks.md`; не описано взаимодействие клиентского `routing_preset` (`split-ru`) с серверным `entry_bypass` (`ru-direct`).
- **Журнал восстановления (`modules/recovery.py` / `recovery.sh`):** отсутствуют `vlessRouteId` в `before_fields`, обработка `cascade_*` в `rollback_provisioning` и `recover_boot_provision`, а также адаптация `record_rollback_sides` под чисто API-операции без SSH-стороны.
- **`domain-change` и асимметрия локальной ноды:**
  - [specs/lifecycle-management/spec.md:28-29](specs/lifecycle-management/spec.md#L28-L29) ошибочно упоминает обновление «Entry Hosts» и «или keys» (каскадные Host носят домены Entry, а `domain-change` ключи REALITY не меняет); `rename_profile_domains` ([modules/api_client.py:2203](../../../modules/api_client.py#L2203)) правит только `inbounds`, не `outbounds` (`vnext[].address`, `realitySettings.serverName`), и не хватает дельты `MODIFIED` на базовое требование `domain-change`.
  - У локальной ноды в `state.json` ([gowave-auto.sh:1254-1266](../../../gowave-auto.sh#L1254-L1266)) нет полей `nodeDomain`/`realityDomain`/`profileUuid` (они лежат в корне `state.json`), а [gowave-auto.sh:2318-2320](../../../gowave-auto.sh#L2318-L2320) (`node reapply`) сейчас отвергает локальную ноду. Также у старых профилей `publicKey` может быть `""` — не описано, откуда брать `exit_reality_public_key` на `panel-only` без локального `xray x25519`.
- **`XRAY_SERVER_VERSION=latest` и `freedom.settings.finalRules`:**
  - Не задано поведение `ensure_pinned_xray_geodata` при `XRAY_SERVER_VERSION=latest` и пропущена дельта `MODIFIED` в `panel-node-integration`.
  - В [tools/podman_e2e/topology.py:52-59](../../../tools/podman_e2e/topology.py#L52-L59) зафиксировано, что `Xray 26.11.9` по умолчанию вешает на `freedom` `defaultBlockPrivateRule -> geodata.GetPrivateIPMatcher` (весь реестр IANA special-purpose, включая `0.0.0.0/8`, `198.18.0.0/15`, `240.0.0.0/4`, multicast). Явный список всего из 9 CIDR в [design.md:108](design.md#L108) может **ослабить** встроенную защиту, если `finalRules` заменяет дефолт, а не дополняет его.

---

## 3. CI-ловушки и гигиена OpenSpec

1. **Гарантированное падение `test_terminology_guard.py` после архивации:**
   - [specs/project-terminology/spec.md:6, 10](specs/project-terminology/spec.md#L6-L10) содержат `Bridge` / `Мост` / `BRIDGE_NODE_STUDY.md` без `<!-- terminology-guard: allow -->` (сейчас проходят только потому, что `openspec/changes/` исключён в [tests/test_terminology_guard.py:36](../../../tests/test_terminology_guard.py#L36)).
   - [tools/podman_e2e/topology.py:61](../../../tools/podman_e2e/topology.py#L61) (`so it is a bridge with a connected route`) не попадает ни в одну из 4 фраз `TECHNICAL` из [tasks.md:6](tasks.md#L6).
2. **Обратная совместимость `modules/deployment_state.py`:** добавление `cascades` в `PLAN_FIELDS`/`plan_digest()` без опциональности или бампа `SCHEMA_VERSION` сломает старые черновики и тесты.
3. **Мелкие пробелы и структура:**
   - Убрать смешение русского и английского внутри одних и тех же предложений в дельтах (канонические `openspec/specs/` ведутся на английском).
   - Уточнить в [specs/subscription-labels/spec.md:27-35](specs/subscription-labels/spec.md#L27-L35), переименовываются ли уже существующие Host `RU → NL-1` при добавлении `RU → NL-2` (и сворачиваются ли обратно при удалении).
   - Зафиксировать точный список ключей `EXIT_*` для `WHITELIST_KEYS` в [tools/live_vps/config.py](../../../tools/live_vps/config.py#L24-L71).
   - Разбить перегруженную [Task 7.1](tasks.md#L42): [tools/podman_e2e/topology.py:67-86](../../../tools/podman_e2e/topology.py#L67-L86) сейчас поддерживает только 2 серверные ноды (`TARGET_OFFSET=10`, `NODE_OFFSET=11`), поэтому расширение харнесса до 3–4 серверов и оформление всех 5 артефактов `tests/cases/` стоит декомпозировать на 3–4 задачи.
   - Перед архивацией изменения удалить этот `REVIEW.md` из `openspec/changes/add-cascade-routing/`.

---

## 4. Приоритетный план доработки спеки

1. **Закрыть 4 экспериментальных вопроса до переписывания спеки:**
   - На живом GoWave v1.4.1 + Mihomo v1.19.34 снять: схему таблиц `gowave.db`, формат HY2 UUID / Mihomo YAML с `vlessRouteId`, ответ `GET /api/nodes/{uuid}` при отсутствии `geosite.dat`, пагинацию `GET /api/users`.
   - На `Xray 26.11.9` одним тестом проверить, заменяет ли явный `freedom.settings.finalRules` встроенный `defaultBlockPrivateRule` целиком (на адресах вроде `198.18.0.1`).
2. **Переписать блокирующие разделы [design.md](design.md) и [specs/cascade-routing/spec.md](specs/cascade-routing/spec.md):**
   - `user: ["<id>"]`, исключение `16384..20479`, выбор модели для правила `6a` (точные per-user `vlessRoute` vs диапазон `16384-20479`).
   - Чёткая граница/механизм синхронизации Web UI ↔ Xray `user: [...]`, политика для `DISABLED`/`EXPIRED`, возврат Entry к `DIRECT` + `vlessRoute: "<retired>" -> BLOCK` при 0 каскадов.
   - Исполнимый Step 7 для `panel-only` и пустых сквадов + непротиворечивая диагностика отсутствующих `.dat`.
   - Порядок шагов и откат для `cascade remove`/`cascade reapply`, уточнение отката первого `cascade add`.
3. **Доопределить жизненный цикл, бэкапы, CLI и CI:**
   - Схема `gowave.db`, структура реестра выведенных меток, политика докаскадных архивов и merge `state.json` в `gowave-backup.sh`.
   - Защита активных каскадов в повторных `install` и `node add`.
   - `--direct-exit`/`direct_exit`, разведение свежей и действующей установки, `require_root`, `main_menu()`, `cmd_status()`, `modules/draft.sh`, `domain-change` для `outbounds` и локальной ноды, `XRAY_SERVER_VERSION=latest`, `<!-- terminology-guard: allow -->`, `topology.py:61` и разбивка [Task 7.1](tasks.md#L42).

---

### Объём проверок (что выполнено и что не запускалось)
- **Выполнено:** чтение всех 14 файлов изменения, `openspec validate add-cascade-routing` (`rc=0`), `python3 -m unittest tests/test_terminology_guard.py tests/test_spec_statements.py` (15/16 passed; 1 существующий fail на `docs/BRIDGE_NODE_STUDY.md`), живые тесты `/home/dmitry/.local/bin/xray` (`Xray 26.11.9 676eaf6`: `run -test`, live VLESS + Hysteria2 с UUIDv4 и строковым паролем, ошибка отсутствия `geosite.dat`).
- **Не запускалось:** живой стенд GoWave Panel v1.4.1 + Mihomo v1.19.34, живой тест `freedom.settings.finalRules` против IANA special-purpose адресов, полный прогон `python3 tests/run_ci.py`, Podman E2E и Live VPS E2E.
