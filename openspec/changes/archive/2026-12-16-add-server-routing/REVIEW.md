# Ревью спецификации `openspec/changes/add-server-routing`

## Статус доработки от 2026-12-15

Исходное ревью ниже сохранено как снимок прежних артефактов; его номера строк и описание состава файлов больше не актуальны. Это не повторное независимое ревью.

- §1.1: дизайн и нормативная дельта `panel-node-integration` задают собственную доставку `.dat`, полный быстрый путь, проверку на целевой ноде и отказ геопресета с незакреплённым ядром. Категории проверены в обоих релизных архивах; доставка на живые ноды этим не доказана.
- §1.2: определены first-match-wins, права внутри разрешающих правил, отдельные domain/IP-условия, пустые списки и защита Exit. На обычной ноде географический DIRECT не объявляется новой точкой выхода; строгий allowlist и географические BLOCK-пресеты не входят в v1.
- §1.3: один каталог на ноду для всех каскадов, без `entry_bypass`. RU расширен десятью `domain:`-суффиксами по решению оператора; CN/IR не расширены. Каскадная дельта резервирует диапазон UUIDv4 16384..20479 и обнаруженные прямые метки; прямое правило проверяет исходную метку, а не её отсутствие.
- §1.4–1.5: описаны `AsIs`, `routeOnly: true`, post-DNS запреты локального DIRECT, границы удалённого DNS, точный `domain:ir`, нормализация и ограниченная грамматика без пользовательских regex.
- §2: добавлены семь связанных дельт: `panel-node-integration`, `protocol-profiles`, `lifecycle-management`, `setup-wizard`, `backup-recovery`, `subscription-routing`, `podman-e2e`. В дизайне зафиксированы CLI, `serverRouting`, recovery-операция, предупреждение о поддельном SNI и отсутствие новых геозависимостей при выключенной политике.
- §3: задачи разложены по модулям, проверкам и документации; определены test-only геоданные для изолированной приёмки и пять артефактов регистрации случаев. Хрупкая ссылка между активными change заменена ссылкой по имени capability. Русская нормативная проза сохранена по указанию оператора.
- §4: исходные v2rayNG JSON и категории архивов проверены. Эксперимент с ошибочной категорией через живую Панель **не выполнен**; отдельная задача 4.2 требует тестовый, не обслуживающий профиль и раздельное наблюдение API/ядра/трафика.

Открытые проверки реализации не закрываются правкой текста: совместная приёмка с каскадом, реальное применение/откат, комплект геоданных на ноде и сценарии Podman остаются незавершёнными задачами. Исходный вердикт ниже не заменён утверждением о доказанной работоспособности.

## Исходный вердикт: **не готова к реализации в коде**

Проверены все 5 файлов в [openspec/changes/add-server-routing/](.) ([proposal.md](proposal.md), [design.md](design.md), [specs/server-routing/spec.md](specs/server-routing/spec.md), [tasks.md](tasks.md), [.openspec.yaml](.openspec.yaml) — суммарно 114 строк), незакоммиченный стыковочный diff в [openspec/changes/add-cascade-routing/](../add-cascade-routing/), базовые спецификации в [openspec/specs/](../../specs/), [docs/GLOSSARY.md](../../../docs/GLOSSARY.md), [docs/BRIDGE_NODE_STUDY.md](../../../docs/BRIDGE_NODE_STUDY.md) и текущая кодовая база.

**Что проверено фактически:**
- `openspec validate add-server-routing --strict` — `rc=0`.
- `tests/test_terminology_guard.py` — 0 нарушений по всем 5 файлам `add-server-routing/` (в общем прогоне `tests/test_terminology_guard.py` + `tests/test_spec_statements.py` 15/16 passed; 1 предсуществующее падение в `docs/BRIDGE_NODE_STUDY.md:12, 325`).
- Живые тесты поведения маршрутизации на закреплённом бинарнике `Xray 26.11.9` (`676eaf6`).
- **Не запускались:** загрузка релизных архивов `Xray-linux-*.zip` v26.11.9 (локально `.dat` отсутствуют), живой стенд GoWave Panel v1.4.1, полный `python3 tests/run_ci.py`, Podman E2E и Live VPS E2E.

Сейчас артефакты описывают лишь концепцию. В спеке есть **5 критических технических и архитектурных блокеров**, прямые конфликты с текущей кодовой базой и соседней спекой `add-cascade-routing`, а также отсутствуют машинные контракты (CLI, схема `state.json`, точный порядок правил Xray, дельты базовых спецификаций, транзакционный откат и приёмка).

---

## Что заложено верно

- Чётко разведены слои: серверная маршрутизация Xray на ноде ≠ NGINX Stream SNI (`traffic-routing`) ≠ клиентские шаблоны подписки (`subscription-routing`).
- Явный opt-in оператором (без автоопределения страны по IP ноды); без политики поведение существующих нод не меняется.
- Отказ от переноса клиентских правил v2rayNG (LAN/DNS, блок всего UDP/443, прямой выход BitTorrent) и явный каталог пресетов вместо формулы `category-<cc>` (`CN` использует `geosite:cn`).
- Раздельные доменные и IP-правила (подтверждено на `Xray 26.11.9`: `domain + ip` в одном правиле работает по логике `AND`) и запрет fail-open.
- Принцип единого компилятора профиля на ноду вместо двух независимых генераторов.

---

## 1. Критические блокеры

### 1.1. Невыполнимый контракт проверки `.dat` на целевой ноде до записи профиля
Где: [design.md:23](design.md#L23), [specs/server-routing/spec.md:19-21](specs/server-routing/spec.md#L19-L21), [tasks.md:6](tasks.md#L6).

1. **`.dat` сейчас вообще не ставятся.** Обе копии `pinned_xray_deliver` — в [modules/xray_core.sh:101-108](../../../modules/xray_core.sh#L101-L108) и в [gowave-node-auto.sh:5567-5574](../../../gowave-node-auto.sh#L5567-L5574) — извлекают из `Xray-linux-*.zip` только `bundle.open("xray")`. При этом [proposal.md:20-22](proposal.md#L20-L22) заявляет `Modified Capabilities: Нет`, то есть изменение само не доставляет `geosite.dat`/`geoip.dat` (ни при установке, ни при backfill через `node reapply`, ни в `gowave-backup.sh`), молча полагаясь на нереализованный [add-cascade-routing](../add-cascade-routing/design.md#L123).
2. **Нет канала инспекции `.dat` на удалённой ноде после развёртывания ([spec.md:10](specs/server-routing/spec.md#L10)).** Временный SSH-ключ отзывается сразу после `node add` ([openspec/specs/setup-wizard/spec.md:38-48](../../specs/setup-wizard/spec.md#L38-L48)). У REST API Панели и mTLS `gowave-node` нет эндпоинта проверки `.dat` или запуска `rw-core run -test` на ноде. На сервере `panel-only` на хосте Панели вообще нет ни `rw-core`, ни `.dat`.
3. **Проверено на `Xray 26.11.9`:** без `XRAY_LOCATION_ASSET` ядро ищет `.dat` в каталоге бинарника (`/opt/gowave-node/geosite.dat`, `/opt/gowave-node/geoip.dat`) и при отсутствии файла или кода категории падает с `rc=23` (`failed to open geosite.dat` / `failed to check code <CODE> from geosite.dat`). Сам разбор имён категорий в protobuf `.dat` прост, но **без выбранного транспорта** (SSH-инспекция при настройке vs локальная проверка закреплённых `.dat` + подтверждение доставки через `node reapply` + проверка статуса ноды после применения) требование [spec.md:19-21](specs/server-routing/spec.md#L19-L21) для удалённых нод невыполнимо.
4. **Не описан режим `XRAY_SERVER_VERSION=latest`** ([openspec/specs/panel-node-integration/spec.md:201-228](../../specs/panel-node-integration/spec.md#L201-L228)), где `.dat` не закреплены пином.

---

### 1.2. Ошибочная модель порядка правил Xray, вырожденность пресетов на обычной ноде и дыра в контракте Exit-ноды
Где: [design.md:27](design.md#L27), [specs/server-routing/spec.md:10-14, 23-28](specs/server-routing/spec.md#L10-L14).

1. **Противоречие `first-match-wins` в Xray.** [design.md:27](design.md#L27) описывает порядок: *«служебные исключения и обязательные запреты, затем разрешения пользователя и входа, затем правила назначения»*. В Xray нет двухстадийной проверки с «проваливанием» дальше: первое совпавшее правило немедленно отправляет трафик в свой `outboundTag`, и правила назначения ниже не выполнятся никогда. В спеке нужна конкретная таблица `outbounds` и `routing.rules` (как в [add-cascade-routing/design.md:77-106](../add-cascade-routing/design.md#L77-L106)), учитывающая:
   - обязательные запреты SSRF и `bittorrent` первыми — это дополнительно закреплено тестами [tests/test_api_client.py:478-481](../../../tests/test_api_client.py#L478-L481) (`rules[0]["ip"]`) и [tests/test_services.py:188-196](../../../tests/test_services.py#L188-L196);
   - служебное правило `api`, которое GoWave Node добавляет в рантайме, и ограничение пользовательских `BLOCK`-правил клиентскими `inboundTag`, чтобы они не задели `api`;
   - в каскаде — `inboundTag` + `user` + `vlessRoute` **внутри самого правила локального `DIRECT`** (до правила магистрали);
   - запрет пустых массивов: живой тест `Xray 26.11.9` показал `rc=23` (`this rule has no effective fields`) для `domain: []`/`ip: []`/`inboundTag: []`, а `user: []` молча матчит всех пользователей.
2. **Вырожденность пресетов на обычной ноде.**
   - В [modules/api_client.py:629-638](../../../modules/api_client.py#L629-L638) у обычной ноды есть только `DIRECT` (`[0]`) и `BLOCK` (`[1]`), а пресеты `RU`/`CN`/`IR` описаны исключительно как список локального выхода `DIRECT` ([proposal.md:10](proposal.md#L10)).
   - При строгом `BLOCK > DIRECT` и маршруте по умолчанию `DIRECT` любое `DIRECT`-правило ниже всех `BLOCK`-правил на обычной ноде является **пустой операцией (no-op)** ([design.md:27](design.md#L27) само это признаёт: *«разрешение локального выхода само по себе избыточно»*), при этом [spec.md:12-14](specs/server-routing/spec.md#L12-L14) и [tasks.md:12, 14](tasks.md#L12) требуют отдельно доказать локальный выход vs штатный маршрут, не считая клиентское соединение доказательством.
   - Не определена матрица действий: можно ли задать `BLOCK` по геопресету (например, заблокировать `RU` на выходной ноде)? Поддерживается ли строгий allowlist (`default_action=BLOCK`)? Каков приоритет между `custom allow` и `custom block`?
3. **Неопределённость для магистрали на выходной ноде (Exit).**
   - Магистраль приходит на общий клиентский `vless-reality` inbound Exit-ноды под служебным пользователем `gw-cascade-trunk-<exit_uuid_8>` ([add-cascade-routing/design.md:56-61](../add-cascade-routing/design.md#L56-L61)).
   - [spec.md:10](specs/server-routing/spec.md#L10) требует *«не меняет служебные подключения»*, а [design.md:27](design.md#L27) — не классифицировать магистраль как клиентскую группу.
   - Не решена развилка: должна ли node-wide `BLOCK`-политика на Exit блокировать пользовательский трафик, пришедший по `gw-cascade-trunk-*`? Если исключить `gw-cascade-trunk-*` как «служебное подключение», каскадные пользователи **обойдут** запреты Exit-ноды. Если применять к `vless-reality` целиком, нужно явно уточнить, что «служебные подключения» — это только `api`/mTLS Панели, а не трафик внутри `Trunk`.

---

### 1.3. Прямой конфликт с `add-cascade-routing`
Где: [design.md:17-23, 35, 40](design.md#L17-L23) vs [add-cascade-routing/design.md:87-122, 181-183](../add-cascade-routing/design.md#L87-L122) и [add-cascade-routing/specs/cascade-routing/spec.md:91-101](../add-cascade-routing/specs/cascade-routing/spec.md#L91-L101).

1. **Два разных RU-пресета:**
   - `add-cascade-routing` (`ru-direct`): 10 упорядоченных TLD-регулярок (`.ru`, `.su`, `.рф`/`xn--p1ai`, `.рус`, `.онлайн`, `.орг`, `.сайт`, `.москва`, `.moscow`, `.дети`) + `geosite:category-ru`, **без `geoip:ru`**.
   - `add-server-routing` (`RU`): `geosite:category-ru` + `geoip:ru`, **без 10 TLD-регулярок** (произвольные `.ru`/`.su`/`.рф` домены вне `geosite:category-ru` не попадут в локальный выход).
2. **Конфликт области действия (per-node vs per-cascade):**
   - `add-cascade-routing` хранит `entry_bypass` отдельно на каждый каскад (`cascades[id].entry_bypass`), чтобы на одной входной ноде с двумя выходами один каскад мог иметь `ru-direct`, а другой — `off`.
   - `add-server-routing` хранит политику на уровне ноды. Ни в одном из двух изменений не описаны правила слияния и приоритета: что побеждает при `node=RU` и `cascade.entry_bypass=off`? Как объединяются `custom_domains`/`custom_ips` двух уровней?
3. **Зависимость от незакрытого блокера в `add-cascade-routing`:** в [add-cascade-routing/design.md:67, 70, 104](../add-cascade-routing/design.md#L67-L104) остаётся нерешённой проблема из `add-cascade-routing/REVIEW.md §1.1` (коллизия `vlessRouteId` в `1..65535` с байтами 6–7 RFC 4122 UUIDv4 `16384..20479` и правило `6a` «отсутствие метки» для VLESS/HY2), на которую завязана совместная компиляция профилей.

---

### 1.4. Ловушка `IPIfNonMatch` (обход IP-запретов доменным правилом) и конфликт с `sniffing.routeOnly: false`
Где: [design.md:27, 31](design.md#L27), [specs/server-routing/spec.md:24](specs/server-routing/spec.md#L24).

- Сейчас [modules/api_client.py:601-638](../../../modules/api_client.py#L601-L638) компилирует обычные ноды с `"domainStrategy": "IPIfNonMatch"` и `DIRECT` без `settings.finalRules`.
- Все 6 шаблонов `assets/xray/*.json` (например, [vless-reality.json:39](../../../assets/xray/vless-reality.json#L39)) задают `"routeOnly": false`, т.е. Xray **подменяет** адрес назначения данными сниффинга, прямо нарушая [design.md:31](design.md#L31).
- **Живой эксперимент на `Xray 26.11.9`** с правилами `Rule 1: ip ["127.0.0.0/8"] -> BLOCK_OUT`, `Rule 2: domain ["full:localhost"] -> DIRECT_OUT` при запросе к `localhost:80`:
  ```text
  AsIs          -> [in1 -> DIRECT_OUT]
  IPIfNonMatch  -> [in1 -> DIRECT_OUT]
  IPOnDemand    -> [in1 -> BLOCK_OUT]
  ```
  Даже под текущим `IPIfNonMatch` стоящее **выше** правило `ip -> BLOCK` **полностью обходится** любым стоящим ниже доменным правилом (`domain -> DIRECT`) или правилом магистрали (`inboundTag + user + vlessRoute -> cascade-trunk-*`), потому что на 1-м проходе DNS не резолвится, а совпадение по домену завершает маршрутизацию до 2-го прохода! Это нарушает ключевой инвариант `BLOCK > DIRECT` ([design.md:27](design.md#L27), [spec.md:24](specs/server-routing/spec.md#L24)).
- **Рабочий паттерн (подтверждено на `Xray 26.11.9`):** `freedom.settings.finalRules` принимает и публичные CIDR, и `geoip:*` (`rc=0` при существующей категории, `rc=23` при отсутствующей). Под `AsIs` (без массового DNS-резолва при маршрутизации) можно дублировать IP/CIDR/`geoip:*`-запреты в `DIRECT.settings.finalRules` для пост-DNS блокировки доменов на локальном выходе, при этом явно зафиксировав:
  - под `AsIs` разрешающие `geoip:ru`/`cn`/`ir` работают только на literal-IP запросах;
  - на входной ноде для трафика, уходящего в `Trunk` (у outbound `vless` нет `finalRules`, DNS резолвится на Exit), пост-DNS блокировка IP сработает только если запреты заданы на Exit;
  - при включении политики на обычной ноде явно переключать `domainStrategy` и `sniffing.routeOnly: true`.

---

### 1.5. Синтаксическая ловушка `суффикс ir` и отсутствие валидации пользовательских правил
Где: [design.md:21](design.md#L21), [tasks.md:5-6](tasks.md#L5-L6).

- **Проверено на `Xray 26.11.9`:**
  ```text
  TOKEN ir         host=air.example.test  -> [in1 -> DIRECT_OUT]  # матчит ПОДСТРОКУ!
  TOKEN domain:ir  host=air.example.test  -> [in1 >> DEFAULT_OUT] # матчит СУФФИКС!
  TOKEN domain:ir  host=foo.ir            -> [in1 -> DIRECT_OUT]
  ```
  В [design.md:21](design.md#L21) не указан точный Xray-токен `"domain:ir"`, а в [tasks.md:6](tasks.md#L6) он вообще забыт.
- Полностью отсутствует грамматика и валидация пользовательских правил: допустимые префиксы (`domain:`, `full:`, `regexp:`, запрет голых подстрок без префикса), допустимость произвольных `geosite:*`/`geoip:*`, нормализация регистра, завершающей точки и IDN/punycode (`.рф` → `xn--p1ai`), проверка IPv4/IPv6 CIDR и компилируемости regex до записи профиля.

---

## 2. Отсутствующие машинные и операторские контракты

1. **CLI, права доступа, меню и Мастер настройки:**
   - Нет ни одного имени подкоманды и флага (`gowave-auto.sh routing ...`? `node routing ...`? флаги в `install`/`node add`?), кодов выхода (`0`/`1`/`2`), контракта `--yes`/`--json`, вывода в `status`, пункта в `main_menu()` ([gowave-auto.sh:3135-3187](../../../gowave-auto.sh#L3135-L3187)) и `Usage:`.
   - Не указаны `require_root` до `acquire_lock` ([openspec/specs/lifecycle-management/spec.md:545-578](../../specs/lifecycle-management/spec.md#L545-L578)) для мутирующих команд и read-only доступ без root.
   - Не описана интеграция в [modules/wizard.sh](../../../modules/wizard.sh), [modules/draft.sh](../../../modules/draft.sh) и [modules/deployment_state.py](../../../modules/deployment_state.py): место вопроса в каноническом порядке, сохранение совместимости `plan_digest()` старых черновиков (`schemaVersion: 2`) и чёткое разведение в UI с уже существующим клиентским `routing_preset` (`none`/`full-tunnel`/`split-ru` в [modules/wizard.sh:658-695](../../../modules/wizard.sh#L658-L695)).

2. **Схема `state.json` и риск затирания при повторном `install`:**
   - Не назван файл `state.json`, структура JSON и учёт асимметрии локальной ноды (`profileUuid` локальной ноды хранится в корне, а не в `nodes[0]`).
   - В [gowave-auto.sh:1254-1295](../../../gowave-auto.sh#L1254-L1295) повторный AIO `install` жёстко перезаписывает `state["nodes"] = [local_node_entry]` (L1294), в отличие от `record_node_in_state` ([modules/api_client.py:2456-2474](../../../modules/api_client.py#L2456-L2474)). Если хранить политику внутри `nodes[i]`, повторный `install` её сотрёт; нужна либо отдельная аддитивная секция `serverRouting` на верхнем уровне `state.json`, либо явный merge в `install`.

3. **Взаимодействие с существующими операциями жизненного цикла:**
   - `gowave-auto.sh install` ([L1207-1214](../../../gowave-auto.sh#L1207-L1214)) и `gowave-auto.sh node add` ([L2029-2039](../../../gowave-auto.sh#L2029-L2039)) перекомпилируют профиль через `compile_config_profile` — при повторном запуске они затрут серверную политику, если не подхватывать её из `state.json`.
   - `rename_profile_domains` (`domain-change`) и `reapply_node_identity` `routing`/`outbounds` не перезаписывают, но `node reapply` ([gowave-auto.sh:2280-2360](../../../gowave-auto.sh#L2280-L2360)) сейчас **отвергает локальную ноду** (L2318-2320) и не доставляет `.dat`.
   - В [assets/backup/gowave-backup.sh:58-60](../../../assets/backup/gowave-backup.sh#L58-L60) `NODE_ALLOWLIST_PATTERNS` содержит только `opt/gowave-node/.env`: после `restore` ноды без `.dat` активная серверная политика сломает запуск Xray.

4. **Транзакционность, журнал восстановления и асинхронный рестарт Xray:**
   - Не добавлена операция в `VALID_OPS` / `OP_ALLOWED_STATES` ([modules/recovery.py:18-31](../../../modules/recovery.py#L18-L31)) для восстановления после обрыва между `PATCH /api/config-profiles/{uuid}` и записью `state.json`.
   - Не описан способ «сверки применённого состояния после записи» ([design.md:36](design.md#L36)): Панель сохраняет профиль **до асинхронного** рестарта `rw-core` ([docs/BRIDGE_NODE_STUDY.md:315](../../../docs/BRIDGE_NODE_STUDY.md#L315)), поэтому чтение `/computed-config` не доказывает, что `rw-core` на ноде реально запустился и загрузил `.dat`.

5. **Отсутствуют обязательные дельты (`Modified Capabilities`):**
   - [proposal.md:20-22](proposal.md#L20-L22) ошибочно пишет `Нет`. Требуются дельты в: `protocol-profiles`, `lifecycle-management`, `setup-wizard`, `backup-recovery`, `podman-e2e` (включая вопрос, как тестировать `geosite:*`/`geoip:*` в изолированной Podman-сети без интернета и регистрацию во всех 5 артефактах `tests/cases/`) и `subscription-routing`.

6. **Незафиксированные риски безопасности и RAM:**
   - Подмена SNI при `sniffing.routeOnly: true` (клиент посылает поддельный SNI из пресета на произвольный публичный IP и выходит с входной ноды в обход магистрали — в [add-cascade-routing/design.md:177](../add-cascade-routing/design.md#L177) этот риск есть, здесь пропущен).
   - Потребление RAM: нужно явно зафиксировать, что при выключенной политике профиль не ссылается на `geosite:`/`geoip:`, чтобы `rw-core` не загружал `.dat` в память на слабых VPS.

---

## 3. Замечания к структуре OpenSpec, `tasks.md` и стыку с `add-cascade-routing`

1. **Пропущенные сценарии в [specs/server-routing/spec.md](specs/server-routing/spec.md):** всего 3 требования и 4 сценария — нет сценариев для каталога пресетов (`RU`/`CN`/`IR` вообще не упомянуты в `spec.md`), выключения политики, приоритета `custom block` над пресетом и `custom allow` (включая IP-запрет против доменного разрешения), раздельных `domain`/`ip` правил, отката при сбое, неинтерактивного режима без TTY, сохранности политики при повторном `install`/`node add` и поведения на Exit-ноде с магистралью.
2. **Язык спецификаций:** все 15 базовых спецификаций в [openspec/specs/](../../specs/) на английском (хотя `add-cascade-routing` уже частично смешал языки). Для чистого слияния дельты в `openspec/specs/` стоит привести `specs/server-routing/spec.md` к английскому (как минимум в нормативной части).
3. **Порядок внедрения не зафиксирован:** если `add-server-routing` внедряется **до** `add-cascade-routing`, оно обязано само нести доставку `.dat` и не ссылаться на ещё отсутствующие в [docs/GLOSSARY.md](../../../docs/GLOSSARY.md) термины `Cascades` / `Trunk` ([spec.md:9, 26](specs/server-routing/spec.md#L9)); если **после** — зависимость нужно явно указать в `proposal.md` и `design.md`.
4. **Хрупкая ссылка в незакоммиченном diff:** относительная ссылка `../add-server-routing/proposal.md` в [add-cascade-routing/design.md:183](../add-cascade-routing/design.md#L183) сломается, как только любое из двух изменений уйдёт в `openspec/changes/archive/`.
5. **Недекомпозированный [tasks.md](tasks.md):** 7 общих пунктов без привязки к модулям, unit-тестам и 5 артефактам `tests/cases/`, плюс в п. `1.2` пропущен `"domain:ir"`.
6. **Термин «маршрут записи» ([design.md:27, 31](design.md#L27)):** стоит заменить на точный термин (маршрут по умолчанию соответствующей записи Host / `vlessRoute`: `DIRECT` для прямой записи, `cascade-trunk-<id>` для каскадной).

---

## 4. Открытые вопросы, которые нужно закрыть до обновления спеки

1. **Продуктовые решения:**
   - Что именно делает `server-routing` на обычной (некаскадной) ноде: только `custom block`, `preset block` (запрет гео-категории), или ещё и allowlist-режим (`default=BLOCK`)?
   - Как соотносится per-node `server-routing` с per-cascade `entry_bypass` (какой приоритет при `node=RU` + `cascade.entry_bypass=off`, и единый ли состав RU-пресета с 10 TLD-регулярками + `geoip:ru`)?
   - Применяются ли `BLOCK`-правила на Exit-ноде к трафику, пришедшему через `gw-cascade-trunk-*`?
   - Допустим ли SSH при пост-развёртывающей настройке маршрутизации для проверки `.dat` на удалённой ноде, или проверка опирается на локальную копию закреплённых `.dat` + `node reapply`?
   - Каков порядок реализации относительно `add-cascade-routing`?
2. **Технические проверки, которые стоит сделать перед финализацией спеки:**
   - Снять фактический список категорий из закреплённых архивов `Xray-linux-64.zip` / `Xray-linux-arm64-v8a.zip` `v26.11.9` (`geosite:category-ru`, `geoip:ru`, `geosite:cn`, `geoip:cn`, `geosite:category-ir`, `geoip:ir`).
   - Сверить точный сырой JSON v2rayNG на ревизии `acffdd5` (`domain:ir` vs `regexp:.*\.ir$` и возможные исключения).
   - Проверить на живом GoWave Panel v1.4.1, как API реагирует на битую категорию в `PATCH /api/config-profiles/{uuid}` (синхронный отказ или асинхронная ошибка в `GET /api/nodes/{uuid}`).
