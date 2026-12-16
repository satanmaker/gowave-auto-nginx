# Design

## Context

See [proposal.md](proposal.md) for motivation and capability scope, and `docs/BRIDGE_NODE_STUDY.md` for live empirical validation on GoWave v1.4.1 and Xray v26.11.9.

Today, every managed node is provisioned independently by `modules/api_client.py` (`compile_config_profile`, `provision_config_profile`, `provision_internal_squad`, `provision_hosts`, `provision_user`):
- `compile_config_profile` always places `DIRECT` as outbound `[0]` and `BLOCK` as `[1]`, uses `routing.domainStrategy: "IPIfNonMatch"`, and `assets/xray/*.json` templates set `sniffing.routeOnly: false`.
- `pinned_xray_deliver` exists in TWO copies (`modules/xray_core.sh` and inline in `gowave-node-auto.sh`), extracts only `rw-core`, and `modules/node.sh` skips `install_pinned_xray_core` when `local_node_is_serving` returns `0`.
- `host_ownership()`, `provision_hosts`, `provision_internal_squad`, `verify_node_associations()`, and `modules/resume_reconcile.py` key Hosts without `vlessRouteId` and expect every inbound to have a Host.
- In Xray 26.11.9 (`676eaf6`), **both `Trojan` (`no Flow`) and `gRPC` transport are explicitly deprecated** and emit startup warnings recommending migration to VLESS Flow and XHTTP. Excluding `TROJAN-GRPC` from Cascade eliminates extra loopback ports (`10004+`), dual-`location` NGINX edits, `node-install-ownership.json` mutation/locking, UFW rule changes, and Entry SSH access from Cascade orchestration altogether.

```text
  Priority 3-Server / M x N Fan-Out            Fallback 2-Server Placement
  +-----------------------------+              +-------------------------+
  | Panel Server (Panel-only    |              | Panel + Local Exit Node |
  | outside restricted net)     |              | (outside restricted net)|
  +-------------+---------------+              +------------+------------+
        mTLS    |     mTLS    mTLS                 mTLS     |    ^
        +-------+-------+--------+                          |    | Trunk
        v               v        v                          v    | (VLESS+REALITY
  +-----------+   +--------+  +--------+       +---------+  |    |  vision-udp443
  | Remote    |-->| Remote |  | Remote |       | Remote  |--+----+  -> exit_dial_address)
  | Entry     |-->| Exit 1 |  | Exit 2 |       | Entry   |
  +-----+-----+   +---+----+  +---+----+       +----+----+
        ^             |           |                 ^
        | Clients     v           v                 | Clients
     [Users]       Internet   Internet           [Users]
  (via vlessRouteId: NL vs DE)
```

## Goals / Non-Goals

**Goals:**
- Automate two-hop Cascade provisioning (`gowave-auto.sh cascade ...` and Setup Wizard) using **100% Panel REST API + live probes** (zero SSH, NGINX, or firewall changes).
- Support an `M × N` bipartite graph (`Entry ∩ Exit = ∅`, 1..N Cascades per Entry, 1..M Entries per Exit, unique `(entry_node, exit_node)` pairs) with Entry and Exit ref-counting on `cascade remove`.
- Multiplex all 5 non-deprecated transports (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`) per Cascade cleanly via `Host.vlessRouteId` (`1..65535`).
- Guarantee fail-closed Entry routing (`BLOCK` at `[0]`, `domainStrategy: "AsIs"`, `freedom.settings.finalRules`, per-Cascade scoped separated bypass rules, запрет неразрешённых маршрутов без отключения существующего прямого Trojan-gRPC).
- Keep lifecycle operations (`node remove`/`rollback` refusal, `node reapply` `.dat` sync, `cascade reapply`, `domain-change`, `channel`/binary updates, Format v1 `backup/restore`) consistent with `state.json`.

**Non-Goals:**
- `TROJAN-GRPC` over Cascade (`Trojan` and `gRPC` are deprecated in Xray 26.11.9; existing direct/direct-exit `TROJAN-GRPC` remains untouched for backward compatibility).
- Multi-hop chains (3+ traffic nodes), automatic failover/load-balancing across Exits (`observatory`/`burstObservatory`), or XHTTP trunks.
- Upstream GoWave / Xray binary edits, separate Xray watchdogs, or unpinned third-party geodata downloads.

## Decisions

### 1. Bipartite `M × N` Graph Invariants & Placement Constraints
- **Strict bipartiteness (`Entry ∩ Exit = ∅`)**: No node may serve as both Entry and Exit, preventing chains and cycles.
- **Cardinality (`M × N`)**: One Entry node may host **1..N Cascades** to distinct Exit nodes (e.g., `RU → NL` with `vlessRouteId=1002`, `RU → DE` with `vlessRouteId=1003`, up to practical `uint16` / subscription bounds), and one Exit node may serve **1..M Entry nodes**. Duplicate `(entry_node.uuid, exit_node.uuid)` pairs are rejected before mutation. Each Cascade maps deterministically to its explicit Exit without `observatory` automatic failover.
- **Размещение входа**: входной может быть любая подходящая зарегистрированная нода, локальная или удалённая. Предпочтительны три отдельных сервера: Панель, вход и выход. Допустимы обе двухсерверные схемы: Панель + локальный вход → удалённый выход; удалённый вход → Панель + локальный выход.
- **Предупреждение при локальном входе**: мастер показывает риск при выборе ноды, а `cascade add` — до изменений, в том числе с `--yes`, без отдельного подтверждения. Нагрузка, атака или отказ общего сервера могут одновременно затронуть клиентские подключения и управление. Для рабочей установки рекомендуется вынести входную ноду отдельно от Панели. Предупреждение не меняет код возврата и не блокирует корректную схему.
- **Exit dial target (`trunk.exit_dial_address`)**: Persists Exit's public REALITY domain or non-loopback public IP — never `127.0.0.1` (fixing 2-server local-Exit placement where `nodes[].address == "127.0.0.1"`).

### 2. Shared Trunk & Ref-Counted Exit Service Identity
- **Choice**: Reuse Exit's dynamically resolved standard REALITY inbound (looked up via `list_profile_inbounds(exit_profile_uuid)` and matched by port `8443` / protocol `vless` / security `reality` — never hardcoded `vless-reality-<name>`, preserving `GoWave Node <name> Profile` tags).
- **Trunk outbound on Entry**: `protocol: "vless"`, `security: "reality"`, `flow: "xtls-rprx-vision-udp443"`, `fingerprint: "firefox"` dialing `trunk.exit_dial_address:443`.
- **Service identity (`provision_trunk_service_user`)**:
  - Dedicated service squad: `GoWave Cascade Trunk Squad (<exit_name>)` containing ONLY Exit's REALITY inbound UUID.
  - Dedicated service user: `gw-cascade-trunk-<exit_uuid_8>` (`expireAt: "2099-01-01T00:00:00.000Z"`, unlimited, `status: "ACTIVE"`), assigned strictly to the service squad.
  - Collision guard: Refuses adoption if an existing user holds that username without recorded Cascade ownership or holds non-service squads, inactive status, or non-2099 expiry. Returns `{uuid, username, vlessUuid, shortUuid}`; fetches `vlessUuid` at compile time without writing it to `state.json`.
  - **Exit ref-counting**: `cascade remove` deletes the Exit service user and service squad ONLY when zero remaining active Cascades in `state.json` reference `exit_node.uuid`.

### 3. Five-Transport `Host.vlessRouteId` Multiplexing (No Cascade Trojan-gRPC)
- **Why exclude `TROJAN-GRPC` from Cascade**: In Xray 26.11.9 both `Trojan` and `gRPC` are deprecated (`V2Ray/Xray` upstream recommends migrating to `VLESS Flow` and `XHTTP`), and Trojan cannot carry `vlessRouteId`. All other 5 client transports on a node (`VLESS-REALITY`, optional `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`) natively support `Host.vlessRouteId`, letting one Entry node scale cleanly to `1..N` Cascades with zero additional Xray inbounds, zero loopback ports, and zero NGINX or UFW edits.
- **`vlessRouteId` encoding & validation**:
  - Integer `uint16` strictly in **`1..65535`** (`0` rejected because Xray treats `0` as absent marker; `> 65535` overflows 2-byte UUID marker). Allocator guarantees uniqueness per Entry node across active Cascades, direct-entry route (if any), and existing Panel Hosts.
  - In Xray routing rules, `vlessRoute` MUST be serialized as a string **`"<route_id>"`** (e.g., `"1002"`), NEVER a JSON array `[1002]` (verified on Xray 26.11.9: array yields `rc=23 cannot unmarshal array into Go value of type uint32`).
- Разрешения вычисляются по членству в группах Панели, а правила Xray проверяют **`inboundTag` + `user` + `vlessRoute`**. В `user` числовые ID сериализуются как десятичные строки, например `user: ["42"]`. При отсутствии разрешённых пользователей правило не генерируется: ни пустой массив, ни отсутствие поля `user` не выражают запрет. Удалённая метка сохраняется в реестре и не переиспользуется для другого выхода.
- Прямые подключения сохраняют прежние данные доступа и Host. Для VLESS/HY2 прямое правило проверяет пользователя и точную исходную метку UUID его прямой записи, а не отсутствие метки: байты 6–7 UUIDv4 дают 16384..20479. Для Trojan проверяются пользователь и прежний тег входа. Аллокатор исключает весь диапазон 16384..20479 для новых каскадных меток, а также все фактически обнаруженные исходные метки прямых данных доступа, активные и выведенные каскадные метки. Коллизия уже существующей записи вызывает отказ до изменений без смены прежних данных доступа. Прямой допуск не открывается всем пользователям каскадной группы.
- **Точное сопоставление тегов (`==`)**: при выборе входа по тегу сравнивать его целиком. `provision_internal_squad` получает уже определённые UUID входов и не сопоставляет теги.

### 4. Fail-Closed Entry Xray Config (`1..N` Cascades), `AsIs`, and `freedom.finalRules`
Compiled Entry node Config Profile for `1..N` active Cascades on one Entry:

```text
  Entry Node Outbounds:
    [0] "BLOCK"                    (blackhole — fail-closed default)
    [1..N] "cascade-trunk-<id>"    (one per Cascade on Entry: VLESS+REALITY+vision-udp443 -> exit_dial_address:443)
    [N+1] "DIRECT"                 (freedom with settings.finalRules blocking private/SSRF CIDRs)
    [N+2] "api"                    (injected/preserved by GoWave Node)

  Entry Node Routing (domainStrategy: "AsIs", evaluated top to bottom):
    1. Node API management rule                                       --> api
    2. Private / loopback / link-local / CGNAT / metadata IPs         --> BLOCK
    3. protocol: ["bittorrent"]                                       --> BLOCK
    3b. Клиентские inboundTag + реклама, blockDomains и отдельно blockIps --> BLOCK
    4. Общая политика входной ноды, для каждого разрешённого маршрута:
       (4a) [если общий список доменных исключений непуст]:
            inboundTag: [<Entry 4x VLESS + HY2 tags>]
            user: ["<разрешённый числовой ID>", ...]
            vlessRoute: "<cascade_route_id>"
            domain: [<домены общего пресета и direct_domains ноды>]    --> DIRECT
       (4b) [если общий список IP-исключений непуст]:
            inboundTag: [<Entry 4x VLESS + HY2 tags>]
            user: ["<разрешённый числовой ID>", ...]
            vlessRoute: "<cascade_route_id>"
            ip: [<IP общего пресета и direct_ips ноды>]                --> DIRECT
    5. For each active Cascade <id> on this Entry:
       (5a) inboundTag: [<Entry 4x VLESS + HY2 tags>]
            user: ["<разрешённый числовой ID>", ...]
            vlessRoute: "<cascade_route_id>"                          --> cascade-trunk-<id>
    6. Для пользователей с разрешением на прямой маршрут:
       (6a) вход VLESS/HY2 + user + точная исходная метка UUID      --> DIRECT
       (6b) существующий прямой Trojan inboundTag + user             --> DIRECT
    7. (Implicit fallthrough to outbound [0])                         --> BLOCK
```

- **Why `domainStrategy: "AsIs"` + `DIRECT.settings.finalRules`**: Avoids Entry DNS lookups/poisoning on unknown domains while `freedom.settings.finalRules: [{"action": "block", "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"]}]` blocks private targets post-resolution (replacing removed `ipsBlocked` in Xray 26.11.9). Замерено на закреплённом ядре: явные `finalRules` **дополняют** встроенный запрет приватных адресов, а не заменяют его — запрос к `127.0.0.1` остаётся заблокированным и тогда, когда в списке правил только чужой диапазон. Сокращать перечень из-за этого не нужно и ослаблением защиты он не является.
- В DIRECT.finalRules к девяти обязательным CIDR добавляются blockIps общей политики; добавление каскада не снимает собственные запреты. Прямые правила VLESS/HY2 строятся по каждой паре (user, original_vlessRoute), а не одним списком пользователей с общей меткой.
- **Scoped separated Rule 4**: Проверка разрешённого `user` вместе с `vlessRoute: "<cascade_route_id>"` блокирует неизвестные и чужие действующие метки даже при совпадении назначения с обходом; separating `domain` (4a) and `ip` (4b) respects Xray's `AND` semantics within one rule.
- **Единый географический каталог**: RU использует десять `domain:`-суффиксов из каталога `server-routing`, затем `geosite:category-ru` и отдельное IP-условие `geoip:ru`. Регулярки и отдельный каскадный пресет не создаются; CN/IR не получают новых суффиксов.
- **Геоданные и стандартные запреты**: каскад использует проверенный активный выпуск Loyalsoldier из `server-routing` и стандартное правило `geosite:category-ads-all` до DIRECT и магистралей. Каскадные команды не загружают `.dat`, не понижают выпуск и сохраняют `geodata.cron`. Они согласуются с локальной блокировкой обновления и восстановлением ноды из `server-routing`; своего таймера каскад не получает. Действующую ноду без готового стандартного профиля сначала обслуживают через `node reapply`.

### 5. Internal Squads, Host Ownership, Entry Ref-Counting, and Labels
- **Матрица допуска и выдачи**:

| Группа | Входы Панели | Разрешённые маршруты | Host в подписке |
| --- | --- | --- | --- |
| Действующая прямая | Прежние | Прежние прямые, без новых каскадов | Прежние |
| `cascade-only` | VLESS/HY2 входной ноды | Только метка этой связи | Только её каскадные |
| `cascade+direct-exit` | Те же плюс прямые входы выбранной выходной ноды | Эта связь и прямой выход | Каскад и прямой выход |
| `custom` | Те же VLESS/HY2 плюс входы явно выбранных прямых наборов | Эта связь и выбранные прямые пути | Каскад и выбранные прямые наборы |

- Один пользователь может состоять в нескольких группах: допуски объединяются, общие прямые Host выдаются один раз. На свежей установке дефолтный пользователь получает выбранную группу без избыточной `Default MVP Squad`; при добавлении к действующей установке прежние членства и прямые Host не меняются без явного решения. Служебная группа магистрали отделена от клиентских.
- Изменения членств, создание и удаление пользователей требуют пересборки правил по актуальным числовым ID. Замерено на закреплённом ядре: отсутствие поля `user` и `user: []` не ограничивают выбор, поэтому правило без непустого списка строковых ID не генерируется; при полном отсутствии правил срабатывает первое исходящее `BLOCK`. Замерено на живой Панели v1.4.1: снятие группы убирает запись из подписки, но не меняет правила и не убирает пользователя из входа, поэтому каскадный путь по сохранённой записи остаётся открытым до пересборки профиля. Отсюда порядок: установщик пересобирает профиль входной ноды после каждого изменения состава групп, которое выполняет сам, а изменение через Web UI требует явного `cascade reapply`; до пересборки право считается не отозванным. Отзыв, выполненный одной правкой членства, поддержанным не объявляется.
- **Ownership & reconciliation**: `host_ownership(record)` extends from 3-tuple to 4-tuple `(profile_uuid, inbound_uuid, node_ids, vless_route_id)` (normalized `int` or `None`). `_owned_host()`, `verify_node_associations()`, and `modules/resume_reconcile.py` (`L386-L418`) read `state.json` Cascade expectations so `1..N` `vlessRouteId` Hosts per inbound согласуются без изменения идентичности действующих прямых Host.
- **Unified labels (`subscription-labels`)**:
  - Arrow: `→`. Compact format when both nodes have distinct confirmed `countryCode` and `(ENTRY_CC, EXIT_CC)` is unique across all active Cascades: `<entry_flag> <ENTRY_CC> → <exit_flag> <EXIT_CC> <TOKEN>` using canonical tokens (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`).
  - Deterministic disambiguation whenever either `countryCode` is unconfirmed, `ENTRY_CC == EXIT_CC`, or multiple active Cascades share `(ENTRY_CC, EXIT_CC)` (e.g., `RU → NL-1` and `RU → NL-2`): `<entry_part> → <exit_part> <TOKEN>`, where `<side_part>` is `<flag> <node_name>` if confirmed else `<node_name>`.

### 6. Pure-API CLI, Step 6 Readback, Persistent `state.json`, and Modules
- **CLI (`gowave-auto.sh cascade`, zero SSH)**:
  - `cascade add --entry <name|uuid> --exit <name|uuid> [--id <id>] [--composition cascade-only|cascade+direct-exit|custom] [--direct-entry] [--direct-exit] [--squad <name|uuid>] [--yes]`
  - `cascade remove <id> [--yes]`
  - `cascade reapply [id] [--yes]` (reapplies one Cascade or all active Cascades)
  - `cascade status [id] [--json]` (read-only, no mutation lock)
  - Exit codes: `0` success, `1` runtime/validation failure, `2` usage/argument error.
- **Setup Wizard & non-terminal mode**: `modules/wizard.sh` allows adding 1..N optional Cascades after nodes in `-t 0` interactive mode (`! -t 0` keeps defaults without blocking), without keeping temporary SSH keys past `node add`.
- **Persistent `state.json` (`schemaVersion: 2`)**: Additive top-level `"cascades": { "<id>": { ... } }` и отдельный реестр занятых и выведенных из обращения меток `"cascadeRetiredRoutes": { "<entry_node_uuid>": [<route_id>, ...] }`, который сохраняется и после удаления последней связи. Each Cascade stores `id`, `entry_node`, `exit_node`, `composition`, `direct_entry`, `direct_exit`, `vless_route_id`, `trunk` (`service_user_uuid`, `service_user_name`, `service_squad_uuid`, `exit_dial_address`, `exit_reality_inbound_tag`, `exit_reality_inbound_uuid`, `exit_reality_sni`, `exit_reality_public_key`, `exit_reality_short_id` — NEVER `vlessUuid` or private keys), `client_squad_uuid`, `managed_host_uuids`, и ссылки на управляемые разрешения прямых Host (`direct_host_refs`).
- **`modules/deployment_state.py` & `modules/recovery.py`**:
  - `deployment_state.py`: extends `PLAN_FIELDS`/`plan_digest()` and checkpoints with secret-free Cascade list fields.
  - `recovery.py`: adds `cascade_add`, `cascade_remove`, `cascade_reapply` (`VALID_OPS`, `OP_ALLOWED_STATES`, `record_rollback_sides`) for multi-side API + `state.json` rollback.
- **Transactional choreography (`cascade add`)**:
  1. Acquire global `flock`, validate `M × N` bipartite graph, unique `(entry, exit)`, unique `vlessRouteId` in `1..65535`, and Exit independent egress.
  2. Snapshot before-images (Panel profiles, squads, Hosts, `state.json`) to recovery journal.
  3. Provision/verify Exit Trunk service squad & ref-counted `gw-cascade-trunk-<exit_uuid_8>`.
  4. Compile & push Entry Config Profile (all `1..N` active Cascades, `BLOCK` `[0]`, `AsIs`, `finalRules`, `routeOnly: true`, exact tags) and sync client squad.
  5. **Step 6 pure-API convergence verification**: Poll Panel REST API (`/api/config-profiles/{uuid}/computed-config`, `/api/nodes/{entry_uuid}`, `/api/nodes/{exit_uuid}`, `/api/users/{service_user_uuid}`).
  6. **Step 7 live data-plane & fail-closed probes**: Probe the newly added Cascade path through live Entry → Exit Trunk AND probe tampered `vlessRoute` (`BLOCK`) before exposing Hosts; if the shared geographic policy fails on a legacy Entry missing `.dat` assets, roll back and prompt `gowave-auto.sh node reapply <entry>`.
  7. Опубликовать только разрешённые Host каскада и обновить выдачу выбранных прямых Host без смены их идентичности и прежних прав; записать `state.json` атомарно. При откате отменить только собственные изменения, а уже опубликованные метки не использовать повторно.

- **Совместимость архивной БД**: критерий — не номер версии, а наличие обязательных таблиц и колонок, от которых зависит каскад: `users`, `internal_squads`, `internal_squad_members`, `hosts` (включая маршрутную метку), `hosts_to_nodes`, `nodes`, `config_profiles`, `config_profile_inbounds`, `config_profile_inbounds_to_nodes`. Замерено на действующей v1.4.1: 41 таблица, `user_version = 0`, поэтому версия схемы не пригодна как признак. Архив отклоняется до остановки служб, если обязательная таблица или её ключевые колонки отсутствуют либо противоречат графу каскадов.
- **Повторные `install` и `node add`**: под общей блокировкой определить затронутые профили, ключи и права Host до любых изменений. Если стандартное провизионирование затронет действующие каскады или защиту выведенных меток, отказать и показать поддерживаемую команду обслуживания. Независимую новую ноду разрешено добавить без перезаписи чужих прав.
- **`node remove` & `node rollback`**: Both aliases resolve the node in `state.json` by `<ip>`, `<node-domain>`, or `<reality-domain>` (failing closed if `state.json` is unreadable) and refuse with dependent Cascade IDs + `cascade remove <id>`.
- **`node reapply`, `cascade reapply`, `domain-change`, `channel`/in-panel updates**:
  - `node reapply <node>`: updates/verifies pinned `geosite.dat`/`geoip.dat` over SSH while keeping existing REALITY keys and Panel Cascade profiles untouched.
  - `domain-change`: при смене домена REALITY локальной выходной ноды транзакция `domain_change_identity` обновляет публичный адрес магистрали и её REALITY SNI в профилях всех `1..M` зависимых входных нод и в состоянии. Клиентские Host входных нод и ключи REALITY не меняются. При сбое локальная конфигурация и зависимые профили откатываются вместе.
  - `channel` (`switch_channel`) and in-panel binary updates (`gowave-update.service`) preserve `state.json` Cascade bindings without overwriting profiles.
- **Format v1 `backup/restore` (`assets/backup/gowave-backup.sh`)**:
  - `node` scope: optionally includes `opt/gowave-node/geosite.dat` and `opt/gowave-node/geoip.dat` in `NODE_ALLOWLIST_PATTERNS` and pre-restore snapshots (keeping legacy `.env`-only archives valid).
  - Панель: под блокировкой операций до остановки служб проверить архивную БД с тем `state.json`, который будет действовать после восстановления. Если архив не содержит состояния, проверить сохраняемый действующий файл. Проверить граф, входы, Host, группы, права и служебную запись; сохранить резервирование меток, включая метки, выданные после создания архива. При несовместимости или неизвестной схеме БД отказать до изменений.

## Risks / Trade-offs

- **Exclusion of `TROJAN-GRPC` from Cascade** → Deliberate trade-off: avoids Xray-deprecated `Trojan`/`gRPC`, extra loopback ports, NGINX/UFW edits, and Entry SSH dependency while delivering full `M × N` multi-Cascade fan-out over the remaining 5 transports (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`). Direct/direct-exit `TROJAN-GRPC` remains unchanged for legacy clients.
- **Поддельный SNI при `routeOnly: true`**: доменное исключение общей политики может выбрать локальный DIRECT для другого публичного IP. Это не гарантия географической изоляции; оператор получает предупреждение и может выключить доменные исключения только для всей ноды, без per-Cascade переопределения.
- **Mihomo YAML + Hysteria2 `vlessRouteId` & UDP/443 verification gap** → Explicitly gated early in Task 2.1 against live GoWave v1.4.1 + Mihomo v1.19.34 before E2E sign-off.
- **Async GoWave quota & Hysteria2 QUIC transport lifecycle** → Documented explicitly in `cascade-routing/spec.md`.

## Server Routing Integration

Capability `server-routing` (изменение `add-server-routing`, реализуется первым) задаёт единую политику назначения на входную ноду, работающую и без каскадов. Все каскады входа используют один белый список и собственные правила ноды. Отдельного `entry_bypass`, его наследования или переопределения для пары нет. Настройка хранится только в `serverRouting` по UUID ноды. Единый компилятор ограничивает каждое разрешающее правило точными правами маршрута. При RU-списке запрос к совпавшему назначению выходит с входа как для записи вход → NL, так и вход → DE; остальные запросы идут через выбранный выход. Отказ локального соединения не переключает путь.

## Verification Evidence

В [исследовании, §§5.8–5.12](../../../docs/BRIDGE_NODE_STUDY.md#58-отзыв-для-одного-id-подтверждён-в-изолированном-xray) разделены результаты двух опытов:

- В изолированном Xray 26.11.9 прямой и каскадный трафик одного ID увеличил общий клиентский счётчик для VLESS и HTTPS через Hysteria2. После загрузки профиля без каскадного разрешения свежий запрос по каскадной записи попал в `BLOCK`, а прямой запрос продолжил работать. Расход магистрали учитывался отдельно.
- На живой паре GoWave Panel v1.4.1 два прямых входа VLESS WebSocket для одного ID дали 74 123 и 148 248 байт накопленного расхода при лимите 100 000 байт. После `LIMITED` свежие подключения отказали на обоих входах.

Эти результаты не заменяют сквозную приёмку квоты на паре «прямой + каскад» через Панель, проверку доставки полезной нагрузки на конечный UDP/443 реальными клиентами и замер поведения уже открытого QUIC-соединения после исчерпания квоты.

### Gate 2.1 Empirical Verification (Live `GoWave v1.4.1` / `Node v1.1.7` / `Xray 26.11.9` / `Mihomo Meta v1.19.34`, `debian-13`)

Verified on a disposable multi-node `debian-13` Podman cell (`node-1` Entry at `203.0.114.11`, `local-node` Exit at `203.0.114.10`, client `engines` at `203.0.114.41`, isolated echo `203.0.114.30` with `:18080/echo` and `:443/udp`):
- **`Host.vlessRouteId` & subscription generation**: `POST /api/hosts` accepted `vlessRouteId=1002` (`0x03ea`) on both `VLESS-REALITY` and `HYSTERIA2`. For `gate21_user` (`id=3`, unmodified `vlessUuid=a67c7160-88a1-4598-bb37-c79f9b7be712`, original bytes 6–7 `0x4598 = 17816`), `/api/sub/<shortUuid>/v2ray-json` (`Xray/26.11.9`) encoded `03ea` into `VLESS` user `id` AND `streamSettings.hysteriaSettings.auth`, and `/api/sub/<shortUuid>/mihomo` (`mihomo/1.19.34`) encoded `03ea` into `VLESS` `uuid` AND `hysteria2` `password`; `mihomo -t` exited `0`.
- **End-to-end TCP & UDP/443 over `xtls-rprx-vision-udp443` Trunk**: Using `/fixtures/ca/acme-trust.pem`, `Xray 26.11.9` (`gate21-cascade-hysteria2`) and `Mihomo v1.19.34` (`gate21-cascade-hysteria2`) both delivered TCP `:18080/echo` (`200 OK`) and UDP `:443` datagrams exiting via Exit IP `203.0.114.10` (recorded in `/tmp/udp443.log`). `Xray 26.11.9` (`gate21-cascade-reality`) delivered TCP `:18080/echo` via `203.0.114.10` (while client `xtls-rprx-vision` outbound locally rejects UDP/443 as expected upstream behavior).
- **`mihomoX25519` requirement on Cascade `VLESS-REALITY`**: `Mihomo v1.19.34` failed `REALITY authentication failed` when a `VLESS-REALITY` Host set `mihomoX25519: false` (`is using X25519MLKEM768: false`), whereas `mihomoX25519: true` (`support-x25519mlkem768: true`) authenticated cleanly (`REALITY Authentication: true`) and exited via `node-1` (`203.0.114.11`). Cascade Host projection MUST therefore retain `mihomoX25519: mihomo_x25519_enabled()`.
- **Exact direct UUID mark, foreign route refusal, and revocation**: Unmodified `VLESS-REALITY` and `HYSTERIA2` (`vlessRoute="17816"`, inside reserved `16384..20479`) matched Rule 6a and exited via Entry `203.0.114.11`; foreign active route `1003` (permitted only for `user=["999999"]`) was refused (`BLOCK`, absent from echo diagnostics). After removing `Gate21 Cascade Squad` from `gate21_user` and recompiling the Entry profile without rule `1002`, cached cascade `1002` connections (`VLESS-REALITY` & `HYSTERIA2`) were refused while unmodified direct `17816` continued delivering via Entry `203.0.114.11`.

### Podman Cascade Acceptance Results (`debian-13`)

Executed against real pinned runtime (`GoWave v1.4.1`, `Node v1.1.7`, `Xray 26.11.9`, `Mihomo Meta v1.19.34`) inside isolated rootful Podman systemd cells:

1. **Multi-Node 2-server cell** (`podman-multi-node-20261216T070410-deceab82`, commit `5971222`, `PASS 4/4`: `MN-INSTALL`, `NODE-04`, `MN-CASCADE-2SERVER`, `MN-CASCADE-2SERVER-NEG`):
   - `MN-CASCADE-2SERVER`: verified non-blocking local-Entry warning in interactive wizard (`rc=0`) and `cascade add --yes`; Placement A (`local-node -> node-1`) exited via `203.0.114.11` and Placement B (`node-1 -> local-node`) exited via `203.0.114.10` (`local-node` retaining retired route protection in `outbounds[0] = BLOCK` alongside live Trunk ingress rule); `domain-change` propagated updated local Exit SNI to remote Entry Trunk while keeping `cascade` backup compatible (`rc=0`).
   - `MN-CASCADE-2SERVER-NEG`: verified one-shot `domain-change` fault triggers joint rollback of Entry Trunk + Panel API + journal, incompatible Format v1 Panel archive preflight refuses before stopping `gowave.service` (`MainPID 12238` unchanged), and `cascade remove mn-b --yes` cleans up cleanly (`mn_cascade_cleaned: True`).

2. **Standalone Panel 3- and 4-server cell** (`podman-panel-only-20261216T094258-24689c9f`, commit `5499802` with harness-only `topology.py` / `cascade_probe.py` testbed fixes over product tree `5971222`, `PASS 6/6`: `PO-INSTALL`, `PO-SQUAD`, `PO-CASCADE-PAIR`, `PO-CASCADE-PAIR-NEG`, `PO-CASCADE-FANOUT`, `PO-CASCADE-FANOUT-NEG`):
   - `PO-CASCADE-PAIR`: all 5 Cascade transports (`VLESS-REALITY`, `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`) exited via Exit IP `203.0.114.11` while preserving control `trojan-grpc` (`po_control_has_trojan: True`); both Xray and Mihomo delivered UDP/443 payloads to isolated echo via `203.0.114.11`; combined direct + Cascade traffic (`cas_pair_u1`: `156732` bytes total) crossed the `120000`-byte limit into `LIMITED` while Trunk `gw-cascade-trunk-00c4546b` accounted `77068` bytes without double-charging the direct leg, and fresh connections on both entries were subsequently blocked (`po_fresh_both_blocked: True`).
   - **Empirical open-QUIC observation (`PO-CASCADE-PAIR`, `cas_quic_open`)**: across a `20.0`s window after exceeding quota on `node-2 → node-1 HYSTERIA2`, the already-established Mihomo/Hysteria2 QUIC UDP association continued forwarding (`continued_on_open_quic: True`), whereas newly dialed Hysteria2 connections after `LIMITED` were rejected (`fresh_blocked_after: True`).
   - `PO-CASCADE-PAIR-NEG`: `node remove` and `node rollback` refused before changes, Exit outage failed closed (`BLOCK`, zero Entry-DIRECT leakage), squad revocation + `cascade reapply` invalidated cached Cascade payloads while keeping direct control intact, and `cascade remove` preserved `cascadeRetiredRoutes`.
   - `PO-CASCADE-FANOUT` & `PO-CASCADE-FANOUT-NEG`: `1 → 2` fan-out delivered via `203.0.114.11` (`node-1`) and `203.0.114.13` (`node-3`), `2 → 1` fan-in shared Trunk service user `gw-cascade-trunk-2d31b846` across `fan-2` and `fin-1`, removing `fin-1` preserved `fan-2` (`203.0.114.13`), non-bipartite `node-3 -> node-1` refused, and final removal deleted `gw-cascade-trunk-2d31b846`.

3. **Explicit Unrun Scope**:
   - Other distribution cells (`debian-12`, `ubuntu-24.04`, `ubuntu-26.04`) were not executed in Podman E2E.
   - Task `7.5` (`tools/live_vps/cascade.py`, `tools/live_vps/config.py` `EXIT_*` whitelist, `tools/tests/test_cascade_live.py`) passed mocked unit tests; live multi-VPS execution was not run (no target VPS hosts attached).

## Migration Plan

1. Existing deployments remain untouched (`schemaVersion: 2`, absent `cascades` treated as `{}`).
2. Operators add 1..N Cascades via `gowave-auto.sh cascade add` or Setup Wizard without migrating existing direct-exit users (running `node reapply` once on legacy Entry nodes if `.dat` assets are missing).
3. При удалении связи убрать только принадлежащие ей разрешения и Host, а служебную запись выхода — после удаления последней ссылки. Даже после удаления последней связи сохранить прежний прямой доступ и блокировать выведенные из обращения метки; безусловный `DIRECT` не восстанавливать.
