# cascade-routing Specification

## Purpose

Orchestrates automated, fail-closed `M × N` two-hop cascade routing from local or remote Entry nodes through shared encrypted Trunks to Exit nodes using the 5 `vlessRouteId`-native transports, single-user identity, pure-API lifecycle orchestration, and transactional safety.

## Requirements

### Requirement: Cascade and direct usage share one user counter
Панель SHALL суммировать расход одного пользовательского ID на клиентских входах обеих нод без повторного начисления расхода служебной магистрали. Сбор и применение квоты асинхронны.

#### Scenario: Both hops do not double-charge the user
- **WHEN** пользователь передаёт трафик напрямую через вход, каскадом и напрямую через выход
- **THEN** после сбора статистики его счётчик отражает прирост клиентских счётчиков на входной и выходной нодах; расход второго участка каскада остаётся в отдельном служебном счётчике.

#### Scenario: Combined direct and Cascade usage exhausts one quota
- **WHEN** прямой и каскадный маршруты одного пользовательского ID успешно передают трафик, расход каждого маршрута по отдельности ниже лимита, а их сумма достигает лимита
- **THEN** после сбора статистики Панель переводит пользователя в `LIMITED`; после синхронизации с нодами новые соединения по обеим записям отклоняются. Уже открытое QUIC-соединение проверяется отдельно; немедленный обрыв не гарантируется.

### Requirement: Supported cascade topologies and M x N bipartite invariants
Система SHALL поддерживать каскады `M × N` с отдельной Панелью или Панелью на сервере входа либо выхода. Входом может быть локальная или удалённая нода. Обязательны `Entry ∩ Exit = ∅`, уникальные пары `(entry_node, exit_node)` и независимый прямой доступ выхода в Интернет. Некорректный граф отклоняется до изменений.

#### Scenario: Three-server priority and multi-Cascade fan-out placement
- **WHEN** an operator configures 1..N Cascades from a Remote Entry node to distinct Remote Exit nodes (`RU → NL`, `RU → DE`) managed by a Panel-only server
- **THEN** the Panel manages all nodes over mTLS without carrying user traffic, and client data flows Entry node → selected Exit node → Internet without `observatory` automatic failover.

#### Scenario: Two-server fallback placement dials public Exit identity
- **WHEN** an operator configures a Cascade from a Remote Entry node to a local Exit node co-located with the Panel
- **THEN** the Entry Trunk dials the Exit node's persisted public `exit_dial_address` (REALITY domain or public IP, never `127.0.0.1`) and routes Entry node → local Exit node → Internet.

#### Scenario: Local Entry is allowed with a non-blocking warning
- **WHEN** оператор выбирает локальную входную ноду и отдельную выходную в Мастере настройки или через `cascade add`
- **THEN** до изменений установщик предупреждает об общем риске отказа и нагрузки для Панели и входа, рекомендует разделить их и не отклоняет корректную конфигурацию. При `--yes` предупреждение не требует дополнительного ввода.

#### Scenario: Rejection of invalid cascade graphs before mutation
- **WHEN** запрос дублирует пару `(entry_node, exit_node)`, назначает одной ноде обе роли или выбирает выход без независимого прямого доступа в Интернет
- **THEN** validation fails with a non-zero exit code before modifying any Panel, Xray, or `state.json` state.

### Requirement: Shared inter-node Trunk transport
Each Cascade SHALL connect its Entry node to its Exit node over a `VLESS + REALITY` Trunk (`flow: xtls-rprx-vision-udp443`, `fingerprint: firefox`) dialing `trunk.exit_dial_address:443` and carrying TCP and UDP payload, including destination UDP/443 (via XUDP over TCP) on one public IP per node without `observatory` multi-exit failover or XHTTP trunks in v1.

#### Scenario: Trunk carries TCP and Hysteria2 UDP/443 over one public IP
- **WHEN** a client connects to the Entry node over any of the five Cascade transports including Hysteria2 UDP/443
- **THEN** the Entry node forwards the traffic over the single `VLESS + REALITY + xtls-rprx-vision-udp443` Trunk to port 443 of `trunk.exit_dial_address` without a second public IP or inter-node Hysteria2 leg.

#### Scenario: Inter-node Trunk carries UDP payload to destination port 443
- **WHEN** через каскадное подключение HY2 отправляется полезная UDP-нагрузка на конечный UDP/443
- **THEN** получатель за выходной нодой получает данные через VLESS/XUDP; сам факт соединения по QUIC с входной нодой не засчитывается как доставка.

#### Scenario: Multi-Cascade on one Entry remains explicit per-link without observatory failover
- **WHEN** multiple Cascades share one Entry node toward distinct Exit nodes
- **THEN** each Cascade maps deterministically to its own Trunk outbound via its `vlessRouteId` without `observatory`/`burstObservatory` failover or XHTTP trunk transport.

### Requirement: Reused Exit REALITY inbound with isolated ref-counted service identity
Each Trunk SHALL reuse the Exit node's dynamically resolved REALITY inbound via a dedicated unlimited service user (`gw-cascade-trunk-<exit_uuid_8>`, expiry `2099-01-01T00:00:00.000Z`) in an isolated service squad (`GoWave Cascade Trunk Squad (<exit_name>)`). Collisions with unmanaged users SHALL be refused, `vlessUuid` SHALL never persist in `state.json`, and Exit deletion SHALL be ref-counted across active Cascades.

#### Scenario: Refused collision with unmanaged user
- **WHEN** `gw-cascade-trunk-<exit_uuid_8>` already exists without recorded ownership or holds end-user squad memberships
- **THEN** provisioning fails safely without adopting or altering that user account.

#### Scenario: Ref-counted cleanup when multiple Entry nodes share one Exit node
- **WHEN** one of two Cascades sharing the same Exit node is removed via `cascade remove`
- **THEN** the shared Exit service user and service squad remain intact until the last active Cascade referencing that Exit is removed.

### Requirement: Five-transport vlessRouteId multiplexing without Cascade Trojan-gRPC
The system SHALL preserve one GoWave user identity across direct and Cascade paths without `Host.mapper` or shadow accounts. Cascade routing SHALL cover the five `vlessRouteId`-native transports (`VLESS-REALITY`, optional `VLESS-VISION`, `VLESS-XHTTP`, `VLESS-WS`, `HYSTERIA2`) validated as unique per-Entry integers `1..65535` and matched in Xray by `inboundTag`, `user` as a non-empty list of decimal ID strings, and `vlessRoute` as a string, excluding `TROJAN-GRPC` from Cascade.

#### Scenario: Five transports on an Entry node multiplex N Cascades via vlessRouteId
- **WHEN** an Entry node hosts 1..N Cascades across VLESS and Hysteria2 inbounds
- **THEN** каждому каскаду соответствует отдельная метка из `1..65535`; разрешающее правило одновременно сверяет `inboundTag`, непустой список строковых ID `user` и `vlessRoute: "<cascade_route_id>"`. Если разрешённых пользователей нет, правило не создаётся. Дополнительные входы Xray, пути NGINX и правила UFW не нужны.

#### Scenario: Direct Trojan-gRPC is independent of Cascade
- **WHEN** каскад добавляется на входную ноду с действующими прямыми подключениями Trojan-gRPC
- **THEN** прежние разрешённые подключения и их Host сохраняются, а каскадный Trojan-gRPC, новый порт, путь NGINX и правило UFW не создаются.

### Requirement: Fail-closed routing order and Entry freedom hardening
Entry node Xray configuration SHALL place `BLOCK` at outbound `[0]`, emit Trunk outbounds `[1..N]`, set `routing.domainStrategy` to `"AsIs"`, configure `DIRECT` (`freedom`) with explicit `settings.finalRules` blocking private/loopback/link-local/CGNAT/metadata CIDRs, keep the API rule intact, place SSRF/BitTorrent `BLOCK` rules before any `DIRECT` or Trunk rule, and scope bypass rules strictly per Cascade `vlessRoute`.

#### Scenario: Unknown or unauthorized route is blocked
- **WHEN** пользователь выбирает неизвестную метку или действующую метку каскада, к которому не допущен
- **THEN** трафик блокируется и не попадает ни в магистраль, ни в правило прямого обхода, даже при совпадении назначения с этим правилом.

#### Scenario: Trunk outage does not fall back to direct egress
- **WHEN** разрешённое подключение выбирает недоступную магистраль и назначение не подпадает под явно настроенный обход
- **THEN** доставка не происходит; трафик не переключается на DIRECT или другой выход.

#### Scenario: Freedom outbound enforces finalRules instead of removed ipsBlocked
- **WHEN** Entry node Xray config is compiled and validated against pinned Xray 26.11.9
- **THEN** `DIRECT` uses `settings.finalRules` (never the removed `ipsBlocked` field) and `routing.domainStrategy` is `"AsIs"` so `xray run -test` exits `0`; explicit `finalRules` дополняют встроенный запрет приватных адресов, поэтому приватные и служебные назначения остаются недостижимыми после сниффинга.

### Requirement: Entry node policy is shared by all Cascades
Входная нода SHALL применять единую серверную политику ко всем своим каскадам без отдельного `entry_bypass` и переопределений на уровне пары. Доменные и IP-правила формируются раздельно, с точными разрешениями входа, пользователя и маршрутной метки. Используются каталог и активный выпуск геоданных `server-routing`, без дополнительного RU-пресета. Стандартный запрет рекламы действует до DIRECT и магистрали и не расширяет права.

#### Scenario: Two Exits share one geographic whitelist
- **WHEN** на входе выбран RU и доступны разрешённые записи вход → NL и вход → DE
- **THEN** назначения из десяти RU-суффиксов `domain:`, `geosite:category-ru` или отдельного IP-условия `geoip:ru` общего каталога `server-routing` выходят с входной ноды по обеим записям; остальные разрешённые назначения используют выход выбранной записи. Отдельных каскадных регулярок или переопределений нет.

#### Scenario: Shared server policy uses one destination stage
- **WHEN** на входе включена общая серверная политика вместе с каскадами
- **THEN** единый компилятор применяет её только к разрешённым маршрутам; отказ локального соединения не переключает запрос на магистраль. Выключение политики снимает её локальные исключения сразу для всех каскадов, сохраняя обязательные запреты и права.

### Requirement: Subscription composition and route permissions
Установщик SHALL предлагать `cascade-only`, `cascade+direct-exit` по умолчанию и `custom` с явно выбранным прямым входом и/или выходом. Состав определяет разрешения каскадной группы и её выдачу, не отменяя независимые прямые права. При нескольких группах разрешения объединяются; одинаковые прямые записи не дублируются.

#### Scenario: Existing direct connections survive adding a Cascade
- **WHEN** оператор добавляет каскад к действующей установке
- **THEN** старый пользователь сохраняет ранее выданные прямые подключения на обеих нодах, включая Trojan-gRPC; отдельный пользователь только каскадной группы не может использовать прямой вход или выход.

#### Scenario: Fresh default user receives exactly the selected paths
- **WHEN** установщик создаёт учётную запись `default-user` со включённым каскадом
- **THEN** Мастер настройки адресно передаёт её числовой `id` в `cascade add --default-user-id`; до компиляции членство в выбранной каскадной группе подтверждено без массового назначения и потери прежних членств.
- **AND** пользователь получает одну подписку без невыбранных прямых путей и без избыточных прав общей группы: до 5, 11 или 17 записей на одну пару при полной поддержке транспортов; опциональные транспорты и формат могут уменьшить число записей.

#### Scenario: Missing or ambiguous default user cannot be granted Cascade access
- **WHEN** числовой ID отсутствует, недействителен, не соответствует единственной активной `default-user` либо однозначность не подтверждена
- **THEN** Мастер настройки не активирует каскад и сообщает причину до изменения членств, Host или профилей; поиск по общей группе не используется как запасной путь.

#### Scenario: Access is additive across explicitly granted groups
- **WHEN** пользователю явно назначены две каскадные группы или отдельно предоставлен прямой доступ
- **THEN** он получает объединение этих разрешений, но не права иных групп; при конфликте выбора для существующей записи установщик не отзывает её прежние права молча и до применения показывает итоговый состав.

### Requirement: Route permission changes take effect on profile rebuild
Разрешающее правило каскада, обхода или прямого доступа SHALL содержать непустой список строковых `user`. Снятие каскадного членства в Панели правила не меняет, поэтому установщик SHALL пересобирать профиль входной ноды после любого изменения состава групп, которое выполняет сам, и SHALL требовать `cascade reapply` после изменения через Web UI. До пересборки каскадный путь по ранее выданной записи остаётся открытым, и такое состояние не считается отозванным.

#### Scenario: Revocation is complete only after the profile is rebuilt
- **WHEN** пользователя снимают с каскадной группы, а затем выполняют `cascade reapply`
- **THEN** сохранённая каскадная запись отклоняется, а прежняя прямая запись продолжает работать; без пересборки профиля отзыв не считается выполненным.

#### Scenario: Rules without a user list are never emitted
- **WHEN** компилятор собирает разрешающие правила для каскада, обхода или прямого доступа
- **THEN** правило без поля `user`, с пустым массивом или с числовыми значениями не создаётся, потому что такое правило либо не ограничивает выбор, либо совпадает со всеми.

#### Scenario: A v0.4.0 Cascade without default user access is repaired in place
- **WHEN** у каскада v0.4.0 опубликованы Host, но нет разрешения для `default-user`, и оператор выполняет документированную процедуру восстановления
- **THEN** оператор адресно добавляет выбранную клиентскую группу в Панели с сохранением прежних членств, а `cascade reapply` применяет подтверждённый состав к существующему каскаду без переустановки, пересоздания связи или смены метки.
- **AND** процедура подтверждает маршрут реальной каскадной записью, отдельно проверяет прежние прямые пути и при неуспехе предусматривает возврат профилей, членств и состояния к снимку без объявления восстановления успешным.

#### Scenario: Empty membership is reported separately from profile drift
- **WHEN** в Панели и в `compiled_member_ids` нет активных клиентов каскада
- **THEN** `cascade status` может показать отсутствие расхождения, но отдельно сообщает об отсутствии доступа и необходимости адресного назначения, если доступ ожидается; один `cascade reapply` права не выдаёт.

### Requirement: Direct UUID markers cannot collide with Cascade allocation
Аллокатор SHALL исключать диапазон UUIDv4 16384..20479 и обнаруженные исходные метки прямых данных доступа из назначения новым каскадам. Прямые VLESS/HY2-правила проверяют точный пользовательский ID и исходную метку, а не её отсутствие. Обнаруженная коллизия отклоняется до изменений без смены прежних данных доступа.

#### Scenario: An original UUID remains direct
- **WHEN** прежний пользователь использует исходный UUID, а другой маршрут использует каскадную метку
- **THEN** его разрешённая прямая запись остаётся DIRECT, а каскад определяется только собственным разрешением; неизвестная метка блокируется.

#### Scenario: Existing collision refuses provisioning
- **WHEN** обнаруженная метка прямых данных доступа совпадает с запрашиваемой каскадной
- **THEN** операция отказывает до изменения профиля, Host и состояния.

### Requirement: Route markers cannot silently change destination
Метка SHALL сохраняться при повторном применении и не назначаться другой связи в пределах того же публичного входа и пространства пользовательских данных доступа. Удалённые метки резервируются; исчерпание диапазона приводит к отказу до изменений.

#### Scenario: Cached connection cannot switch to a different Exit
- **WHEN** каскад удалён, затем на том же входе добавлен другой каскад, а клиент использует старую импортированную запись
- **THEN** старая метка не даёт выхода ни через другой каскад, ни напрямую.

### Requirement: Pure-API Cascade CLI, Entry/Exit ref-counting, and persistent state
`gowave-auto.sh` SHALL expose `cascade add|remove|reapply|status` operating purely via loopback Panel REST API and live probes without SSH, NGINX, or firewall mutations. Mutations SHALL hold the global mutation lock, validate `.dat` readiness before enabling bypass, verify convergence and fail-closed probes before committing additive `cascades` in `state.json` (`schemaVersion: 2`) without secrets, ref-count both Entry and Exit cleanup, and compensate on failure.

#### Scenario: Transactional cascade add, pure-API verification, and legacy .dat failure guidance
- **WHEN** `gowave-auto.sh cascade add` runs cleanly or fails mid-flight (or encounters a legacy Entry node missing `.dat` assets required by the shared node geographic policy)
- **THEN** it checks Panel REST API (`/computed-config`, nodes, service user) plus live data-plane and tamper probes before writing `state.json`, or restores Panel profiles/squads/Hosts/`state.json` without catch-all `DIRECT` (directing `gowave-auto.sh node reapply <entry>` if `.dat` assets are missing).

#### Scenario: Cascade remove ref-counts both Entry and Exit sides
- **WHEN** `gowave-auto.sh cascade remove <id>` deletes one of two Cascades on an Entry node vs the last remaining Cascade on that Entry node
- **THEN** while another Cascade remains on the Entry node, `BLOCK` `[0]` and the remaining Trunk/Hosts stay intact; после удаления последней связи остаются прежние прямые пути и запрет выведенных из обращения меток. Очистка служебной записи выхода зависит только от оставшихся ссылок на неё.

### Requirement: Documented upstream GoWave and Xray boundaries
The Cascade contract SHALL reflect upstream GoWave v1.4.1 and Xray v26.11.9 limits: cross-node quota aggregation is asynchronous rather than atomic, Hysteria2 validator removal guarantees rejection of fresh connections while pre-existing QUIC sessions follow upstream lifecycle, and доменные исключения общей политики ноды с `routeOnly: true` оценивают заявленный клиентом TLS SNI без подмены исходного IP; они не гарантируют принадлежности IP этому имени и не переопределяются отдельно для каскада.

#### Scenario: User revocation guarantees fresh-connection refusal
- **WHEN** an end user is disabled or removed from Entry node squads and Panel synchronization completes
- **THEN** new connection attempts on all enabled transports including Hysteria2 are rejected, while pre-existing Hysteria2 QUIC streams remain bounded by upstream Xray behavior.

### Requirement: Fresh Cascade installation verifies the default user's route
При свежей установке Мастер настройки SHALL подтверждать успех каскада только после передачи по опубликованной каскадной записи `default-user` на входной ноде с меткой выбранного каскада и доказательства выхода через её магистраль. Прямая запись, выдача Host и вычисленный профиль не заменяют эту проверку.

#### Scenario: Fresh installation makes the published Cascade usable
- **WHEN** Мастер настройки при свежей установке создаёт `NL 2 → NL 1` и публикует каскадные записи `default-user`
- **THEN** клиент выбирает именно каскадную запись на `NL 2` с `vlessRoute` этой связи; входная нода применяет разрешение для пары ID и метки, а получатель подтверждает прохождение через её магистраль и ожидаемый исходящий адрес `NL 1`.
- **AND** прежние прямые записи проверяются отдельно; неизвестная метка и метка другого каскада, на который пользователь не имеет права, не дают доставки ни через выход, ни напрямую. Для HY2 получатель подтверждает полезную нагрузку на конечном UDP/443, не только QUIC с входом.

#### Scenario: Published records without a working route do not count as success
- **WHEN** Host и магистральное исходящее существуют, но у `default-user` нет действующего маршрута, проба установила неверный путь или обязательную пробу невозможно завершить
- **THEN** Мастер настройки не объявляет каскад рабочим, отличает доказанный сбой маршрута от недоступности или неопределённости пробы и компенсирует изменения операции, если она уже началась, без расширения прав и отзыва прежнего прямого доступа.

### Requirement: Cascade client and Trunk memberships are isolated
Каскад SHALL сохранять раздельное членство служебного пользователя магистрали и клиентских пользователей. Служебной записи нельзя назначать клиентские права, а штатному пользователю — членство в служебной группе. Подтверждённое членство используется одинаково для профиля, сохранённого состава и проверки расхождений.

#### Scenario: Default user and Trunk resolve to disjoint roles
- **WHEN** каскад активирован и членство прочитано обратно из Панели
- **THEN** `default-user` имеет выбранную каскадную группу, но не служебную; служебный пользователь состоит только в своей группе и его ID отсутствует в клиентских разрешающих правилах.

#### Scenario: Ambiguous membership prevents a successful activation
- **WHEN** ответ Панели не позволяет однозначно подтвердить членство или разрешить расхождение между источниками
- **THEN** операция не выдаёт избыточные права и не подтверждает активацию; `cascade status` не выдаёт неизвестное членство за синхронизированное.

#### Scenario: Previously mixed memberships stop activation before mutation
- **WHEN** до активации обнаружено, что служебная запись состоит в клиентской группе либо клиентская запись состоит в служебной группе
- **THEN** операция отказывает до изменений с указанием конфликтующих членств, не исправляет их молча и не публикует новое клиентское правило со служебным ID.

### Requirement: Fresh-Cascade probe verifies each side against its own egress
Обязательная живая проба свежего каскада SHALL сверять каждую положительную запись с наблюдаемым адресом выхода той стороны, через которую она фактически выходит: прямые записи входной ноды — с адресом входной ноды, каскадные и прямые записи выходной ноды — с адресом выходной ноды. Для Hysteria2 это правило SHALL действовать как для TCP, так и для маркированной UDP-нагрузки.

#### Scenario: Custom composition with distinct Entry and Exit addresses succeeds
- **WHEN** свежая установка планирует каскад с составом `custom`, прямым входом и прямым выходом, а публичные адреса входной и выходной нод различаются
- **THEN** проба подтверждает прямые записи входа по адресу входной ноды, а каскадные записи и прямые записи выхода — по адресу выходной ноды
- **AND** при подтверждении всех опубликованных записей подписка `default-user` содержит полный выбранный состав: прямые записи каждой выбранной стороны (до 6 у каждой ноды) и 5 каскадных записей

#### Scenario: Wrong side address is not accepted as proof
- **WHEN** прямой вход доставляет запрос с адресом выходной ноды, а выходная нода — с адресом входной, либо ожидаемый адрес стороны не совпадает с наблюдаемым
- **THEN** проба считает такую запись неуспешной и не подтверждает каскад как рабочий

### Requirement: Selected direct side without records fails the probe
Если запись каскада выбирает прямые записи стороны (`direct_entry` или `direct_exit`), а опубликованных прямых Host-записей этой стороны нет, проба SHALL завершаться отказом маршрута с указанием стороны, а не успешным пропуском.

#### Scenario: Missing direct records of a selected side fail the probe
- **WHEN** запись каскада выбирает прямой вход или прямой выход (`direct_entry` или `direct_exit`), но опубликованных прямых Host-записей этой стороны нет
- **THEN** проба завершается отказом маршрута, называя сторону, и не объявляет каскад рабочим

### Requirement: Negative label delivery is a route failure at any source
Отрицательная проверка запрещённой маршрутной метки SHALL считать доставленный ответ отказом маршрута при любом наблюдаемом адресе источника; доказательством блокировки является только недоставка.

#### Scenario: Delivered negative label is a route failure regardless of source address
- **WHEN** отрицательная проверка запрещённой маршрутной метки получает доставленный ответ с адресом источника, не равным ожидаемому адресу выхода, или равным ему
- **THEN** проба завершается отказом маршрута, а не считает запись заблокированной

### Requirement: Expected egress resolves Entry and Exit sides separately
`GOWAVE_PROBE_EXPECTED_EGRESS` SHALL принимать скалярный адрес для любого состава с `direct_entry == false` либо JSON-объект, отображающий идентификаторы (UUID, имя, адрес или домен) входной и/или выходной нод в их наблюдаемые адреса выхода. JSON-объект только с ключами выходной ноды SHALL оставаться допустимым при `direct_entry == false`.

#### Scenario: Scalar expected egress remains valid without direct Entry
- **WHEN** выбран любой состав без прямого входа (`cascade-only`, `cascade+direct-exit` или `custom` с `direct_entry == false`) и оператор задал `GOWAVE_PROBE_EXPECTED_EGRESS` одним адресом выходной ноды
- **THEN** проба продолжает работать без нового обязательного параметра, а все каскадные и прямые записи выхода сверяются с этим адресом

#### Scenario: JSON exit-only remains valid without direct Entry
- **WHEN** оператор задал JSON-объект только с ключом выходной ноды, а состав выбран без прямого входа (`cascade-only`, `cascade+direct-exit` или `custom` с `direct_entry == false`)
- **THEN** предварительная проверка принимает адрес выхода без требования ключа входной ноды
- **AND** тот же JSON-объект при `direct_entry == true` завершается недоступностью пробы с сообщением, называющим входную сторону

#### Scenario: JSON mapping resolves both nodes
- **WHEN** оператор задал JSON-объект с адресами для входной и выходной нод и выбран состав с прямым входом и прямым выходом
- **THEN** предварительная проверка принимает оба адреса, включая ключи по домену ноды обеих сторон, и передаёт стороне пробы её ожидаемый адрес без смешения сторон

### Requirement: Missing Entry egress refuses before mutation
При выбранном прямом входе отсутствие адреса входной ноды (ключ отсутствует, значение пустое или пробельное) либо скалярная форма SHALL считаться недоступностью пробы до любых изменений Панели, профилей и `state.json`; сообщение SHALL называть недостающую сторону. Пустое или пробельное значение адреса выхода также SHALL считаться отсутствием адреса.

#### Scenario: Missing Entry egress refuses before mutation
- **WHEN** выбран прямой вход, а `GOWAVE_PROBE_EXPECTED_EGRESS` содержит только адрес выходной ноды, скаляр без привязки к входной ноде или пустое/пробельное значение ключа входной ноды
- **THEN** предварительная проверка пробы завершается ошибкой недоступности до создания Host, групп, правила маршрутизации, изменения профилей или `state.json`
- **AND** сообщение называет отсутствующий адрес ожидаемого выхода входной ноды
