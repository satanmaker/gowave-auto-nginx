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
Система SHALL сохранять одну учётную запись GoWave для прямых и каскадных подключений без `Host.mapper` и теневых пользователей. Каскад использует только выбранные входы REALITY, Vision, XHTTP, WS и Hysteria2 и уникальную метку `1..65535` в `vlessRoute`. В защищённом режиме правило сверяет `inboundTag`, `vlessRoute` и непустой список `user`; в общем — только `inboundTag` и `vlessRoute`. Права маршрута не зависят от служебного выхода.

#### Scenario: Five transports on an Entry node multiplex N Cascades via vlessRouteId
- **WHEN** на входной ноде 1..N каскадов
- **THEN** отдельная целая метка из `1..65535` уникальна на входной ноде для каждого каскада. Разрешающее правило сверяет `inboundTag` и `vlessRoute`; в защищённом режиме также непустой `user` из десятичных строк и без пользователей не создаётся, а в общем режиме не содержит `user` и не зависит от членства и пересборки. Для наборов 1–4 доступны соответственно 3, 4, 4, 5 каскадных транспортов до ограничений прав и формата. Trojan gRPC в каскад не входит. Дополнительные входы Xray, пути NGINX и правила UFW не создаются.

#### Scenario: Direct Trojan-gRPC is independent of Cascade
- **WHEN** каскад добавляется к действующим прямым подключениям Trojan gRPC
- **THEN** прежние разрешённые подключения и их Host сохраняются; каскадный Trojan gRPC, новый порт, путь NGINX и правило UFW не создаются.

### Requirement: Fail-closed routing order and Entry freedom hardening
Входная нода SHALL сохранять `BLOCK` первым, магистрали на позициях 1..N, `AsIs`, правило API, блокировку `geoip:private` и BitTorrent до разрешений. Локальные исключения привязаны к `vlessRoute`; в защищённом режиме — также к `user`, в общем — только к входу и активной метке без `user`. Конечный Freedom применяет встроенную защиту приватных адресов; явные `finalRules` создаются только для заданных оператором `blockIps`.

#### Scenario: Unknown or unauthorized route is blocked
- **WHEN** в защищённом режиме пользователь выбирает неизвестную или недоступную ему метку, а в общем — неизвестную или не разрешённую на этом входе метку
- **THEN** запрос не попадает ни в магистраль, ни в локальное исключение даже при совпадении назначения.

#### Scenario: Trunk outage does not fall back to direct egress
- **WHEN** назначенная магистраль недоступна и запрос не подпадает под явно настроенное исключение
- **THEN** нет доставки через DIRECT или другой выход.

#### Scenario: Freedom outbound enforces finalRules instead of removed ipsBlocked
- **WHEN** профиль проверяется на Xray 26.11.9 с `blockIps` и без них
- **THEN** `xray run -test` успешен, `ipsBlocked` не используется, девять CIDR не дублируются. Без `blockIps` нет `finalRules`; при их наличии дополнительные запреты применяются также после DNS. В обоих случаях реальные обращения к приватным, локальным, link-local, CGNAT и служебным адресам блокируются и после распознавания имени.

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
- **AND** `default-user` получает одну подписку с ровно выбранными каскадными и прямыми путями для нод каскада (до 5, 11 или 17 записей на одну пару при полной поддержке транспортов; опциональные транспорты и формат могут уменьшить число записей) без включения в общую группу `Default MVP Squad`.
- **AND** на установке с запланированным каскадом для всех развёрнутых нод, не участвующих ни в одном запланированном каскаде, `default-user` автоматически получает прямые подключения через отдельную группу прямого доступа ноды.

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

### Requirement: Automatic zero-setup Cascade self-probe
При добавлении каскада с активным получателем без `GOWAVE_PROBE_RECEIVER_HOST` установщик SHALL автоматически подготавливать проверенный клиентский бинарник Xray, определять исходящие IPv4-адреса сторон и проверять подписку через публичные HTTPS- и UDP/443-сервисы. Проба SHALL работать без резервного `DIRECT`, а для Hysteria2 подтверждать TCP-ответ и маркированную UDP/443-доставку. При сбое каскад откатывается; недоступность UDP-проверки HY2 — недоступность пробы, а не успех.

#### Scenario: Installer stages pinned client and verifies egress automatically
- **WHEN** `cascade add` запускается с активным получателем без заранее размещённого клиентского бинарника и без переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`
- **THEN** установщик самостоятельно размещает и проверяет по SHA-256 закреплённый клиентский бинарник, определяет ожидаемый исходящий IPv4 выходной ноды и (при выбранном прямом входе) входной ноды, проверяет опубликованные каскадные записи (для HY2 — TCP-ответ и маркированную UDP/443-доставку через публичный STUN-эндпоинт) и выбранные прямые записи через резервный список публичных сервисов определения внешнего IP, подтверждает прирост счётчика служебного аккаунта магистрали и недоставку запрещённой маршрутной метки, и лишь затем фиксирует каскад в `state.json`.
- **AND** сгенерированный конфигурацией клиентской пробы Xray не содержит резервного исходящего `DIRECT` (`freedom`).

#### Scenario: HY2 record with TCP response but undelivered UDP marker fails the route
- **WHEN** положительная проверка HY2-записи получает корректный TCP-ответ через SOCKS5, а маркированная UDP/443-нагрузка не доставляется или возвращает иной наблюдаемый адрес выхода при доступном UDP/443-эндпоинте
- **THEN** проба завершается `ProbeRouteFailure` с указанием стороны, записи и наблюдаемого/ожидаемого адреса, а не считает запись успешной.

#### Scenario: Unreachable public UDP/443 endpoint leaves the automatic probe incomplete
- **WHEN** для HY2-записи невозможно получить проверенный UDP/443-ответ ни от одного эндпоинта из `GOWAVE_UDP_PROBE_ENDPOINTS`, потому что сама инфраструктура UDP-проверки недоступна
- **THEN** автоматический режим завершается недоступностью пробы, отличает её от доказанного сбоя маршрута и не подтверждает каскад как рабочий.

#### Scenario: Mismatched egress or failed route rolls back the Cascade
- **WHEN** опубликованная запись выходит с неожиданного IPv4-адреса, не доставляет ответ, пропускает запрещённую маршрутную метку либо не увеличивает счётчик служебного аккаунта магистрали
- **THEN** операция различает сбой маршрута и недоступность пробы, компенсирует все изменения в Панели по журналу транзакции и оставляет `state.json` без неудачного каскада.

#### Scenario: Private or loopback fallback address is not accepted as expected egress
- **WHEN** в `state.json` нет `egressIp`/`localEgressIp`, а `address`, `nodeDomain` или `exit_dial_address` стороны разрешаются в приватный, loopback, link-local, CGNAT, документационный или иной не глобально маршрутизируемый IPv4-адрес
- **THEN** предварительная проверка завершается недоступностью пробы до любых мутаций в Панели и `state.json` и называет сторону.

#### Scenario: Explicit controlled-receiver overrides remain supported
- **WHEN** у каскада есть активный получатель и задана хотя бы одна из переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`
- **THEN** при полной паре проба использует режим контролируемого получателя с проверкой TCP и маркированной UDP-нагрузки, `GOWAVE_PROBE_EXPECTED_EGRESS` обязателен и разбирается по контракту скаляра и JSON (скаляр и JSON только с ключами выходной ноды допустимы при `direct_entry == false`; при `direct_entry == true` отсутствие или пустое значение адреса входной ноды отклоняется до мутаций).
- **AND** задание `GOWAVE_PROBE_EXPECTED_EGRESS` без `GOWAVE_PROBE_RECEIVER_HOST` или `GOWAVE_PROBE_RECEIVER_HOST` без `GOWAVE_PROBE_EXPECTED_EGRESS` завершается недоступностью пробы до изменений в Панели и `state.json`.

#### Scenario: Explicit client binary paths do not change the probe mode
- **WHEN** у каскада есть активный получатель и задан `GOWAVE_PROBE_XRAY_BIN` или `GOWAVE_PROBE_MIHOMO_BIN` без `GOWAVE_PROBE_RECEIVER_HOST`
- **THEN** автоматический режим сохраняется, автоматическая загрузка Xray отключается только для явно заданного пути, а отсутствие или несовпадение SHA-256 явно заданного бинарника завершает операцию до мутаций; `mihomo` проверяется только при явно заданном `GOWAVE_PROBE_MIHOMO_BIN`.

### Requirement: Explicit recipient decision on Cascade creation
Команда `cascade add` SHALL требовать `--default-user-id`, `--squad` или `--no-recipients`; вызов без них SHALL завершаться ошибкой использования до обращений к Панели и изменений `state.json`. `--squad` на служебную группу магистрали `GoWave Cascade Trunk Squad (<exit-name>)` SHALL отклоняться до мутаций; целевой пользователь `--squad` выбирается детерминированно, а при пустом `compiled_member_ids` клиентская проба трафика пропускается.

#### Scenario: Bare cascade add without recipient decision is refused before mutation
- **WHEN** `cascade add` вызывается без `--default-user-id`, без `--squad` и без `--no-recipients`
- **THEN** команда завершается с кодом `2` до обращений к API Панели и изменений `state.json` и перечисляет допустимые флаги выбора получателя.

#### Scenario: Explicit no-recipients flag creates an unassigned Cascade
- **WHEN** `cascade add` вызывается с `--no-recipients` без `--default-user-id` и без `--squad`
- **THEN** каскад создаётся с пустым `compiled_member_ids`, профиль входной ноды с политикой `BLOCK`-first не добавляет разрешающее клиентское правило для этого каскада, а сочетание `--no-recipients` с `--default-user-id` или `--squad` отклоняется с кодом `2`.

#### Scenario: Squad pointing at a Trunk service squad is refused before mutation
- **WHEN** `cascade add --squad` указывает на группу со служебным именем `GoWave Cascade Trunk Squad (<exit-name>)`
- **THEN** команда завершается ошибкой использования с кодом `2` до любых мутаций в Панели и `state.json` и сообщает, что служебная группа магистрали не может быть получателем клиентского доступа.

#### Scenario: Squad probe selects a deterministic active participant
- **WHEN** `cascade add --squad <name|uuid>` выбирает клиентскую внутреннюю группу с несколькими активными участниками, имеющими `shortUuid`
- **THEN** проба проверяет подписку активного участника с наименьшим числовым Panel `id` и использует одного и того же пользователя в `preflight_probe` и `run_probe`, не требуя активного `default-user`.

#### Scenario: Empty recipients skip the client traffic probe
- **WHEN** `cascade add` выполняется с `--no-recipients` или выбранная группа `--squad` не содержит активных участников с `shortUuid`
- **THEN** `compiled_member_ids` пуст, клиентская проверка бинарника, получателя или автоматического зонда и проба трафика не выполняются, интернет и Xray не требуются, а проверка сходимости Панели `/computed-config` сохраняется.
- **AND** если задана только одна из переменных `GOWAVE_PROBE_RECEIVER_HOST` и `GOWAVE_PROBE_EXPECTED_EGRESS`, неполная пара не препятствует созданию каскада: без получателей `preflight_probe` не вызывается.

### Requirement: Standalone nodes remain accessible to the default user
На установках с запланированным или активным каскадом, где `default-user` не состоит в `Default MVP Squad`, ноды вне всех каскадов SHALL выдаваться `default-user` через отдельную группу `Direct: <node-name>` без включения в `Default MVP Squad`. На установках без каскадов поведение `Default MVP Squad` SHALL оставаться неизменным; членство `Direct:` меняется по жизненному циклу.

#### Scenario: Non-cascade node in a fresh plan is granted without Default MVP Squad
- **WHEN** свежий план установки содержит каскадную пару `A -> B` и отдельную ноду `C` вне каскада
- **THEN** `default-user` получает отдельную группу прямого доступа для ноды `C` и выбранную группу каскада для `A -> B`, не состоит в `Default MVP Squad` и сохраняет рабочие прямые записи для ноды `C` даже при откате `A -> B`.

#### Scenario: Adding a standalone node to a Panel with Cascade grants direct access
- **WHEN** `node add` регистрирует новую ноду `C` на Панели, где `default-user` имеет клиентские группы каскадов и не состоит в `Default MVP Squad`
- **THEN** `default-user` получает прямой доступ к ноде `C` через её отдельную группу прямого доступа без изменения прав доступа к нодам `A` и `B` и без включения в `Default MVP Squad`.

#### Scenario: Installation without Cascades keeps the single Default MVP Squad
- **WHEN** на установке нет запланированных и активных каскадов
- **THEN** создаётся только группа `Default MVP Squad`, прямые Host-записи ссылаются только на неё, а группы `Direct: <node-name>` и изменение состава `default-user` не выполняются.

#### Scenario: Adding a Cascade removes default-user from Direct access to its nodes
- **WHEN** `cascade add` делает ноду участником нового каскада, а `default-user` состоит в её группе `Direct: <node-name>`
- **THEN** членство `default-user` в этой группе снимается с записью в журнал транзакции и восстанавливается при откате операции; прямые права других нод не меняются.

#### Scenario: Removing the last Cascade restores direct access to standalone nodes
- **WHEN** `cascade remove` удаляет последний каскад, а `default-user` не состоит в `Default MVP Squad` и не имеет других каскадных клиентских групп
- **THEN** `default-user` получает группы `Direct: <node-name>` для всех нод, не участвующих в оставшихся каскадах, а при откате операции прежние членства восстанавливаются.

#### Scenario: Removing a node cleans its Direct squad
- **WHEN** `node remove` (`node rollback|remove`) удаляет ноду, для которой создана группа `Direct: <node-name>`
- **THEN** членство `default-user` в этой группе и сама группа очищаются с компенсацией при откате, а подписка `default-user` не ссылается на удалённую ноду.

### Requirement: Служебное обновление не создаёт пользовательский маршрут
Профиль SHALL выбирать существующий тег магистрали для загрузки, сохраняя действительный выбор между несколькими выходами. Если в новой топологии магистрали нет, выбирается собственный разрешённый DIRECT. При отсутствии допустимого выхода изменение отклоняется. Не создавать отдельный прокси, общее правило GitHub или цикл, не изменять первый BLOCK и права пользователей.

#### Scenario: Удалена одна из двух магистралей
- **WHEN** удалена магистраль, назначенная загрузчику при двух выходах
- **THEN** загрузчик в той же редакции профиля получает тег оставшейся допустимой магистрали. При нескольких кандидатах выбирается первый по лексикографическому порядку тегов, независимо от порядка ответа API. Если магистрали остались, но все запрещены, изменение отклоняется. Второй выход не становится заменой пользовательского маршрута, а служебная передача не списывается с пользовательской квоты.
