# protocol-profiles Specification

## Purpose

Defines the configuration standards, GoWave API provisioning lifecycle, transport parameters, Host record entities, deterministic per-user subscription links (Xray and Mihomo), and verification scenarios for protocol packs 1–4: base pack 1 provides REALITY, XHTTP and Hysteria2; pack 2 adds VLESS TLS Vision; pack 3 adds WebSocket and Trojan gRPC; pack 4 adds both Vision and the compatibility transports.

## Requirements

### Requirement: Native VLESS REALITY Vision Profile
The system SHALL support VLESS with REALITY security and XTLS-Vision flow (`xtls-rprx-vision`) routed through NGINX Stream port 443 into Xray port 8443.

#### Scenario: VLESS REALITY Vision tunnel establishment
- **GIVEN** a client configured with VLESS REALITY Vision parameters
- **WHEN** the client initiates a connection to port 443 with `reality_domain` SNI and valid REALITY public key
- **THEN** Xray authenticates the handshake and establishes an encrypted VPN tunnel with Vision flow without requiring Let's Encrypt certificates.

#### Scenario: Native cryptographic x25519 keypair generation via GoWave REST API
- **GIVEN** an active GoWave Panel REST API instance with valid admin authorization
- **WHEN** the installer requests key generation via `GET /api/system/tools/x25519/generate`
- **THEN** GoWave returns HTTP 200 with a valid Curve25519 keypair containing `privateKey` and `publicKey` in base64 format, which are directly embedded into the REALITY inbound configuration without external binary execution.

### Requirement: Native VLESS XHTTP TLS Profile
The system SHALL support VLESS over XHTTP (splitHTTP) transport multiplexed behind the main panel domain TLS termination on port 7443.

#### Scenario: VLESS XHTTP TLS data transfer
- **GIVEN** a client configured with VLESS XHTTP parameters matching `panel_domain` and `<xhttp_path>`
- **WHEN** the client sends uplink packets via HTTP POST
- **THEN** NGINX terminates TLS on 7443 and streams the data to Xray port 10001 without chunk buffering or request body truncation, backed by kernel PLPMTUD (`net.ipv4.tcp_mtu_probing = 1`) preventing packet drops on non-standard MTU networks.

### Requirement: Native VLESS WebSocket TLS Profile
Транспорт SHALL быть необязательным и включаться только в наборах 3/4 для совместимости с клиентами; новые ноды наборов 1/2 его не получают, а обновление действующей установки не меняет её состав. Соединение идёт через NGINX TLS на 443 к локальному Xray 10002.

#### Scenario: VLESS WebSocket TLS connection
- **WHEN** выбран набор 3 или 4 и клиент с VLESS WebSocket параметрами подключается через порт 443
- **THEN** NGINX завершает TLS на 7443 и передаёт соединение на 127.0.0.1:10002; при выключенном транспорте обработчик NGINX, сокет, Host и запись подписки отсутствуют.

### Requirement: Native Trojan gRPC TLS Profile
Транспорт SHALL быть необязательным и включаться только в наборах 3/4 для совместимости с клиентами; Trojan gRPC остаётся только прямым и не участвует в каскадах. Новые ноды наборов 1/2 его не получают.

#### Scenario: Trojan gRPC TLS handshake
- **WHEN** выбран набор 3 или 4 и клиент с Trojan gRPC параметрами и верным паролем передаёт gRPC вызовы по HTTP/2 на порт 443
- **THEN** NGINX передаёт поток через `grpc_pass` на 127.0.0.1:10003, Xray авторизует клиента и передаёт данные в обе стороны; при выключенном транспорте обработчик, порт и запись подписки отсутствуют.

### Requirement: Optional Native VLESS TLS Vision Profile
Для расширенного набора нода SHALL принимать VLESS TLS Vision с `xtls-rprx-vision` через NGINX Stream TCP/443 на 127.0.0.1:8444 с отдельным `vision_domain`.

#### Scenario: Optional VLESS TLS Vision provisioning with 3rd domain
- **WHEN** выбран расширенный набор и задан отдельный домен
- **THEN** Let's Encrypt выдаёт сертификат Vision, NGINX передаёт соединение в Xray с `acceptProxyProtocol: true`, Xray завершает TLS, обычный запрос уходит на 127.0.0.1:9444. Добавляются ровно один вход и один Host.

#### Scenario: Default provisioning without optional Vision
- **WHEN** выбран базовый набор без Vision
- **THEN** создаются три входа и Host либо пять с совместимостью, включая Hysteria2, без сертификата, маршрута и сайта Vision.

### Requirement: Automated Profile Provisioning via GoWave API
Установщик SHALL создать один управляемый профиль ноды с выбранными входами, привязать только их UUID и сверить вычисленную и реально применённую конфигурации. Выключенный транспорт не оставляет обработчика NGINX, сокета, Host, разрешения группы или записи подписки.

#### Scenario: Single unified Config Profile provisioning with 5 inbounds
- **WHEN** выбран набор 3
- **THEN** профиль содержит REALITY, XHTTP, Hysteria2, WS и Trojan gRPC с уникальными тегами ноды. Во всех наборах случайные shortIds, защита локальных адресов и метаданных сохраняются; PROXY protocol принимают только REALITY и выбранный Vision. Все UUID сверяются через API, `/api/config-profiles/{uuid}/computed-config` и на ноде.

#### Scenario: Остальные наборы и повторное применение
- **WHEN** выбраны 1, 2 или 4
- **THEN** к трём основным входам добавлены соответственно ничего, Vision или Vision и оба транспорта совместимости; всего 3, 4 или 6. Повтор сохраняет UUID, ключи, Host и разрешения. Обновление старой установки не меняет состав, в том числе при отсутствии Hysteria2.

#### Scenario: Cross-profile inbound association rejection (negative test)
- **WHEN** передан UUID входа из чужого профиля
- **THEN** GoWave отклоняет привязку без изменения профиля и действующих входов.

### Requirement: Managed Internal Squad and User Lifecycle Provisioning
The system SHALL manage per-user inbound access and credential propagation through GoWave Internal Squads, linking all managed inbound UUIDs to the managed squad and provisioning an active user assigned to it.

#### Scenario: Automated Internal Squad creation linking all MVP inbounds
- **GIVEN** a provisioned unified Config Profile
- **WHEN** Internal Squad provisioning executes
- **THEN** `POST /api/internal-squads` creates the managed squad with the provisioned inbound UUIDs, and readback verifies exact associations without duplicates.

#### Scenario: Initial active user provisioning and squad assignment
- **WHEN** provisioning creates a user via `POST /api/users` with `expireAt` and the managed squad in `activeInternalSquads`
- **THEN** GoWave creates the user with status `ACTIVE`, assigns a random nanoid `shortUuid` and emits `user.created`.

#### Scenario: User credential sync to Node for all active inbounds
- **GIVEN** an active user in the managed Internal Squad
- **WHEN** GoWave synchronizes the user to the node
- **THEN** GoWave enables authentication on every eligible inbound with the corresponding individual credentials; Hysteria2 uses the same per-user credential in the applied profile and the served subscription.

### Requirement: Automatic GoWave Host Record Provisioning
The system SHALL create and verify one corresponding Host through GoWave API for each eligible provisioned inbound, keyed by profile, inbound UUID, node set, and normalized integer `vlessRouteId` (`1..65535` or `null`), excluding Trunk service identities and reconciling safely across 1..N Cascades без отключения прежних прямых Host. It SHALL keep the existing REALITY and TLS-over-TCP fingerprint policy.

#### Scenario: Automated creation of Host entities with Node and Squad links
- **WHEN** provisioning publishes the node's managed inbounds
- **THEN** each Host carries the correct profile and inbound UUIDs, node UUID, managed squad policy and public address on 443. Hysteria2 uses the node's primary hostname for address and SNI, stores `securityLayer: "TLS"`, and has no TCP proxy path. Readback confirms the records.

#### Scenario: Host securityLayer resolution verification
- **WHEN** the Panel renders the managed Hosts into subscriptions
- **THEN** REALITY resolves from `DEFAULT` to `reality` and retains its configured fingerprint; Vision, XHTTP, WS and Trojan gRPC resolve to TLS with `firefox`. Hysteria2 stores `TLS` as the security layer and renders as QUIC with TLS hostname verification; QUIC is the transport, not a new Host security layer.

#### Scenario: REALITY Host records advertise the X25519MLKEM768 key share
- **GIVEN** server Xray v26.9.9 or newer
- **WHEN** the installer provisions REALITY
- **THEN** `mihomoX25519: true` causes Mihomo to receive `reality-opts.support-x25519mlkem768: true`; earlier cores omit the flag.

#### Scenario: Host record presence in subscription output
- **WHEN** an eligible user retrieves a supported subscription representation
- **THEN** it contains each eligible supported endpoint exactly once with the correct public hostname and port, including Hysteria2 where supported, and preserves existing endpoint paths and settings. Formats unable to represent Hysteria2 retain their existing compatible entries.

#### Scenario: Idempotent Host provisioning and atomic rollback
- **WHEN** provisioning repeats or fails after creating or modifying Hosts
- **THEN** matching owned Hosts retain their UUIDs on repeat, and failure removes newly created Hosts or restores modified Hosts without leaving duplicates or orphans.

#### Scenario: Reconciliation preserves direct Hosts alongside M x N Cascade Hosts
- **WHEN** `verify_node_associations`, `host_ownership`, or `modules/resume_reconcile.py` audits an Entry node hosting 1..N Cascades
- **THEN** Hosts sharing an inbound are disambiguated by `(profile_uuid, inbound_uuid, node_ids, vless_route_id)`, exact tag matching `==` is preserved, действующие прямые Host, включая Trojan-gRPC, сохраняются независимо от состава каскадной группы, and Trunk service identities stay excluded.

### Requirement: Automatic Per-User Xray and Mihomo Subscription Links
Система SHALL выдавать детерминированные персональные ссылки `/api/sub/{shortUuid}/v2ray-json` и `/api/sub/{shortUuid}/mihomo` в итогах установки и CLI. Ожидается точное множество поддерживаемых форматом, включённых и разрешённых записей без дубликатов, а не нижняя граница числа записей. Названия и порядок не изменяются ради набора.

#### Scenario: Deterministic retrieval of Xray subscription
- **WHEN** активный пользователь с корректным Xray User-Agent запрашивает свой JSON
- **THEN** HTTP 200, `application/json`, непустое тело без внутренних адресов, точный состав, `profile-update-interval: 24` и `Subscription-Userinfo`. Базовая нода с полным прямым доступом и поддержкой всех трёх транспортов даёт три записи.

#### Scenario: Deterministic retrieval of Mihomo subscription
- **WHEN** активный пользователь с корректным Mihomo User-Agent запрашивает YAML
- **THEN** HTTP 200, `text/yaml` с допустимым `charset=utf-8`, непустое тело, `GEOIP,private,DIRECT,no-resolve`, `profile-update-interval: 24` и `Subscription-Userinfo`. Для полного прямого доступа ожидаются REALITY, XHTTP и Hysteria2 на каждой новой ноде, дополнительно Vision для 2/4 и пара WS + Trojan gRPC для 3/4. Сравнение по ноде, транспорту и маршруту после применения прав: каждый разрешённый Host ровно один раз, каскады без Trojan, без лишних или пропущенных записей.

#### Scenario: Verification of GoWave Response Rules and Subscription Templates
- **WHEN** проверяется новая или обновлённая Панель
- **THEN** `DisableSubscriptionAccessByPath` выключено, шаблоны Default XRAY_JSON и MIHOMO существуют, корректный User-Agent получает 200, отсутствующий или пустой — 403.

#### Scenario: Live Trojan gRPC handshake and data transfer verification
- **WHEN** на All-in-One включён Trojan gRPC и клиент подключается с верным паролем через HTTP/2 на 443
- **THEN** NGINX завершает TLS, передаёт поток через `grpc_pass` на 10003, Xray авторизует клиента и передаёт данные в обе стороны.

#### Scenario: Client parser and import validation
- **WHEN** полученные тела проверены поддерживаемыми официальными Xray (`run -test -c`) и Mihomo (`-t -f`)
- **THEN** обе проверки проходят, адреса выходов публичные, порт 443, нет локальных адресов и ссылок на внутренние сокеты.

#### Scenario: Protocol update reflection in subscriptions
- **WHEN** администратор добавляет, меняет или отключает профиль или Host
- **THEN** следующий запрос обоих форматов отражает действующие права и состав без повторов и переименований сохранившихся записей.

### Requirement: Validated Public Subscription Link Generation
The subscription engine SHALL publish client configuration links containing valid public addresses, port 443, and correct paths, never leaking internal loopback endpoints.

#### Scenario: Subscription format and endpoint verification
- **GIVEN** an active user requesting a subscription from `/api/sub/{shortUuid}`
- **WHEN** the subscription response is parsed in Xray JSON, Clash/Mihomo, or sing-box format
- **THEN** the server address points to the public domain or node IP, port is 443, and loopback addresses (`127.0.0.1`, `::1`) or internal ports (`3000`, `3001`, `3002`, `7443`, `8443`, `9443`, `10001-10003`) are completely absent.

### Requirement: Scoped API Token Generation for External Frontends
The system SHALL support issuing long-lived API tokens via `POST /api/tokens` with granular scopes for external web subscription interfaces and bot integrations.

#### Scenario: Provisioning long-lived API token with defined scopes
- **GIVEN** an authenticated GoWave administrative session
- **WHEN** the installer requests a new API token via `POST /api/tokens` with scopes for subscription page configurations and user lookups
- **THEN** GoWave generates a persistent API token, returns the bearer token, and the installer records the token and panel endpoint into `/root/gowave-credentials.txt` with mode `0600`.

### Requirement: Formal Scope Boundaries for Auxiliary Protocols
Установщик SHALL включать нативный Hysteria2 независимо от Vision на новых нодах и не устанавливать AmneziaWG.

#### Scenario: Rejection of deferred non-MVP protocol options
- **WHEN** проверяется новый профиль
- **THEN** присутствуют только входы выбранного набора, Vision только с третьим доменом, AmneziaWG отсутствует.

### Requirement: Native Hysteria2 profile is provisioned by default
Every newly provisioned Local node and Remote node SHALL have one native Xray Hysteria2 inbound, one corresponding Host and managed Internal Squad access for eligible users. Authentication SHALL use GoWave per-user credentials. Hysteria2 SHALL work without Vision. A binary-only update SHALL preserve whether Hysteria2 was already provisioned; Panel-only SHALL have no local Hysteria2.

#### Scenario: An eligible user transfers traffic from the served subscription
- **WHEN** an eligible user imports the Panel-issued Hysteria2 entry
- **THEN** a supported client connects to that node's primary public name over UDP/443, verifies its TLS identity and transfers traffic through that node without changing the existing TCP entries.

#### Scenario: Revoked and unrelated users cannot use the inbound
- **WHEN** a user without membership attempts a new connection, or an eligible user's access is revoked and synchronization completes
- **THEN** a new Hysteria2 connection with that user's credentials is rejected; another eligible user retains access.

#### Scenario: Existing inventory survives update and recovery
- **WHEN** a deployment is updated without provisioning a new node, resumed or recovered from a supported backup
- **THEN** no new Hysteria2 endpoint is implicitly added to a node that previously lacked it; any already managed Hysteria2 entry remains usable with its original associations and intended certificate identity.

### Requirement: Retired-only Cascade protection preserves direct user lifecycle
When a node hosts zero active Entry Cascades while preserving retired `vlessRoute` marks, the profile compiler SHALL keep `outbounds[0]` set to `BLOCK`, preserve `AsIs` resolution, emit an explicit `BLOCK` rule for every retired mark before allow rules, and allow Panel direct credentials and live Exit Trunk identities without freezing per-user IDs.

#### Scenario: Newly created Panel direct user works after last Cascade removal
- **GIVEN** a node whose last Entry Cascade was removed with retired marks recorded in `cascadeRetiredRoutes`
- **WHEN** an operator creates a new direct user in the Panel without rebuilding Node profiles
- **THEN** the new user's UUIDv4 `vlessRoute` traffic (and Trojan-gRPC / Exit Trunk traffic) routes via `DIRECT` while retired marks and unknown non-UUIDv4 marks stay blocked

#### Scenario: Active-Cascade mode continues to enforce per-user lists
- **GIVEN** a node hosting at least one active Entry Cascade
- **WHEN** `validate_compiled_protected_routing` checks the compiled Config Profile
- **THEN** every `DIRECT` and cascade allow rule for non-Trojan inbounds MUST carry a non-empty per-user allow list so `cascade-only` users cannot hit `DIRECT`

#### Scenario: Retired-only compiled rules pass pinned Xray validation
- **GIVEN** a retired-only Entry Config Profile with comma-separated retired `vlessRoute` marks routed to `BLOCK` and UUIDv4 `16384-20479` marks routed to `DIRECT`
- **WHEN** the pinned Xray binary validates the compiled configuration
- **THEN** validation succeeds and routes retired marks exclusively to `BLOCK`

### Requirement: Protected routing enables routeOnly sniffing on every managed non-API inbound
Профиль SHALL использовать `routeOnly: true`, `enabled: true`, `metadataOnly: false` и `destOverride: [http, tls, quic]` на всех управляемых входах пользователей и магистрали независимо от политики. Служебный API и клиентский FakeDNS не изменяются. Нестандартный серверный FakeDNS не удаляется молча.

#### Scenario: Trunk inbound in protected mode passes validation
- **WHEN** компилируется защищённый профиль с прежним `routeOnly: false` на входе магистрали
- **THEN** все управляемые входы кроме API используют распознанное имя только для выбора маршрута, проверка защиты проходит без расширения локальных исключений для магистрали.

### Requirement: Server policy preserves inbound and subscription identity
Включение серверной политики SHALL сохранять теги и UUID клиентских входов, ключи REALITY, записи Host, данные доступа и состав подписки. При включённой политике сниффинг используется только для маршрутизации, без подмены назначения; защитные правила и служебный API сохраняются.

#### Scenario: Applying policy keeps existing client records usable
- **WHEN** политика включается на действующей ноде
- **THEN** прежняя запись клиента продолжает авторизоваться без переимпорта, её назначение не подменяется распознанным именем, а маршрут определяется действующими правами и политикой.

### Requirement: Standard node routing blocks advertising
Управляемый стандартный профиль SHALL блокировать `geosite:category-ads-all` до любого пользовательского DIRECT или магистрали, без затрагивания API/mTLS. Блокировка действует при `off` и после `routing disable`; на выходной ноде охватывает полезную нагрузку магистрали. Это доменный фильтр, не гарантия удаления рекламы с любых страниц.

#### Scenario: Advertising cannot use an otherwise allowed path
- **WHEN** рекламный домен одновременно совпадает с локальным исключением либо доступен через разрешённую магистраль
- **THEN** запрос блокируется, а нерекламное назначение сохраняет положенный маршрут.

#### Scenario: Existing nodes adopt the same standard as new nodes
- **WHEN** развёртывается новая управляемая нода или выполняется `node reapply` для действующей управляемой ноды без рекламного правила
- **THEN** данные и итоговый профиль проверяются до применения блокировки; состояние доступа, каскады и подписка сохраняются. Недоступность проверки оставляет прежний профиль, а обновление Панели не запускает скрытую миграцию.

### Requirement: Cascade profiles reuse verified server routing assets
Каскад SHALL использовать общие проверенные базы и рекламные правила ноды без собственного обновлятора. Пересборка учитывает доступность выбранного служебного выхода.

#### Scenario: Maintenance does not downgrade Cascade geodata
- **WHEN** добавляется, пересобирается или удаляется каскад
- **THEN** действующие базы не понижаются, запрет рекламы остаётся до разрешений. Серверная политика согласует расписание и существующий тег обновления с новой топологией без второго писателя.

### Requirement: Route-only sniffing on compiled Cascade Entry inbounds
When compiling a Config Profile for an active Cascade Entry node, the compiler SHALL set `sniffing.routeOnly` to `true` on managed client inbounds without adding extra Cascade inbounds, renaming existing node inbound tags (`GoWave Node <name> Profile`), or rewriting the shipped `assets/xray/*.json` template files. The shipped templates themselves carry `routeOnly: true` by default after this change; compilation applies the same rule in every mode, including `off`.

#### Scenario: Entry profile enables routeOnly sniffing while keeping standard inbound inventory
- **WHEN** a Cascade Entry Config Profile is compiled
- **THEN** all managed Entry client inbounds have `sniffing.routeOnly: true`, pre-existing inbound tags are preserved dynamically, no extra Cascade Trojan inbound is emitted, and `assets/xray/*.json` templates keep `routeOnly: true` without being modified by compilation.
