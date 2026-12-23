## MODIFIED Requirements

### Requirement: Optional Native VLESS TLS Vision Profile
Для расширенного набора нода SHALL принимать VLESS TLS Vision с `xtls-rprx-vision` через NGINX Stream TCP/443 на 127.0.0.1:8444 с отдельным `vision_domain`.

#### Scenario: Optional VLESS TLS Vision provisioning with 3rd domain
- **WHEN** выбран расширенный набор и задан отдельный домен
- **THEN** Let's Encrypt выдаёт сертификат Vision, NGINX передаёт соединение в Xray с `acceptProxyProtocol: true`, Xray завершает TLS, обычный запрос уходит на 127.0.0.1:9444. Добавляются ровно один вход и один Host.

#### Scenario: Default provisioning without optional Vision
- **WHEN** выбран базовый набор без Vision
- **THEN** создаются три входа и Host либо пять с совместимостью, включая Hysteria2, без сертификата, маршрута и сайта Vision.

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

### Requirement: Formal Scope Boundaries for Auxiliary Protocols
Установщик SHALL включать нативный Hysteria2 независимо от Vision на новых нодах и не устанавливать AmneziaWG.

#### Scenario: Rejection of deferred non-MVP protocol options
- **WHEN** проверяется новый профиль
- **THEN** присутствуют только входы выбранного набора, Vision только с третьим доменом, AmneziaWG отсутствует.

### Requirement: Protected routing enables routeOnly sniffing on every managed non-API inbound
Профиль SHALL использовать `routeOnly: true`, `enabled: true`, `metadataOnly: false` и `destOverride: [http, tls, quic]` на всех управляемых входах пользователей и магистрали независимо от политики. Служебный API и клиентский FakeDNS не изменяются. Нестандартный серверный FakeDNS не удаляется молча.

#### Scenario: Trunk inbound in protected mode passes validation
- **WHEN** компилируется защищённый профиль с прежним `routeOnly: false` на входе магистрали
- **THEN** все управляемые входы кроме API используют распознанное имя только для выбора маршрута, проверка защиты проходит без расширения локальных исключений для магистрали.

### Requirement: Route-only sniffing on compiled Cascade Entry inbounds
When compiling a Config Profile for an active Cascade Entry node, the compiler SHALL set `sniffing.routeOnly` to `true` on managed client inbounds without adding extra Cascade inbounds, renaming existing node inbound tags (`GoWave Node <name> Profile`), or rewriting the shipped `assets/xray/*.json` template files. The shipped templates themselves carry `routeOnly: true` by default after this change; compilation applies the same rule in every mode, including `off`.

#### Scenario: Entry profile enables routeOnly sniffing while keeping standard inbound inventory
- **WHEN** a Cascade Entry Config Profile is compiled
- **THEN** all managed Entry client inbounds have `sniffing.routeOnly: true`, pre-existing inbound tags are preserved dynamically, no extra Cascade Trojan inbound is emitted, and `assets/xray/*.json` templates keep `routeOnly: true` without being modified by compilation.

### Requirement: Cascade profiles reuse verified server routing assets
Каскад SHALL использовать общие проверенные базы и рекламные правила ноды без собственного обновлятора. Пересборка учитывает доступность выбранного служебного выхода.

#### Scenario: Maintenance does not downgrade Cascade geodata
- **WHEN** добавляется, пересобирается или удаляется каскад
- **THEN** действующие базы не понижаются, запрет рекламы остаётся до разрешений. Серверная политика согласует расписание и существующий тег обновления с новой топологией без второго писателя.
