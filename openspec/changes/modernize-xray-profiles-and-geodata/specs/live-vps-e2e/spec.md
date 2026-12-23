## MODIFIED Requirements

### Requirement: Independent Optional Vision Domains
Приёмка SHALL независимо принимать `PANEL_VISION_DOMAIN` и `NODE_VISION_DOMAIN`. It SHALL verify each configured Vision certificate, inbound, Host, route and fallback only on its owning VPS. Для полной матрицы каждый сервер явно получает набор 3 или 4, для базовой пары — 1 или 2. Ошибка Vision завершает установку этого сервера. Hysteria2 использует основной сертификат.

#### Scenario: Panel-only Vision configuration
- **WHEN** только `PANEL_VISION_DOMAIN` задан для полной пары
- **THEN** только локальная нода получает Vision, всего 11 подключений; в базовой паре — 7.

#### Scenario: Node-only Vision configuration
- **WHEN** только `NODE_VISION_DOMAIN` задан для полной пары
- **THEN** только удалённая нода получает Vision, всего 11 подключений; в базовой паре — 7.

#### Scenario: Both Vision domains are configured
- **WHEN** оба домена разрешаются на соответствующие серверы и установка завершена
- **THEN** для набора 4 на каждом сервере проверены сертификат, шесть входов и Host, всего 12 подключений; для базовой пары набор 2 даёт четыре входа и восемь подключений на пару. NGINX направляет Vision на 8444, `xver: 1` ведёт к локальному HTTP на 9444 с PROXY protocol, выдаётся только сайт-прикрытие.

#### Scenario: Vision domains are unique
- **WHEN** проверяются имена обоих серверов
- **THEN** дубликат любого имени Vision с другим Vision или четырьмя основными именами и именами REALITY отклоняется до SSH и изменений.

#### Scenario: Vision certificate failure aborts the relevant host installation
- **WHEN** выпуск, выбор каталога, проверка имени или ключа Vision не удались
- **THEN** установка завершается ошибкой и откатывает свои изменения профиля, Host, сертификата, временного имени, маршрута, сайта и обработчика продления без удаления прежних ресурсов.

#### Scenario: Incomplete Vision compensation is reported, not hidden
- **WHEN** компенсация любой стороны не завершилась
- **THEN** проверяются обе стороны, журнал сохраняется, код ненулевой, очистка не получает PASS.

#### Scenario: Vision disabled preserves the four-inbound topology
- **WHEN** обе стороны полной матрицы явно используют набор 3, а базовая пара — набор 1
- **THEN** на ноде полной матрицы четыре TCP-входа и Hysteria2, пять Host и двадцать проверок двумя клиентами; на базовой паре по три входа и Host на ноду, шесть подключений и двенадцать проверок; маршрута и сертификата Vision нет. В полной матрице совместимости без Vision: Without Vision, each fresh traffic node SHALL keep all five default inbounds, including Hysteria2 using its own primary certificate.

#### Scenario: Vision port gate applies only to the Vision-enabled host
- **WHEN** Vision выбран на одном сервере
- **THEN** только там должны быть свободны 8444 и 9444, на обеих новых нодах нужен свободный UDP/443.

### Requirement: Panel API Cluster Structure Audit
Приёмка SHALL сверять через авторизованный API работающей Панели весь граф чистой пары: ноды, точный состав выбранных входов, профили, группы и все поля Host без повторов. Ожидания выводятся из плана, не из полученного ответа.

#### Scenario: Hosts present with correct node and inbound associations
- **WHEN** прочитаны Host новой пары
- **THEN** на ноду приходится 3/4/5/6 прямых Host согласно выбору, проверяются UUID, публичное имя и параметры, настроенный отпечаток REALITY, `firefox` для TLS поверх TCP и основное имя Hysteria2 с `securityLayer: TLS` без TCP-пути.

#### Scenario: Internal Squad contains all provisioned inbound UUIDs
- **WHEN** прочитан `Default MVP Squad` прямой пары
- **THEN** состав равен объединению UUID выбранных входов обеих нод без повторов.

#### Scenario: Two nodes and two config profiles with correct structure
- **WHEN** прочитаны ноды и профили
- **THEN** `local-node` на `127.0.0.1:3002` и `node-1` на `NODE_IP:3002` имеют разные UUID и профили с корректным вычисленным JSON и выбранным числом входов. Для клиента используется `NODE_DOMAIN`, не адрес управления.

### Requirement: Real Subscription Delivery and User-Agent Policy
The runner SHALL retrieve the default user's short UUID from the real Panel and fetch its Xray JSON and Mihomo YAML from public HTTPS. The runner SHALL validate both with real clients and check actual User-Agent response codes, not mocked responses. Число proxy-capable outbound и distinct proxies выводится из выбранных наборов обеих нод.

#### Scenario: Subscription rejected with absent User-Agent
- **WHEN** the runner requests `/api/sub/{shortUuid}/v2ray-json` without a User-Agent
- **THEN** it records the actual upstream response and fails if it violates the installed version's policy, including when a required 403 is absent.

#### Scenario: Proxy-capable outbounds in Xray JSON
- **WHEN** the runner classifies a fresh pair's served Xray JSON
- **THEN** для полной матрицы совместимости ten, eleven or twelve proxy outbounds match the node and transport inventory, excluding direct, block and routing-only entries; для базовой пары — шесть, семь или восемь. REALITY keeps its configured fingerprint and TLS-over-TCP keeps `firefox`; Hysteria2 is identified as a QUIC/TLS outbound.

#### Scenario: Xray JSON subscription headers and content verified
- **WHEN** the runner validates the Xray response
- **THEN** it is HTTP 200 with correct Content-Type, `Cache-Control: no-store` and mandatory headers. Address and SNI match Host readback, no server-side private secrets appear, and real `xray run -test` accepts it.

#### Scenario: Mihomo YAML subscription verified
- **WHEN** the runner validates the Mihomo response
- **THEN** it is HTTP 200 with correct Content-Type and the derived number of distinct proxies: 6, 7 or 8 for base packs or 10, 11 or 12 for the full matrix, with correct transport parameters, the configured REALITY fingerprint, `firefox` for TLS-over-TCP and `GEOIP,private,DIRECT,no-resolve`. Real `mihomo -t` accepts it.

### Requirement: Data Plane E2E Traffic Through All VPN Endpoints
The runner SHALL exercise each provisioned endpoint independently with the real pinned Xray and Mihomo clients and actual subscriptions, verifying client egress and target ingress, including UDP/443 for Hysteria2. A UDP case whose measured path is not direct SHALL be INCOMPLETE with a path reason and MUST NOT be PASS; packets reaching the other host stay FAIL. Syntax checks do not count.

#### Scenario: All active logical endpoints are exercised by both clients
- **WHEN** the runner executes the traffic phase
- **THEN** Xray and Mihomo independently test the expected endpoint inventory including Hysteria2 and use the configured REALITY fingerprint for REALITY
- **AND** для полной матрицы совместимости A fresh pair has twenty, twenty-two or twenty-four mandatory cases by Vision inbounds. Базовая пара имеет двенадцать, четырнадцать или шестнадцать обязательных проверок
- **AND** every case is measured, and `PASS` requires the measured path of its target to be direct

#### Scenario: Tunnel setup tolerates one cold resolver stall
- **WHEN** a client resolves a target without a cached answer
- **THEN** its curl connect budget is at least half of `TRAFFIC_TIMEOUT` and never below ten seconds.

#### Scenario: Clients are the cores deployed by Panel and Node
- **WHEN** the traffic phase runs
- **THEN** it exercises exactly the pinned `XRAY_CLIENT_VERSION` and `MIHOMO_CLIENT_VERSION`, without substitute binaries.

#### Scenario: Xray runtime request traverses the selected Panel endpoint
- **WHEN** real Xray sends an HTTPS request through the selected Panel subscription outbound via local SOCKS5
- **THEN** it succeeds, matches expected egress or its documented direct-egress baseline, and increases attributable Panel ingress during the request window.

#### Scenario: Mihomo runtime configuration is isolated on Control Machine
- **WHEN** the runner prepares its Mihomo config
- **THEN** it retains proxy definitions and routing rules, assigns collision-free loopback-only listeners, checks `allow-lan: false` and refuses non-loopback control binding.

#### Scenario: Mihomo runtime request traverses the selected Panel endpoint
- **WHEN** real Mihomo sends the request through the selected Panel subscription proxy
- **THEN** it succeeds with verified egress and attributable Panel ingress.

#### Scenario: Xray runtime request traverses the selected Node endpoint
- **WHEN** real Xray sends the request through the selected Node subscription outbound
- **THEN** it succeeds with expected Node egress or its documented direct-egress baseline, attributable Node ingress and no corresponding Panel ingress.

#### Scenario: Mihomo runtime request traverses the selected Node endpoint
- **WHEN** real Mihomo sends the request through the selected Node subscription proxy
- **THEN** it succeeds with verified egress, attributable Node ingress and no corresponding Panel ingress.

#### Scenario: Staging and public CA chains are both trusted without bypass
- **WHEN** Python, curl, Xray and Mihomo perform TLS requests in staging mode
- **THEN** the scoped trust configuration validates a Let's Encrypt Staging endpoint and ordinary public CA endpoint, rejects an untrusted CA, and does not use `allowInsecure` or `skip-cert-verify`.

#### Scenario: Xray TLS outbounds carry explicit Staging trust anchors
- **WHEN** the runner prepares a TLS Xray outbound in staging mode
- **THEN** it adds a `usage: verify` certificate entry for each pinned Staging root, leaves REALITY untouched, and never injects those anchors in production mode.

#### Scenario: Staging CA material is pinned and reproducible
- **WHEN** staging preflight loads the trust material from `tools/certs/letsencrypt-staging/`
- **THEN** exactly the four official self-signed roots match their individual DER SHA-256 pins, no intermediate is trusted or downloaded, and mismatch or absence fails before remote mutation.

#### Scenario: Production mode does not add Staging roots to trust
- **WHEN** production trust is configured
- **THEN** the bundle includes complete public roots, omits Staging roots and rejects Staging-only chains.

#### Scenario: Ingress evidence is ambiguous
- **WHEN** background traffic makes ingress attribution ambiguous
- **THEN** that case is `INCOMPLETE`, not `PASS`
- **AND** a case whose captured packets came only from an address other than the one the target reports for the runner's SSH session is `INCOMPLETE` with the path reason, and the observed address is recorded

#### Scenario: Data Plane is explicitly disabled
- **WHEN** traffic verification or mandatory Mihomo testing is disabled
- **THEN** skipped cases are recorded as `SKIP` and overall status cannot be `PASS`; with remaining phases passing it is `INCOMPLETE`.

#### Scenario: One or more mandatory runtime cases fail
- **WHEN** any mandatory Xray or Mihomo runtime case fails on a direct path
- **THEN** the corresponding case and overall status are `FAIL`
- **AND** a case recorded `INCOMPLETE` for its path is not a failure of the product and does not by itself make the phase `FAIL`

#### Scenario: A UDP case on a path that is not ours is unmeasured
- **GIVEN** the measured path of the case's target is `blocked`, `relayed`, `undetermined` or `unknown`
- **WHEN** the case's transport is UDP
- **THEN** a `blocked` case is recorded `INCOMPLETE` with `udp_path_blocked` and no client request is issued for it
- **AND** a `relayed`, `undetermined` or `unknown` case is run and recorded `INCOMPLETE` with its own reason whether the request succeeded or failed
- **AND** a case whose packets reached the other host is `FAIL` regardless of the path verdict

#### Scenario: An unmeasured traffic phase is re-measurable
- **GIVEN** a traffic phase recorded `INCOMPLETE` whose non-`PASS` cases carry only path reasons
- **WHEN** the operator re-runs that phase against the same run id, commit and configuration fingerprint
- **THEN** the phase runs again and replaces its record, so a recovered path yields a measured verdict
- **AND** a phase recorded `PASS` or `FAIL`, or a run identity that does not match, is still refused

### Requirement: Result Status Semantics
The runner SHALL use only `PASS`, `FAIL`, `SKIP`, `NOT_RUN`, `PARTIAL`, `INCOMPLETE` and `TEARDOWN_FAILED`. `PASS` requires every mandatory phase, all inventory-derived runtime cases, verified temporary SSH-key cleanup and the declared teardown. `SKIP` and `NOT_RUN` are non-passing. CI artifacts SHALL omit raw short UUIDs.

#### Scenario: PASS requires all active Data Plane runtime cases
- **WHEN** a fresh pair without Vision has failing runtime cases but other phases pass
- **THEN** overall status is `FAIL`, and `result.json` identifies the individual failures among двенадцати обязательных проверок базовой пары (набор 1); для полной матрицы (наборы 3/4) — среди двадцати, двадцати двух или двадцати четырёх проверок.

#### Scenario: Vision-enabled PASS requires all active runtime cases
- **WHEN** one or both Vision domains are configured and any active runtime case fails
- **THEN** overall status is `FAIL`; both `result.json` and JUnit XML identify the failed cases individually. Базовая пара с Vision на одной стороне имеет четырнадцать проверок, на обеих — шестнадцать; полная матрица — двадцать две или двадцать четыре.

#### Scenario: result.json schema fields present
- **WHEN** a completed test run writes `result.json`
- **THEN** it contains `test_run_id`, `repository_commit`, `started_at`, `finished_at`, `control_machine`, `panel`, `node`, `trust`, `results`, `traffic` and `overall`. Preserve platform, software version, installed-artifact and Node installer provenance, egress, trust and mandatory phase evidence. Traffic records every provisioned protocol, including Hysteria2, by node and Xray/Mihomo result. No secret, raw short UUID, subscription body or private key is included.

## ADDED Requirements

### Requirement: Базовая пара проверяется дополнительно к полной матрице
Приёмка SHALL отдельно от полной матрицы проверять наборы 1 и 2 через реальные подписки и оба закреплённых клиента, включая подтверждение входа, выхода и UDP Hysteria2. Отсутствие ожидаемой записи не уменьшает расчётный объём проверки.

#### Scenario: Умолчания новой установки
- **WHEN** две новые ноды принимают набор 1 по умолчанию
- **THEN** ожидаются шесть подключений и 12 проверок; добавление Vision на одной стороне даёт семь и 14, на обеих — восемь и 16. Пропущенная проверка исключает PASS. Полные 20/22/24 проверки выполняются отдельно с явно выбранной совместимостью. Максимум на ноду — шесть прямых транспортов, на каскад — пять: Trojan gRPC доступен только напрямую.
