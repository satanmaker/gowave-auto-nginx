## MODIFIED Requirements

### Requirement: Disposable Environment Gate

До установки исполнитель SHALL собрать на каждой цели исходный манифест: службы systemd, слушатели, правила межсетевого экрана, каталоги GoWave, пакеты, sysctl, подкачка, использование файловых систем и состояние сертификатов. Если одноразовость хотя бы одной цели не подтверждена, обнаружены каталоги GoWave, работающие службы GoWave или конфликт портов, исполнитель SHALL остановиться до первого удалённого изменения и предъявить доказательства отказа.

#### Scenario: Clean VPS passes baseline gate

- **GIVEN** a VPS with fresh OS, no running GoWave services, and no listening processes on required ports
- **WHEN** the runner performs baseline inspection over SSH
- **THEN** the VPS passes the disposable gate, baseline manifest is recorded, and installation in full mode proceeds only after every target passes

#### Scenario: Contaminated VPS blocked before modification

- **GIVEN** a VPS with an existing GoWave installation or a listener on port 443
- **WHEN** the runner performs baseline inspection
- **THEN** the runner terminates before any remote command that modifies system state, records the rejection
  reason in `result.json`, and sets overall status to `FAIL`

### Requirement: Preflight SSH Trust and DNS Verification

До установки исполнитель SHALL проверить SSH и DNS всех целей. До первой аутентификации ключи SSH всех серверов MUST быть независимо подтверждены и закреплены в `known_hosts`; автоматическое доверие `ssh-keyscan` запрещено. Минимум два независимых резолвера должны подтвердить соответствие A-записи каждого домена IP его VPS. Неразрешимое имя или неверная A-запись останавливают предварительную проверку до любой удалённой команды.

#### Scenario: SSH host key not pre-pinned

- **GIVEN** a VPS whose SSH host key is absent from the configured `known_hosts` file
- **WHEN** the runner performs SSH preflight check
- **THEN** the runner terminates before any remote modification with a message identifying the missing key

#### Scenario: DNS A-record points to wrong IP

- **GIVEN** `PANEL_PANEL_DOMAIN` resolves to an IP other than `PANEL_IP`
- **WHEN** DNS preflight check is performed
- **THEN** the runner terminates before connecting to any VPS and records the DNS mismatch in the report

#### Scenario: Published AAAA is rejected when IPv6 testing is disabled

- **GIVEN** any configured FQDN returns one or more AAAA records while ENABLE_IPV6=false
- **WHEN** DNS preflight validates the complete A/AAAA/CNAME answers
- **THEN** preflight rejects the configuration before remote mutation; the runner MUST NOT silently ignore IPv6 addresses because IPv6 traffic checks are disabled

#### Scenario: Private or reserved IP rejected

- **GIVEN** any target IP (including `PANEL_IP` or `NODE_IP`) is set to a loopback, RFC-1918 private, link-local, multicast,
  or documentation range address (e.g., `203.0.113.0/24`)
- **WHEN** config validation runs
- **THEN** the runner terminates immediately with an error identifying the disallowed address

#### Scenario: IPv6 AAAA records verified when enabled

- **GIVEN** `ENABLE_IPV6=true` is configured and DNS preflight runs
- **WHEN** DNS verification checks AAAA records for each required domain
- **THEN** every domain has an AAAA record resolving to the expected VPS IPv6 address; any missing or wrong
  AAAA record causes preflight failure before any remote command

#### Scenario: Published AAAA records cannot bypass IPv6 verification

- **GIVEN** any configured Panel, REALITY, or independently configured Vision FQDN publishes an AAAA record
- **WHEN** preflight validates DNS and the listener/firewall policy
- **THEN** with ENABLE_IPV6=false preflight fails before remote modification; with ENABLE_IPV6=true,
  every AAAA answer from each independent resolver matches only the configured VPS IPv6 address and the
  corresponding listener/firewall checks are mandatory. Extra or conflicting address answers fail preflight.

### Requirement: Target Address, Domain, and SSH Identity Safety

Исполнитель SHALL требовать разные публичные IPv4 для всех VPS истории: по умолчанию пара, в общем пути три, временно четыре для каскадов 1 → 2 и 2 → 1 с отдельной Панелью. Все обязательные имена Панели, NGINX и REALITY и каждое заданное имя Vision глобально уникальны. На каждой цели нужен `root`: в v1 установщики не поддерживают `sudo`. Проверки обязательны до блокировок и любых удалённых изменений.

#### Scenario: Panel and Node target addresses must differ

- **GIVEN** any two addresses, including `PANEL_IP` and `NODE_IP`, contain the same IPv4 address
- **WHEN** configuration preflight validates target identity
- **THEN** preflight fails before SSH mutation or lock acquisition; the runner does not treat two ports on one public address as two independently verified VPS instances

#### Scenario: Mandatory domains are pairwise unique

- **GIVEN** the mandatory primary and REALITY domains of all targets (four for the pair) are configured
- **WHEN** configuration preflight validates the FQDNs
- **THEN** all names are distinct; duplicates fail preflight before SSH

#### Scenario: Non-root SSH account is rejected in v1

- **GIVEN** any SSH login, including `PANEL_SSH_USER` or `NODE_SSH_USER`, is not `root`
- **WHEN** configuration or read-only SSH preflight validates execution identity
- **THEN** preflight fails before remote lock acquisition or any mutation; no implicit `sudo` fallback is attempted

### Requirement: Independent Optional Vision Domains
Приёмка SHALL независимо принимать `PANEL_VISION_DOMAIN` и `NODE_VISION_DOMAIN`, а также Vision каждой дополнительной ноды. It SHALL verify each configured Vision certificate, inbound, Host, route and fallback only on its owning VPS. Для полной матрицы каждая нода явно получает набор 3 или 4, для базовой пары — 1 или 2. Ошибка Vision завершает установку этого сервера. Hysteria2 использует основной сертификат.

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
- **WHEN** проверяются имена всех серверов
- **THEN** дубликат любого имени Vision с другим Vision или любым основным именем или именем REALITY (четыре таких имени в паре) отклоняется до SSH и изменений.

#### Scenario: Vision certificate failure aborts the relevant host installation
- **WHEN** выпуск, выбор каталога, проверка имени или ключа Vision не удались
- **THEN** установка завершается ошибкой и откатывает свои изменения профиля, Host, сертификата, временного имени, маршрута, сайта и обработчика продления без удаления прежних ресурсов.

#### Scenario: Incomplete Vision compensation is reported, not hidden
- **WHEN** компенсация любой стороны не завершилась
- **THEN** проверяются все цели, журнал сохраняется, код ненулевой, очистка не получает PASS.

#### Scenario: Vision disabled preserves the four-inbound topology
- **WHEN** обе стороны полной матрицы явно используют набор 3, а базовая пара — набор 1
- **THEN** на ноде полной матрицы четыре TCP-входа и Hysteria2, пять Host и двадцать проверок двумя клиентами; на базовой паре по три входа и Host на ноду, шесть подключений и двенадцать проверок; маршрута и сертификата Vision нет. В полной матрице совместимости без Vision: Without Vision, each fresh traffic node SHALL keep all five default inbounds, including Hysteria2 using its own primary certificate.

#### Scenario: Vision port gate applies only to the Vision-enabled host
- **WHEN** Vision выбран на одном сервере
- **THEN** только там должны быть свободны 8444 и 9444, на каждой новой ноде нужен свободный UDP/443.

### Requirement: Distributed Node VPS Deployment Verification

After each remote addition (`gowave-auto.sh node add node-1` for the first), the runner SHALL verify successful registration,
pinned SSH host identity, active Node services, valid certificates, passing `nginx -t`, and absence of
`SECRET_KEY` from the complete Panel-side descendant argv trace covering both `execve` and `execveat`.
This trace does not observe remote Node processes beyond the SSH boundary.

#### Scenario: SECRET_KEY is absent from a complete process argv trace

- **GIVEN** `gowave-auto.sh node add` is executing the SSH remote deployment on Panel
- **WHEN** the runner traces the local Panel-side descendant process tree (including the local SSH client)
  with
  `strace -f -v -s N -e trace=execve,execveat`, where `N=32 * os.sysconf("SC_PAGE_SIZE")`
- **THEN** the observer exits successfully, every `argv` vector and string is complete, the scanner parses
  escaped argv bytes and finds no exact or known encoded `SECRET_KEY` value; only this complete observation
  can PASS. The raw `envp` emitted by `-v` is discarded and MUST NOT enter reports or logs.

#### Scenario: Long argv string is not truncated

- **GIVEN** a test helper performs both `execve` and `execveat` with a sentinel embedded after byte 32
  of an argument
- **WHEN** the argv observer acceptance test runs with the computed positive `-s` limit
- **THEN** the complete sentinel is present in each corresponding parsed argument; a missing or truncated
  sentinel makes observer acceptance FAIL and the live observation INCOMPLETE

#### Scenario: Later argv elements are not abbreviated

- **GIVEN** a test helper performs both `execve` and `execveat` with at least 128 argv elements and places
  a sentinel only in the final element
- **WHEN** the argv observer runs with `-v` / `--no-abbrev`
- **THEN** the parser receives all 128 or more argv elements in order, including the complete final sentinel,
  and no strace omission marker. Any omitted element or ambiguous parse makes acceptance FAIL and the live
  observation INCOMPLETE

#### Scenario: Node registered and connected in Panel

- **GIVEN** Node deployment completed with exit code 0
- **WHEN** the runner polls `GET /api/nodes` with bounded timeout up to `NODE_READY_TIMEOUT`
- **THEN** the planned node with its own name and address (`node-1` and `NODE_IP` for the first) and port `3002` appears with `isConnected: true`

#### Scenario: Node deployment details verified

- **GIVEN** Node deployment completed with exit code 0
- **WHEN** the runner audits the Node state
- **THEN** installer commit matches configuration; Node binary version matches `GOWAVE_NODE_VERSION`;
  deploy hook exists and is executable; cover-reality assets are present with SHA256 matching transmitted
  payload; `nginx -t` passes on Node

### Requirement: Public mTLS Control Plane Verification (Panel → Node)

The runner SHALL verify public mTLS 1.3 control-plane connectivity from Panel to each remote Node:3002 using
credentials extracted via `modules/node.sh:extract_secret_key` on Panel. All Node:3002 probes MUST originate
from Panel. The runner SHALL independently report cryptographic validation, TLS handshake, HTTP health, and
authenticated Panel connectivity using existing verifier markers.

#### Scenario: Existing verifier succeeds with valid credentials

- **GIVEN** Node is deployed and `gowave-node.service` is active
- **WHEN** Panel obtains the already-Base64-encoded value from `modules/node.sh:extract_secret_key` and runs
  `modules/verify_node_mtls.py --host NODE_IP --port 3002 --mode full` with that value unchanged on stdin
- **THEN** the verifier performs exactly one Base64 decode and emits `Payload cryptographic verification PASSED` before the socket attempt, then (on a successful handshake) `Handshake SUCCESS: TLSv1.3 negotiated` and `Node response: <status line>`; the runner MUST NOT Base64-encode the extractor output again and records these exact observations without logging the payload or derived SNI

#### Scenario: HTTP 200 is distinguished from HTTP 401

- **GIVEN** TLS 1.3 and the HKDF-derived SNI handshake succeeded
- **WHEN** the Node health endpoint responds
- **THEN** HTTP 200 sets `NODE_HTTP_HEALTH_PASS`; HTTP 401 records `MTLS_HANDSHAKE_PASS` but does NOT set HTTP health or authenticated control-plane success

#### Scenario: Panel-to-Node authenticated connectivity is independently verified

- **GIVEN** the local mTLS verifier completed
- **WHEN** the runner checks the real Panel's node state and authenticated connectivity through the documented Panel API
- **THEN** `PANEL_NODE_AUTH_PASS` is set only when the Panel reports the Node connected; a local 401 response MUST NOT be treated as proof of Panel authentication

#### Scenario: Untrusted client certificate rejected by Node

- **GIVEN** Node is active and Panel can reach Node:3002
- **WHEN** Panel attempts TLS 1.3 with a self-signed client certificate not issued by the GoWave CA
- **THEN** Node rejects the client certificate during handshake and no HTTP handler is reached

#### Scenario: Absent client certificate rejected by Node

- **GIVEN** Node requires mTLS
- **WHEN** Panel attempts TLS 1.3 without presenting a client certificate
- **THEN** Node rejects the handshake before the HTTP handler

#### Scenario: Mismatched client certificate and private key is classified as local failure

- **GIVEN** the runner pairs a valid client certificate with a different private key
- **WHEN** the existing `validate_payload_crypto()` validation path compares the certificate public key with the private key's derived public key through OpenSSL
- **THEN** local cryptographic validation fails before any socket is opened; the runner records a client-side validation failure, not a remote Node handshake rejection

#### Scenario: Untrusted Node CA is classified as client-side server verification failure

- **GIVEN** the runner has already derived the valid HKDF SNI and has a valid client certificate/key
- **WHEN** Panel connects with that same SNI and client identity but replaces only its server-trust store with one that does not contain the GoWave CA
- **THEN** Panel rejects the Node certificate during server-certificate validation; the test isolates trust failure without changing SNI or client identity and is not reported as Node rejecting the client

#### Scenario: Wrong SNI routing is measured without assuming a TLS alert

- **GIVEN** the valid derived SNI and normal connection pass
- **WHEN** Panel connects using a deliberately incorrect SNI
- **THEN** the runner records the actual NGINX/default-route and TLS outcome; it MUST NOT assume that every wrong SNI necessarily produces a TLS handshake failure

### Requirement: Panel API Cluster Structure Audit
Приёмка SHALL сверять через авторизованный API работающей Панели весь граф текущего состояния стенда: ноды, точный состав выбранных входов, профили, группы и все поля Host без повторов. Ожидания выводятся из плана, не из полученного ответа.

#### Scenario: Hosts present with correct node and inbound associations
- **WHEN** прочитаны Host всех нод чистого стенда
- **THEN** на ноду приходится 3/4/5/6 прямых Host согласно выбору, проверяются UUID, публичное имя и параметры, настроенный отпечаток REALITY, `firefox` для TLS поверх TCP и основное имя Hysteria2 с `securityLayer: TLS` без TCP-пути.

#### Scenario: Internal Squad contains all provisioned inbound UUIDs
- **WHEN** прочитан `Default MVP Squad` прямых подключений
- **THEN** состав равен объединению UUID выбранных входов всех предусмотренных нод без повторов.

#### Scenario: Two nodes and two config profiles with correct structure
- **WHEN** прочитаны ноды и профили пары
- **THEN** `local-node` на `127.0.0.1:3002` и `node-1` на `NODE_IP:3002` имеют разные UUID и профили с корректным вычисленным JSON и выбранным числом входов. Для клиента используется `NODE_DOMAIN`, не адрес управления.
- **AND** в расширенном составе те же проверки выполняются для каждой ноды по её роли, имени и адресу; у отдельной Панели нет локальной ноды.

### Requirement: Real Subscription Delivery and User-Agent Policy
The runner SHALL retrieve the default user's short UUID from the real Panel and fetch its Xray JSON and Mihomo YAML from public HTTPS. The runner SHALL validate both with real clients and check actual User-Agent response codes, not mocked responses. Число proxy-capable outbound и distinct proxies выводится из выбранных наборов всех нод и прав пользователя по плану, не из ответа.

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
- **THEN** it is HTTP 200 with correct Content-Type and the derived number of distinct proxies (for a pair: 6, 7 or 8 for base packs or 10, 11 or 12 for the full matrix), with correct transport parameters, the configured REALITY fingerprint, `firefox` for TLS-over-TCP and `GEOIP,private,DIRECT,no-resolve`. Real `mihomo -t` accepts it.

### Requirement: UFW Firewall Isolation Verification

The runner SHALL verify isolation of TCP/3002 on Panel and each Node. A timeout alone is not sufficient evidence of UFW DROP. Each negative probe MUST be paired with a known-good positive probe to establish that the listener and route are functional. The runner SHALL inspect the effective UFW rules and, where available, rule counters or packet capture evidence on the target VPS.

#### Scenario: Node allows Panel and blocks Control Machine

- **GIVEN** Node is active and a positive mTLS probe from Panel succeeds
- **WHEN** the runner records the source address seen by Node for that successful connection and then probes Node:3002 from Control Machine
- **THEN** the observed Panel source address matches the effective UFW allow rule; the Control Machine probe is blocked; and Node-side UFW rule/counter or packet trace confirms the DROP path. The Node MUST also observe the actual source address of the Control Machine probe and prove it differs from the allowed Panel source. If the two source addresses are equal, this negative probe is `INCOMPLETE`, not a firewall PASS; a distinct external probe vantage is required

#### Scenario: Negative probe is not misclassified

- **GIVEN** a Control Machine connection to Node:3002 fails
- **WHEN** the runner evaluates the result
- **THEN** `Connection refused`, route failure, DNS failure, or timeout without a successful Panel control probe and Node-side firewall evidence MUST NOT count as firewall PASS; ambiguous evidence is `INCOMPLETE`

#### Scenario: Panel local and external access are distinguished

- **GIVEN** Panel Node is listening on loopback port 3002 and external isolation is configured
- **WHEN** the runner probes loopback from Panel and the public endpoint from Control Machine
- **THEN** loopback succeeds; the external probe is blocked; and the DROP rule/counter or packet trace is
  collected on Panel itself. Node-side evidence MUST NOT be used to prove Panel firewall behavior.

#### Scenario: IPv6 firewall isolation checked when enabled

- **GIVEN** `ENABLE_IPV6=true` and valid AAAA routing are configured
- **WHEN** runner repeats the positive and negative probes over IPv6
- **THEN** the observed IPv6 source address matches the allowlist and the allowed Panel probe succeeds;
  the Control Machine probe is blocked with DROP evidence collected on the VPS being tested (Panel or Node).

### Requirement: NGINX SNI Routing and REALITY Cover Verification

The runner SHALL verify NGINX Stream routing behavior on port 443 for Panel and each Node. Expected
routing: Panel/Node SNI → `127.0.0.1:7443`; Reality SNI → `127.0.0.1:8443`; optional Vision SNI →
`127.0.0.1:8444`; default (unknown SNI) → `127.0.0.1:8443`. Generated NGINX config SHALL pass `nginx -t`.
Cover-reality assets and fallbacks SHALL be present and PROXY protocol SHALL be correctly forwarded.

#### Scenario: Panel HTTPS accessible with correct SNI

- **GIVEN** Panel NGINX is active and TLS certificate for `PANEL_PANEL_DOMAIN` is installed
- **WHEN** HTTPS connection is made to `PANEL_IP:443` with SNI `PANEL_PANEL_DOMAIN`
- **THEN** TLS terminates correctly, certificate is for the expected domain, Panel API health endpoint responds

#### Scenario: REALITY cover does not leak GoWave API content

- **GIVEN** REALITY cover site is installed
- **WHEN** an HTTPS request is made to the cover endpoint with the REALITY domain SNI
- **THEN** the response contains the cover-reality site content, not GoWave Panel API responses or admin routes

#### Scenario: REALITY fallback and cover-reality assets present

- **GIVEN** NGINX is active on Panel or Node with REALITY SNI configured
- **WHEN** runner connects with the REALITY SNI but invalid REALITY client parameters and checks asset presence
- **THEN** REALITY fallback returns a cover site response; a unique cover-reality site marker file is accessible;
  unknown SNI routes per NGINX + Xray REALITY fallback logic without returning GoWave API content

#### Scenario: Optional Vision SNI routing and cover fallback

- **GIVEN** a Vision domain is configured on the target and NGINX Stream is active
- **WHEN** runner connects with vision domain SNI using a non-VLESS HTTP probe
- **THEN** traffic routes to loopback port 8444 and falls back to loopback port 9444 returning cover site content via PROXY protocol

### Requirement: Data Plane E2E Traffic Through All VPN Endpoints
The runner SHALL exercise each provisioned endpoint independently with the real pinned Xray and Mihomo clients and actual subscriptions, verifying client egress and target ingress, including UDP/443 for Hysteria2. A UDP case whose measured path is not direct SHALL be INCOMPLETE with a path reason and MUST NOT be PASS; packets reaching any unintended host stay FAIL. Syntax checks do not count.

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
- **AND** a case whose packets reached any unintended host is `FAIL` regardless of the path verdict

#### Scenario: An unmeasured traffic phase is re-measurable
- **GIVEN** a traffic phase recorded `INCOMPLETE` whose non-`PASS` cases carry only path reasons
- **WHEN** the operator re-runs that phase against the same run id, commit and configuration fingerprint
- **THEN** the phase runs again and replaces its record, so a recovered path yields a measured verdict
- **AND** a phase recorded `PASS` or `FAIL`, or a run identity that does not match, is still refused

### Requirement: Teardown Policy Enforcement

The runner SHALL accept one mutually exclusive `TEST_TEARDOWN_POLICY`: `PRESERVE` (default) or
`RESTORE_SNAPSHOT` with separate operator consent for the entire target set. `DESTROY` and invalid restore configurations fail preflight before remote modification.
Teardown is reported separately from test outcome; overall `PASS` requires the selected policy to complete.

#### Scenario: Destroy policy rejected before the run starts

- **GIVEN** `TEST_TEARDOWN_POLICY=DESTROY`
- **WHEN** configuration preflight validates the teardown policy
- **THEN** preflight fails before any remote modification and records that destruction is unsupported in v1

#### Scenario: Preserve policy after success or failure

- **GIVEN** `TEST_TEARDOWN_POLICY=PRESERVE`
- **WHEN** the test run completes with any test outcome
- **THEN** diagnostics are collected and temporary access revocation verified on every target, the actual test outcome is retained, and teardown is recorded separately as
  `PASS`; `PRESERVE` itself does not uninstall, restore, reimage, or destroy any VPS, so product mutations made by
  the test run remain in place and the next run requires operator re-image or verified snapshot restoration

Парные заголовки требований и сценариев (`both restored resources`, `remote lock pair`, `Pair-Wide Run Locking` и другие) сохранены как исторические идентификаторы `MODIFIED`. Они не ограничивают восстановление и блокировки двумя целями: применяется весь состав плана. Только схема 1 предназначена исключительно для пары.

#### Scenario: Snapshot restore hook configuration and protocol are validated

- **GIVEN** `TEST_TEARDOWN_POLICY=RESTORE_SNAPSHOT`
- **WHEN** configuration preflight validates the teardown policy
- **THEN** explicit consent, snapshot IDs for every planned VPS (`panel`: `PANEL_IP` → `PANEL_SNAPSHOT_ID`, `node`: `NODE_IP` → `NODE_SNAPSHOT_ID`, `exit`: `EXIT_IP` → `EXIT_SNAPSHOT_ID` whenever `EXIT_IP` is set, `extra`: `EXTRA_IP` → `EXTRA_SNAPSHOT_ID` for the temporary fourth VPS), an absolute `SNAPSHOT_RESTORE_HOOK` path,
  and `SNAPSHOT_RESTORE_HOOK_SHA256` MUST be supplied; the hook MUST be an absolute path to a non-symlink regular executable owned by the
  runner user or root, not group/world-writable, and its digest MUST match before the run and immediately before execution. Missing or invalid values fail
  preflight before remote modification.

- **AND** для любого состава до удалённых изменений отклоняются повторные ключи, псевдонимы `NODE_2_*`/`NODE_3_*`, лишние цели, пустые, повторные или не привязанные к адресу плана ID. Перед вызовом `restore` для каждой роли обязательны проверенный клиент SSH и сохранённый исходный манифест; при их отсутствии или изменении согласованного соответствия ролей, адресов и снимков программа не вызывается, итог — `TEARDOWN_FAILED`.

#### Scenario: Restore hook receives a versioned request and returns both restored resources

- **GIVEN** preflight accepted all snapshot IDs and the SHA256-pinned external restore hook
- **WHEN** for a pair teardown invokes the hook directly without a shell, passing JSON on stdin
- **THEN** the request contains `schema_version: 1`, `action: "restore"`, `test_run_id`, and
  `panel`/`node` objects containing `address` and `snapshot_id`; the hook exits zero and returns valid
  JSON with `schema_version: 1`, `status: "RESTORED"`, and matching `snapshot_id` plus `restored: true`
  for both hosts. Hook execution is bounded by `RESTORE_TIMEOUT`.

#### Scenario: Восстановление трёх или четырёх целей

- **WHEN** выбран `RESTORE_SNAPSHOT` для расширенного состава
- **THEN** до установки таймера, ключа или любых иных изменений исполнитель сверяет весь состав с планом: `panel`, `node`, `exit` и только для четырёх целей `extra`. Это постоянные роли серверов, не направления трафика. Для каждой нужны уникальный адрес и ровно один непустой ID собственного снимка. Неполная запись или `EXTRA_IP` без `EXIT_IP` исключают запуск.
- **AND** до этих изменений проверенная по SHA256 программа без восстановления сверяет принадлежность и доступность снимков у поставщика: запрос схемы 2 на stdin с `action: "validate"`, `test_run_id` и `targets` требует в пределах `RESTORE_TIMEOUT` нулевого кода, JSON схемы 2 со статусом `VALIDATED`, тем же `test_run_id` и точным повтором проверенных `targets`. Любое отклонение останавливает запуск на всех целях; переход к схеме 1 запрещён. Для пары такой вызов не нужен.
- **AND** при восстановлении действуют те же вызов, поля действия, идентификатор прогона, ограничения и статус, но `schema_version: 2` и вместо пары — `targets` по уникальным ролям с `address` и `snapshot_id` каждой цели из проверенной конфигурации. Ответ той же версии содержит точный состав, совпадающие адреса и ID и `restored: true` для каждой цели. Частичный ответ или схема 1 означают `TEARDOWN_FAILED`.

#### Scenario: Snapshot restore reacquires the remote lock pair before baseline verification

- **GIVEN** snapshot restoration has rebooted one or more VPS; the original lock-holder session on a non-rebooted host may still be alive
- **WHEN** all restored VPS become reachable again
- **THEN** the runner explicitly closes/releases all original holder sessions (including any surviving session), confirms termination, then reacquires the full set of fresh locks in deterministic address order before validating saved run identity and the clean baseline. It never acquires a replacement lock while its own previous holder may still own that host lock. If another controller acquires any lock during the release/reacquisition window, any lock already reacquired is released and teardown becomes `TEARDOWN_FAILED`; failure to reacquire, identity mismatch, or baseline mismatch also yields `TEARDOWN_FAILED`, never `PASS`

#### Scenario: Single-host snapshot reboot does not self-deadlock lock reacquisition

- **GIVEN** only Panel (or only Node) is rebooted by the restore hook and the remaining VPS stay online with their original SSH lock-holder sessions
- **WHEN** all hosts become reachable and the runner prepares the post-restore baseline check
- **THEN** it closes/releases all surviving old holders before acquiring the full set again; the test proves no self-deadlock, all locks are held during baseline verification, and a competing controller winning any lock causes safe `TEARDOWN_FAILED`

#### Scenario: Snapshot restore hook success requires baseline verification

- **GIVEN** the restore hook returns valid `RESTORED` JSON with matching IDs and the runner has reacquired all remote locks
- **WHEN** the runner recollects the Phase 0 baseline manifest while holding all locks
- **THEN** каждая цель снова проходит проверку одноразовой среды; для её роли, адреса и закреплённой идентичности SSH сверены все обязательные поля исходного состояния, включая каждый изменяемый путь и владельца, с собственным манифестом до установки. Недоступность хотя бы одной цели в отведённый срок, неполные данные или расхождение означают `TEARDOWN_FAILED`. Ответ `RESTORED` без этой проверки не даёт `PASS`.

#### Scenario: Snapshot restore hook does not restore both hosts

- **GIVEN** preflight accepted the SHA256-pinned restore hook and all snapshot IDs
- **WHEN** the hook times out, exits nonzero, returns invalid/mismatched JSON, or restored VPS fail the baseline check
- **THEN** teardown is `TEARDOWN_FAILED`; neither test nor teardown status may be represented as overall `PASS`

### Requirement: Pair-Wide Run Locking

The runner SHALL prevent concurrent mutating runs against any planned target VPS, including runs started from
different Control Machines. It SHALL use a local process lock as a fast guard and authoritative kernel locks
on Panel and every Node (including temporary targets), held for the complete mutating operation. Remote locks SHALL be acquired in
deterministic address order and MUST be held through dedicated SSH lock-holder sessions.

#### Scenario: A second Control Machine cannot acquire an occupied VPS

- **GIVEN** one runner holds the authoritative remote lock on any planned target VPS
- **WHEN** another runner attempts a run against the same Panel or any shared Node from another Control Machine
- **THEN** it fails before remote modification and releases any partial set; a lock-file's mere existence is not treated as ownership

#### Scenario: Loss of a remote lock-holder session fails closed

- **GIVEN** a mutating run holds all remote locks
- **WHEN** any SSH lock-holder session is lost
- **THEN** the runner stops starting mutating phases, records `INCOMPLETE`, and MUST NOT resume until it has
  reacquired all locks and revalidated the saved run state

### Requirement: Shared Mutation Lock Across All Management Entry Points

The runner SHALL coordinate with every supported GoWave mutation command on every target VPS through the same
host-wide kernel lock protocol. A separate E2E-only lock does not provide exclusivity against ordinary
operator commands.

#### Scenario: Existing management command is blocked while the E2E run owns the host

- **GIVEN** the E2E runner holds the full set of locks on Panel and every Node
- **WHEN** another session invokes gowave-auto.sh install, node add/rollback, domain-change,
  channel switch, uninstall, backup restore, or Node remote_payload/remote_rollback without the
  active run's re-entrant lease
- **THEN** the command fails before its first mutation; it cannot bypass the E2E lock by using a separate
  lock file or by not acquiring a lock

#### Scenario: Runner-owned nested command does not release exclusivity

- **GIVEN** the E2E runner holds all remote locks and supplies a valid run-bound lease through stdin to a
  child deployment/rollback command
- **WHEN** that child performs its authorized mutations
- **THEN** it is accepted only while the original kernel lock holder and lease remain valid; another
  controller still fails to acquire any host lock, and a stale/replayed lease is rejected after holder loss

#### Scenario: Unsafe remote lock path is rejected

- **GIVEN** the remote lock file or any parent directory is a symlink, non-regular object, wrong-owner
  file, or has unsafe permissions
- **WHEN** the runner acquires the full set of locks
- **THEN** it fails closed before any remote modification and does not follow, replace or unlink the object

### Requirement: Durable Run State for Partial CLI Modes

The runner SHALL persist an atomic mode-`0600` `run-state.json` under `artifacts/live-vps/<TEST_RUN_ID>/`
containing non-secret execution metadata, phase statuses, and timestamps. Partial modes following `preflight`
SHALL require `--run-id` and a matching state record. The runner SHALL never overwrite existing run directories
or persist credentials, tokens, or secret keys.

#### Scenario: Run ID cannot escape the artifact root

- **GIVEN** an operator supplies a `--run-id` containing `..`, a path separator, NUL, or a symlinked path component
- **WHEN** the CLI validates the run ID and constructs its artifact directory
- **THEN** the CLI rejects it before creating files or contacting any VPS; accepted IDs match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and resolve strictly below `artifacts/live-vps/`

#### Scenario: Partial mode cannot resume a different run or repeat completed installation

- **GIVEN** preflight has created a stored run state for a specific repository commit, all target roles, addresses, pinned host identities, delivery digests
  and non-secret config identity
- **WHEN** `install`, `verify`, `traffic`, `negative`, or `teardown` is invoked with the printed run ID
- **THEN** the runner verifies the matching state and prerequisite phase statuses before remote modification;
  completed phases are not repeated implicitly; missing state, mismatched identity or unmet prerequisites fail
  closed. `install` requires preflight PASS, reacquires all remote locks, and re-collects the disposable
  baseline for each target while holding those locks; any drift from the stored preflight snapshot fails before modification.
  `verify` requires install PASS, `traffic` requires verification PASS, `negative` requires an installed
  disposable environment, and `teardown` requires the original baseline and diagnostic state.

### Requirement: Result Status Semantics
The runner SHALL use only `PASS`, `FAIL`, `SKIP`, `NOT_RUN`, `PARTIAL`, `INCOMPLETE` and `TEARDOWN_FAILED`. `PASS` requires every mandatory phase, all inventory-derived runtime cases, verified temporary SSH-key cleanup on every target and the declared teardown. `SKIP` and `NOT_RUN` are non-passing. CI artifacts SHALL omit raw short UUIDs.

#### Scenario: PASS requires all active Data Plane runtime cases
- **WHEN** a fresh pair without Vision has failing runtime cases but other phases pass
- **THEN** overall status is `FAIL`, and `result.json` identifies the individual failures among двенадцати обязательных проверок базовой пары (набор 1); для полной матрицы (наборы 3/4) — среди двадцати, двадцати двух или двадцати четырёх проверок.

#### Scenario: Vision-enabled PASS requires all active runtime cases
- **WHEN** one or more Vision domains are configured and any active runtime case fails
- **THEN** overall status is `FAIL`; both `result.json` and JUnit XML identify the failed cases individually. Базовая пара с Vision на одной стороне имеет четырнадцать проверок, на обеих — шестнадцать; полная матрица — двадцать две или двадцать четыре.

#### Scenario: result.json schema fields present
- **WHEN** a completed test run writes `result.json`
- **THEN** it contains `test_run_id`, `repository_commit`, `started_at`, `finished_at`, `control_machine`, `panel`, `node`, `trust`, `results`, `traffic` and `overall`. Include every additional target by role without losing the pair fields. Preserve platform, software version, installed-artifact and Node installer provenance, egress, trust and mandatory phase evidence. Traffic records every provisioned protocol, including Hysteria2, by node and Xray/Mihomo result. No secret, raw short UUID, subscription body or private key is included.

### Requirement: Local Operator Credential Bootstrap and Cleanup

Live VPS acceptance SHALL use the local Linux operator controller. GitHub Actions MUST NOT store target VPS
passwords or permanent SSH private keys. The controller SHALL verify all host identities before requesting any password and
revoke temporary keys on every target on completion, failure or interruption.

#### Scenario: Host identity is verified before password authentication

- **GIVEN** the controller has opened an unauthenticated SSH connection
- **WHEN** the operator does not confirm the provider-console SHA-256 fingerprint exactly
- **THEN** the controller aborts before requesting or sending any password for any target

#### Scenario: Temporary access is bounded and revoked

- **GIVEN** the operator has authenticated and the controller is bootstrapping a VPS
- **WHEN** the temporary public key is installed
- **THEN** on each target a persistent two-hour remote expiry timer is already enabled
- **AND** the controller attempts immediate revocation and independently verifies marker removal and timer inactivity
- **AND** unverified cleanup downgrades an otherwise successful run to INCOMPLETE

### Requirement: Per-Case Data-Plane Packet Evidence

Each Xray and Mihomo request SHALL use simultaneous inbound captures on every VPS. PASS requires matching ingress on each intended hop, zero matching ingress elsewhere and expected public egress IPv4. Missing evidence is INCOMPLETE, never replaced by aggregate counters. PCAP and payloads MUST NOT be persisted. FAIL and INCOMPLETE retain each capture separately and mark missing summaries.

#### Scenario: Selected VPS receives the proxy request

- **GIVEN** a single Xray or Mihomo proxy request is in progress
- **WHEN** all VPS packet captures are active, filtered only by the exact proxy destination port, and their observed source addresses are compared with the control-machine IPv4 each target reports on the runner's SSH session
- **THEN** the intended VPS records at least one matching packet and every other VPS records zero matching client packets
- **AND** the observed egress IPv4 matches the expected egress of the intended direct VPS or Cascade Exit
- **AND** для каскада отдельно по участкам подтверждены клиент → выбранный Вход и Вход → выбранный Выход, с адресом отправителя и портом каждого участка; пакеты магистрали не считаются входом клиента на Выход

#### Scenario: Packet evidence is unavailable or ambiguous

- **GIVEN** tcpdump, target-reported source-IP identity, endpoint port, or a valid capture summary is unavailable, or every captured packet came from an address other than the reported control IPv4
- **WHEN** the traffic case is evaluated
- **THEN** the case is INCOMPLETE, the non-matching source addresses are recorded, and aggregate interface counters MUST NOT be used to mark it PASS
- **AND** no PCAP or packet payload is persisted

#### Scenario: Traffic reaches the wrong VPS

- **WHEN** any unintended VPS captures matching inbound packets during a proxy case
- **THEN** the individual case MUST be FAIL even if the egress IPv4 matches the expected value, and even when the measured path verdict is `relayed`, `undetermined` or `unknown`

#### Scenario: A non-PASS case carries the evidence its captures produced

- **GIVEN** one request fails or is classified unmeasured while all captures were started
- **WHEN** the case record is written
- **THEN** it carries the packet counts, the expected source address and the observed other addresses of each capture side separately
- **AND** a side whose capture returned no summary is recorded as missing, while a completed side keeps its counts

### Requirement: Local interactive operator entrypoint

Локальный ввод Linux MUST собирать публичный IPv4, порт SSH, логин и скрытый пароль каждой цели, домены по ролям и email ACME. По умолчанию нужны два домена Панели (основной и REALITY) и два ноды (NGINX и REALITY). Для расширенного состава нужны все имена выбранной установки, включая NGINX и REALITY каждой дополнительной ноды; Vision независим и добавляет вход только владельцу.

#### Scenario: Five-domain input is validated before network access

- **WHEN** the operator enters all target addresses and domain names (for the pair: four without Vision, five with one Vision, six with both)
- **THEN** the controller validates all values with the strict configuration parser before opening any SSH connection
- **AND** invalid IPs, duplicate domains, invalid FQDNs, or unsupported SSH accounts abort without contacting any VPS

#### Scenario: Password is hidden and not persisted

- **WHEN** the operator enters an SSH password
- **THEN** the password is read through a hidden prompt and passed only to the in-memory SSH authentication call
- **AND** the password MUST NOT appear in argv, environment variables, config files, logs, reports, or CI secrets

### Requirement: Out-of-band SSH host identity verification

The controller MUST verify all target SSH host keys before requesting or sending any password. It MUST display the SHA-256 fingerprint and require the operator to confirm the exact fingerprint obtained independently from the VPS provider's trusted console. It MUST NOT silently trust a key obtained only from the network.

#### Scenario: Host key is confirmed

- **WHEN** every observed SSH host-key fingerprint exactly matches its independently confirmed fingerprint
- **THEN** password authentication may proceed
- **AND** each exact host key is written to a private temporary known_hosts file for subsequent OpenSSH connections

#### Scenario: Host key is not confirmed

- **WHEN** the fingerprint does not match or the operator declines confirmation
- **THEN** the controller aborts before requesting or sending any password and before modifying any VPS

### Requirement: Temporary SSH access with remote expiry

After successful password authentication, the controller MUST generate a distinct per-run Ed25519 keypair for each target and install only the public key with a unique run marker. It MUST install and enable a persistent remote expiry timer before appending the key. The expiry action MUST remove only the exact key entry created by this run and MUST survive VPS reboot.

#### Scenario: Temporary key is installed

- **WHEN** password authentication and root identity verification succeed
- **THEN** a per-host temporary public key is added without replacing existing authorized_keys entries
- **AND** a persistent two-hour expiry timer is active before the key becomes usable

#### Scenario: Bootstrap fails after expiry is armed

- **WHEN** any bootstrap operation fails after timer installation
- **THEN** the controller attempts immediate cleanup on all affected targets, even if cleanup on another failed
- **AND** the remote timer remains the bounded fallback if immediate cleanup cannot be verified

### Requirement: Immediate credential revocation gates overall status

The controller MUST attempt immediate removal of temporary SSH access on every target after success, failure or interruption of bootstrap or execution. It MUST independently verify that the run-specific marker is absent and the remote expiry timer is inactive. An unverified cleanup MUST downgrade an otherwise successful run to INCOMPLETE and update JSON, JUnit, and text reports.

#### Scenario: Immediate revocation succeeds

- **WHEN** the run-specific authorized_keys marker is absent and the expiry timer is inactive on every target
- **THEN** the cleanup phase is PASS

#### Scenario: Immediate revocation cannot be verified

- **WHEN** SSH cleanup fails on any target or the marker/timer state cannot be independently verified
- **THEN** the cleanup phase is INCOMPLETE
- **AND** an otherwise PASS overall result MUST become INCOMPLETE
- **AND** the persistent remote expiry timer MUST remain armed where revocation is unverified

### Requirement: Local-only live VPS credential handling
Живая приёмка VPS SHALL запускаться с локальной машины оператора; производственные пароли и постоянные SSH-ключи MUST NOT запрашиваться или сохраняться GitHub Actions. CI SHALL проверять контроллер настоящими изолированными интеграционными сценариями на одноразовых целях без производственных доступов, не unit-тестами с подменённым SSH или удалённой системой.

#### Scenario: GitHub CI runs without target credentials
- **WHEN** запускается обычный CI репозитория
- **THEN** проверка контроллера использует одноразовые изолированные серверы и временные тестовые ключи, не требуя доступов к VPS или GitHub Environment secrets
- **AND** сценарий `LOCAL-01` — «Контроллер работает без производственных доступов» — запускается в AIO-матрице `podman-acceptance.yml` на четырёх ОС и обязателен для `All-in-One Podman Acceptance`, без отдельного unit-workflow
- **AND** HOME пуст, унаследованный SSH-агент и производственные переменные отсутствуют; разрешены только временные тестовые доступы стенда, а отсутствие производственных секретов и GitHub Environment проверяется во всей запускающей цепочке workflow/composite action.
- **AND** штатные проверки адресов и DNS выполняются до SSH без обхода: две одноразовые цели имеют разные допустимые адреса внутри изолированной сети, оба резолвера отвечают в ней без выхода наружу. Частный адрес цели и неверный ответ одного резолвера проверяются раздельно: каждый вызывает отказ до SSH и не оставляет новых ключей или таймеров на целях.

#### Scenario: Local operator starts a live run
- **WHEN** оператор запускает локальный контроллер настоящих VPS
- **THEN** производственные доступы остаются на локальной машине вне Git, CI и сохранённых планов, а исполнитель использует временные SSH-ключи со строгой проверкой ключа сервера.

#### Scenario: Controller access lifecycle is exercised against real sshd
- **WHEN** интеграционный сценарий проходит успешный запуск, ошибку и прерывание контроллера на одноразовых целях
- **THEN** настоящие sshd и systemd подтверждают в `LOCAL-03` отказ при неверном отпечатке последней цели до запроса и передачи любого пароля даже первой цели, а в успешном проходе — ограниченный срок доступа, непосредственный отзыв ключа и таймера и отсутствие тестовых секретов в экспортируемых результатах
- **AND** невозможность подтвердить отзыв не превращается в PASS; ни один адрес назначения не выходит за разрешённую изолированную топологию.

### Requirement: Startup advisory for a run that cannot measure everything

The runner SHALL state whether its ACME mode makes delivered subscriptions untrusted to ordinary clients, printed before the first host contact, and, as soon as the path is measured and before any installing phase, what the UDP path to each target permits. Both statements SHALL lead `summary.txt` before the phase breakdown and SHALL be recorded in `result.json`. A production run with direct paths SHALL print one neutral line and no warning block.

#### Scenario: A staging run announces untrusted links before any host contact

- **WHEN** the operator starts a run with `ACME_MODE=staging`
- **THEN** the first lines of the run state that links from this run will not be accepted by ordinary clients
- **AND** that statement is printed before the first SSH connection to any target

#### Scenario: The path statement follows the measurement

- **WHEN** the UDP path has been measured in preflight
- **THEN** its verdict is printed for each existing target before the install phase begins
- **AND** a target that does not exist in the selected topology is not named

#### Scenario: A production run with direct paths prints no warning block

- **WHEN** the run's ACME mode is `production` and every target's UDP path measured direct
- **THEN** the run prints one neutral condition line and no warning block

#### Scenario: The advisory survives into the artifact

- **WHEN** the run finishes in any status
- **THEN** `summary.txt` carries both statements above its phase breakdown
- **AND** `result.json` records the measured path verdicts, or states that no measurement was made

### Requirement: Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups
Приёмка SHALL проверять оба направления пары с локальным входом или выходом, три VPS (`EXIT_*` в `tools/live_vps/config.py`) и временно четыре для 1 → 2 и 2 → 1 с отдельной Панелью. Для пяти транспортов нужны закреплённые Xray и Mihomo с реальными HTTPS-подписками, публичный IP Выхода, метки HY2 UDP/443, при выборе обхода — прямой IP Входа, отказ без прямого выхода при обрыве магистрали и проверенное завершение.

#### Scenario: Real clients prove Cascade, Mihomo HY2 UDP/443, bypass, and fail-closed outage on live VPS
- **WHEN** the Live VPS runner executes Cascade verification with real Xray and Mihomo clients in 2-server, 3-server (`EXIT_*`) or extended 4-server mode
- **THEN** Cascade probes show Exit server egress IP and Entry-to-Exit ingress for each selected route across the 5 Cascade transports, для Xray и Mihomo отдельно подтверждены входной QUIC на UDP/443 и доставка полезной UDP-нагрузки с уникальной меткой на конечный UDP/443; отказ магистрали не перенаправляет трафик на DIRECT или другой выход.

#### Scenario: Live quota combines direct and Cascade usage for one identity
- **WHEN** проверочный пользователь успешно передаёт трафик по прямой и каскадной записям из HTTPS-подписки и лимит достигается только суммой этих передач
- **THEN** прогон сверяет расход того же ID и статус `LIMITED` в Панели, а после синхронизации нод подтверждает отказ свежих соединений по обеим записям без повторного начисления расхода магистрали. Для Hysteria2 результат по уже открытому QUIC-соединению и окно наблюдения записываются отдельно от отказа свежих соединений и проверки доставки UDP-нагрузки.

#### Scenario: Cascade live run restores or tears down managed state cleanly
- **WHEN** a Live VPS Cascade test finishes or aborts on a failure
- **THEN** rollback or teardown restores Panel profiles, squads, Hosts, and `state.json` cleanly on every affected target, leaving no leaked credentials or orphaned services.
