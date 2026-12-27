# Podman E2E Specification

## Purpose

Prove each released installer against observable product behaviour on both acceptance topologies, by running the real commands in rootful Podman on a pinned image instead of asserting what the documentation says they do.

## Requirements

### Requirement: Independent All-in-One acceptance topology

The test framework MUST provide an isolated All-in-One topology that starts from a clean supported Linux image and invokes the repository's real `gowave-auto.sh install` command in the target host context. It MUST NOT manually perform product provisioning steps that the operator is expected to perform.

#### Scenario: All-in-One clean installation

- **WHEN** the All-in-One acceptance suite is executed against a clean disposable target
- **THEN** it invokes the real operator in the supported full-install mode
- **AND** verifies the installed services — including the in-panel update trigger the installer arms, its
  runtime directory, both `gowave-update.*` units and the enabled path unit — Panel/API readiness, TLS
  endpoint, and configured data-plane endpoint independently
- **AND** records a machine-readable result and sanitized diagnostics

#### Scenario: All-in-One repeated provisioning

- **WHEN** the same provisioning operation is executed again against the installed target
- **THEN** the suite verifies idempotency and absence of duplicate or conflicting resources
- **AND** verifies that previously working API and client traffic remain functional

#### Scenario: Repeated provisioning records bounded data-plane readiness

- **WHEN** `AIO-IDEMPOTENT` reaches data-plane readiness after repeated provisioning
- **THEN** the suite bounds readiness by its declared elapsed-time window and the remaining acceptance budget, bounds each probe and pause by the time left, and starts no probe after the deadline
- **AND** it records elapsed readiness time, attempts, outcome and the last valid observation's unresolved client/transport/security combinations without recording credentials or raw probe output
- **AND** readiness requires receiver-confirmed delivery for all expected combinations and does not replace the independent final transfer check

#### Scenario: Repeated provisioning fails on conclusive non-readiness

- **WHEN** the readiness window expires with a conclusive observation that required traffic has not arrived and no later unresolved measurement failure
- **THEN** `AIO-IDEMPOTENT` reports `FAIL`, retains readiness evidence identifying the unconfirmed combinations, and does not run the final transfer check

#### Scenario: Repeated provisioning is incomplete when readiness cannot be measured

- **WHEN** a probe error, unreadable observation or harness limit leaves readiness inconclusive, including when a valid negative observation is followed by a measurement failure and no later usable observation
- **THEN** `AIO-IDEMPOTENT` reports `INCOMPLETE` with the reason and retains readiness evidence, including any earlier valid observation as diagnostic context only
- **AND** it does not run the final transfer check

### Requirement: Independent Multi-Node acceptance topology
Стенд SHALL разделять роли Control, Панели и нод. Настоящая команда `gowave-auto.sh install` MUST выполняться на сервере Панели, а настоящий `gowave-auto.sh node add` — развёртывать ноды с этого сервера. Регистрация и согласование нод MUST проходить через настоящую GoWave Panel API, без подмены разрешения имён, SSH или применения плана.

#### Scenario: Multi-Node clean installation and registration
- **WHEN** Multi-Node приёмка запускается на чистых одноразовых серверах
- **THEN** настоящий установщик развёртывает Панель и ноду штатным пользовательским путём
- **AND** нода регистрируется настоящей Panel API и независимо подтверждается её здоровое/online-состояние
- **AND** тестовый API не подменяет Панель или ноду.

#### Scenario: Panel and Node optional domain configuration
- **WHEN** проверяются поддерживаемые Multi-Node сочетания Vision
- **THEN** покрываются отсутствие Vision на обоих серверах, только на Панели, только на ноде и на обоих
- **AND** только сервер с заданным Vision-доменом получает соответствующие сертификат, inbound, Host в Панели и NGINX-маршрут
- **AND** другой сервер устанавливается, а его основные протоколы остаются рабочими.

#### Scenario: Node dispatch is observed without the secret
- **WHEN** Панель запускает настоящий `gowave-auto.sh node add`
- **THEN** на Панели снимается трасса дочерних exec-вызовов через `strace -f -v -s 32*PAGE_SIZE -e trace=execve,execveat`; до чтения трассы наблюдатель на том же сервере доказывает сохранность маркера после байта 32 в execve и execveat и порядок 128 элементов argv с маркером в конце
- **AND** только полная трасса допускает успех: все argv целые, собственный exec SSH-клиента присутствует, SECRET_KEY отсутствует в argv как в исходном, так и в кодированном виде
- **AND** трасса удаляется на Панели, а напечатанный strace envp не попадает в отчёт или журнал
- **AND** наблюдение относится только к дереву процессов Панели, не к удалённой ноде за границей SSH.

#### Scenario: Multi-Node deployment with one failed node and partial success
- **GIVEN** запланировано несколько удалённых нод
- **WHEN** регистрация одной ноды завершается ошибкой, а установка Панели и другой ноды успешны
- **THEN** успешные установка и регистрация сохраняются, а отказавшая нода записывается с целью, фазой и причиной
- **AND** команда возвращает код частичного успеха, отличный от отказа установки Панели, и раздельный итог по каждой ноде.

#### Scenario: The composed wizard corrects a duplicate cover domain and retries one Node
- **GIVEN** настоящая Панель с ранее зарегистрированной рабочей нодой и сохранённой пользовательской подпиской
- **WHEN** Мастер настройки получает план добавления двух нод, исправляет повторяющийся cover-домен второй ноды, действительно применяет план через SSH и Panel API, а реальный отказ одной цели приводит к предложению выборочного повтора
- **THEN** повторяется только вопрос о дублирующемся домене, прежние ответы сохраняются, а успешная новая нода подтверждается UUID из настоящего списка Панели
- **AND** отказавшая нода записывается с фазой и причиной, исход пакета — частичный успех, а список повтора содержит только её
- **AND** после устранения внешней причины отказа пользователь повторяет только неуспешную ноду и возвращается в меню; успешная новая и прежняя ноды повторно не развёртываются
- **AND** список Панели содержит прежнюю ноду с тем же UUID и ровно по одной записи каждой успешно добавленной ноды без дублей; до повтора проверяется фактическое состояние после частичного успеха, а после него — итоговый состав
- **AND** независимые клиенты подтверждают сохранность прежнего трафика и работу новых подключений без ручного исправления регистрации, прав или подписки.

#### Scenario: Add-node refused by Panel API verification failure
- **GIVEN** GoWave Panel не установлена и локальный health endpoint не отвечает
- **WHEN** пользователь пытается добавить ноду
- **THEN** команда сообщает об отказе проверки и необходимости запуска с сервера Панели, не спрашивая адрес
- **AND** развёртывание ноды не начинается, доступы не передаются и удалённые ресурсы не изменяются.

### Requirement: Independent Panel-only acceptance topology

The test framework MUST provide an isolated Panel-only topology that installs the Panel and the Cover site on one clean supported image through the repository's real `gowave-auto.sh install --panel-only` command, provisioning no traffic plane — no local node, no backend listener, no Vision inbound — and MUST verify the resulting host and Panel state through the real API.

#### Scenario: Panel-only clean installation

- **WHEN** the Panel-only acceptance suite executes the documented `install --panel-only` command against a clean disposable target
- **THEN** the host runs the Panel, NGINX and the Cover site while declaring no node unit, running no traffic-engine process and listening on neither of the two backend ports
- **AND** the credentials file is root-owned with mode `0600`, exactly the Panel and cover lineages are issued, and the cover name answers with the static site instead of any product content
- **AND** the Panel API reports the mode's own end state — no host, node, config profile or internal squad — with the default user and a scoped API token present, while `state.json` names the mode, holds an empty node array and carries no local-node fields
- **AND** the run records a machine-readable result and sanitized diagnostics

#### Scenario: Panel-only Node registration

- **WHEN** the Panel-only Panel registers a Node through the real `gowave-auto.sh node add`
- **THEN** the Panel holds one internal squad that allows an inbound, one host record per matching inbound whose `ALLOW_ONLY` squad list names the identifier `state.json` stored, and the registered Node as its only node
- **AND** a host record carrying a null squad entry either is refused by the Panel with the host count unchanged, or is stored without naming that identifier, and the probe removes whatever it created

#### Scenario: Add-node refused by Panel API verification failure

- **GIVEN** a host where no GoWave Panel is installed, so the local health endpoint answers nothing
- **WHEN** an add-node attempt is made
- **THEN** the attempt reports the failed verification and that nodes are added only from the Panel host, and asks for no address
- **AND** no Node-side deployment is attempted, no credentials are transmitted, and no remote node mutation begins

### Requirement: Real Panel subscription lifecycle

The framework MUST use the actual GoWave Panel endpoint and the version-pinned contract to create, retrieve, update where supported, and revoke test client access. It MUST exercise the real User-Agent policy: a non-empty header is accepted, while absent and blank headers are rejected. If the pinned API exposes no client-update operation, that case is NOT_APPLICABLE only with a cited contract and a separate check of the closest supported mutation; the harness MUST NOT invent endpoints.

#### Scenario: Subscription User-Agent policy is enforced

- **WHEN** the suite requests every served subscription representation from the real Panel
- **THEN** a request carrying a non-empty client-identifying User-Agent returns HTTP 200 with parseable content
- **AND** a request with no User-Agent header is rejected with HTTP 403
- **AND** a request with an explicitly blank User-Agent header is rejected with HTTP 403
- **AND** the absent and blank rejection cases are recorded as separate results

#### Scenario: Subscription is issued, updated where supported, and revoked

- **WHEN** the suite creates a test client, obtains its real subscription, and performs a documented client/configuration update when the pinned API supports one
- **THEN** the changed state is independently visible through the Panel API and the newly fetched subscription reflects the supported change
- **AND** after revocation a fresh connection using the revoked access cannot transfer a payload
- **AND** existing-session termination is asserted only if the pinned product contract promises immediate termination

### Requirement: Panel subscription representations

The framework MUST consume every representation the Panel serves and MUST NOT treat one as a substitute for another. Base64 share links at `/api/sub/<shortUuid>` are what Xray-family clients import; `/v2ray-json` is served as one config object or as a list of complete per-profile configs; `/mihomo` and `/clash` serve the Mihomo YAML; `/singbox` serves the sing-box JSON.

#### Scenario: Base64 share-link list matches the profile inventory

- **GIVEN** a test client with subscriptions issued by the real Panel
- **WHEN** the suite fetches `/api/sub/<shortUuid>` with a client-identifying User-Agent and decodes the base64 payload
- **THEN** it contains one share link per proxy entry with the expected protocol, host, SNI, and fingerprint
- **AND** an Xray-family mobile client imports that list, and the JSON body is never substituted for it as the client's subscription

#### Scenario: Xray JSON is validated in both served shapes

- **GIVEN** the Panel returns either a single config object or a list of complete per-profile configs
- **WHEN** the suite validates the payload with the pinned Xray binary
- **THEN** each list entry is validated as the complete config it is
- **AND** only a bare outbound object is wrapped with a minimal runtime wrapper
- **AND** no Panel-issued outbound field is replaced with a hand-built equivalent

#### Scenario: Sing-box JSON is loaded by the pinned client

- **GIVEN** the Panel serves a sing-box JSON body at `/api/sub/<shortUuid>/singbox`
- **WHEN** the suite writes the served body and runs the pinned `sing-box check` on it
- **THEN** the check exits zero without substituting a hand-built config
- **AND** the evidence records the binary version that performed the check

### Requirement: Versioned protocol and client coverage matrix
Стенд SHALL вести версионированную машиночитаемую матрицу по плану установки и сверять её с закреплённой конфигурацией. Каждую пару нода/вход проверяют Xray и Mihomo по реальной выдаче Панели. Представление `/singbox` проверяет закреплённый sing-box версии не ниже 1.14.6.

#### Scenario: Complete client and inbound matrix is executed
- **WHEN** запускается матрица свежих установок
- **THEN** на каждой ноде обязательны REALITY, XHTTP и Hysteria2, для 2/4 добавляется Vision, для 3/4 — WS и Trojan gRPC. На ноду приходится 6/8/10/12 положительных случаев, на пару — сумма (12/14/16/18/20/22/24); полные прогоны 3/4 обязательны в дополнение к базовым.
- **AND** Xray JSON и Mihomo YAML сверяются с входами и Host. Элемент с полной конфигурацией исполняется как выдан, одиночный outbound получает лишь минимальную оболочку, ручная подмена запрещена. Оба клиента подтверждают фактический путь без обхода и UDP-вход Hysteria2 на выбранном сервере. Пропущенный клиент, запись, сочетание или расхождение числа исключают успех.

#### Scenario: Sing-box client pin is 1.14.6 or newer
- **WHEN** строится образ с `singbox_client_version`
- **THEN** URL содержит закреплённую версию, SHA-256 совпадает, бинарник сообщает соответствующую версию (ныне `sing-box version 1.14.6`) и сам проверяет представление вместо чтения JSON парсером.

### Requirement: Real client data-plane verification

The framework MUST use both actual supported client engines (Xray and Mihomo) and MUST verify payload delivery through the intended proxy path for every applicable node/inbound/client tuple in the authoritative support inventory.

#### Scenario: Supported protocol transfers payload

- **WHEN** the harness consumes the Panel-issued Xray JSON subscription to build a runnable Xray client configuration, or Mihomo loads the Panel-issued Mihomo YAML subscription, and the client connects using a supported inbound
- **THEN** it transfers a unique payload through the intended inbound
- **AND** the controlled external endpoint records the exact request ID and payload
- **AND** the evidence proves that traffic egressed from the intended Panel or Node
- **AND** client exit status alone is not accepted as proof of successful traffic

#### Scenario: Prohibited destination remains inaccessible

- **WHEN** a client attempts to reach a destination excluded by the configured policy
- **THEN** the connection or request is denied according to the documented policy
- **AND** the external fixture confirms that no prohibited payload was received

### Requirement: Deterministic DNS and ACME fixtures

The framework MUST provide controlled DNS and ACME fixtures. Certificate issuance MUST use the operator's actual Certbot webroot HTTP-01 flow against a local ACME fixture; pre-seeded certificates and mocked challenge success are prohibited.

#### Scenario: Certificate issuance and renewal

- **WHEN** the operator performs certificate issuance or renewal in the local E2E topology
- **THEN** Certbot invoked by the real operator obtains the certificate from the local ACME test server using the explicit test-only mode
- **AND** the fixture DNS and Pebble challenge validator reach the target's real NGINX/webroot HTTP-01 challenge path
- **AND** an independent client verifies the resulting certificate chain, SAN, validity, and required TLS version
- **AND** the fixture CA is not added to global system trust

#### Scenario: DNS A/AAAA and TTL behavior

- **WHEN** the fixture changes A/AAAA answers and TTL values for a test name
- **THEN** the suite observes the expected address family, answer, and cache-expiry behavior from the target and the independent client
- **AND** IPv6 assertions are limited to configurations the product declares supported

#### Scenario: NXDOMAIN and stale-answer handling

- **WHEN** the fixture returns NXDOMAIN or deliberately stale/wrong A/AAAA answers
- **THEN** the operator's bounded retry/failure behavior is observed and recorded
- **AND** stale or incorrect resolution cannot produce a false successful ACME issuance or data-plane assertion

#### Scenario: ACME challenge and service failure

- **WHEN** the suite injects HTTP-01 challenge failure or makes the local ACME directory unavailable
- **THEN** the operator follows its documented failure/rollback contract
- **AND** the previous working service state is independently verified where rollback is promised
- **AND** the result is not classified as PASS unless the expected state is independently verified

### Requirement: Cover site and certificate lineage

Every installed host MUST serve the cover site. The Panel's cover domain MUST be the selected name, never a suffix guess, and a deployment that selects none MUST infer none. A Node MUST own no Cover domain: it serves its cover site under its own cover name, which is also its REALITY SNI. Each name used MUST resolve to its host, reach that host's cover listener, serve the rendered site and be covered by its REALITY lineage.

#### Scenario: Cover renders for the cover domain each role owns

- **GIVEN** the Panel's selected cover domain and its optional `www` alias resolving to the Panel's IPv4 address, and a Node whose own cover and REALITY names resolve to it
- **WHEN** the operator completes installation or a domain change
- **THEN** the case reports the name each role decided — the Panel's selection, and for the Node only its own cover name — and never a first-two-label guess or a Cover domain the role does not own
- **AND** the cover site contains the expected `*.html`, `*.css`, and `*.svg` assets with that name's brand and no surviving `{{` placeholder
- **AND** the Panel's Cover domain and `www` SNI terminate on the loopback cover listener while every VPN SNI keeps its own route, and the Node's cover name terminates on its own cover
- **AND** the cover listener is unreachable from client networks and exposes no Panel, API, or management path

#### Scenario: Unresolvable cover names block rendering

- **GIVEN** a selected Cover domain that is not a fully qualified domain name, a selected Cover domain equal to the Panel's own name, or either the Cover domain or `www.<cover_domain>` not resolving to the Panel's IPv4 address
- **WHEN** the operator attempts to install or re-render the cover
- **THEN** it refuses before issuing the lineage and reports the reason, naming the records that did not resolve
- **AND** no partial cover configuration or stale `sites-enabled` entry remains
- **AND** a Node claims neither half of that Cover domain and holds no lineage naming either, so the refusal cannot be answered by issuing the Panel's names on the Node

#### Scenario: Node keeps its cover and ACME route

- **GIVEN** a provisioned Node host
- **WHEN** the Node is installed, restarted, or reconfigured
- **THEN** its port 80 ACME vhost remains reachable for renewal, redirects its own primary, cover and Vision names to HTTPS, and refuses every other host
- **AND** its cover listener and SNI routes are unchanged unless the domain actually changed

### Requirement: Private test CA trust for both client engines

Certificates issued by the local ACME fixture MUST be trusted by both client engines without changing global system trust. The Xray client MUST receive the fixture CA through explicit `tlsSettings.certificates` entries with `usage: verify`, because Xray ignores `SSL_CERT_FILE`; Mihomo, curl, and the Python clients MUST use the scoped bundle. A missing anchor MUST fail the case with a chain error rather than pass silently.

#### Scenario: Fixture chain is trusted by Xray and Mihomo

- **WHEN** both clients run against every TLS transport provisioned with a fixture-issued certificate
- **THEN** each TLS session completes and the payload is transferred
- **AND** the fixture CA is absent from system trust stores
- **AND** removing the verify anchors turns the same case into a chain-verification failure

### Requirement: Non-bypassable node egress attribution

The framework MUST isolate client ingress, management, and node-egress networks. Trusted/untrusted clients and Control MUST NOT share the external fixture's node-egress network. Panel and Node MUST have distinct observable egress identities, and the external fixture MUST accept product traffic only from that network.

#### Scenario: Node data-plane traffic cannot bypass Node

- **WHEN** a client sends a payload through a Node-issued inbound
- **THEN** the external fixture receives the exact payload with the expected Node source identity
- **AND** direct client-to-fixture and Control-to-fixture connections are denied
- **AND** Panel-originated egress for a Node-targeted case is rejected as incorrect attribution
- **AND** a client-supplied path marker without matching network-source evidence is insufficient for PASS

### Requirement: Podman-only Panel address selection for Node provisioning

The Podman adapter MUST invoke the real `gowave-auto.sh node add` command and use a validated Panel address from the run-scoped management network. The override MUST require explicit Podman test-mode opt-in and MUST be rejected outside that mode. Live VPS target checks and the real SSH, firewall, Panel API, and Node installation paths MUST remain unchanged.

#### Scenario: Node provisioning uses the actual private Panel address

- **GIVEN** Panel and Node are attached to a run-scoped Podman management network
- **WHEN** the suite invokes the real `gowave-auto.sh node add` from Panel with the Podman-only address override
- **THEN** the operator uses the verified Panel address reachable by Node for its firewall allow rule
- **AND** the Node observes that same source address on the real mTLS connection
- **AND** public IP echo services are not required for this Podman case
- **AND** the override is rejected when the Podman test-mode opt-in is absent or the address is not assigned to Panel on that network

### Requirement: Fail-closed local ACME test mode

Both Panel and Node scripts MUST accept a local ACME fixture only under an explicit test-only opt-in. The fixture endpoint and CA MUST be pinned; the production/Staging allowlist and default MUST remain unchanged, and arbitrary ACME URLs MUST remain rejected.

#### Scenario: Pebble endpoint is rejected outside test mode

- **GIVEN** the test-only ACME opt-in is absent or disabled
- **WHEN** the operator is configured with the Pebble directory URL or any arbitrary ACME URL
- **THEN** both Panel and Node validation reject the URL before certificate issuance
- **AND** the existing Let's Encrypt Staging/Production allowlist and default behavior remain unchanged

#### Scenario: Arbitrary ACME URL is rejected inside test mode

- **GIVEN** the test-only ACME opt-in is enabled
- **WHEN** the operator is configured with a directory URL other than the exact pinned fixture endpoint
- **THEN** Panel and Node reject the URL before any ACME request

### Requirement: Security and network isolation verification

The framework MUST test SSH trust, mTLS authentication, and network policy from independent trusted and untrusted origins.

#### Scenario: Unauthorized management access

- **WHEN** an untrusted client attempts SSH or management-plane access to the Node
- **THEN** the connection is denied
- **AND** an allowed management client continues to connect using the configured trust material

#### Scenario: SSH host-key pinning rejects mismatch and supports rotation

- **GIVEN** the Control-to-Panel or Panel-to-Node SSH connection uses a pinned host key
- **WHEN** the peer presents a different key without an authorized rotation procedure
- **THEN** the SSH operation fails before executing a remote command
- **AND** after the expected key is rotated through an explicit trust-update step, the new key is accepted and the old key is rejected

#### Scenario: mTLS rejects invalid client certificates

- **WHEN** the caller presents a missing, untrusted, or expired client certificate
- **THEN** the Node rejects the TLS handshake before the application handler
- **AND** a valid replacement certificate restores the authorized path
- **AND** certificate revocation is tested only when the deployed trust mechanism actually enforces CRL/OCSP or an equivalent denylist; otherwise the revocation case is NOT_APPLICABLE with the mechanism limitation recorded

### Requirement: Lifecycle recovery acceptance

The framework MUST exercise Panel and Node backup/restore through the product's supported interfaces and the currently exposed stable-to-dev channel update (`gowave-auto.sh channel dev`) with its real snapshot rollback. It MUST NOT invent a general version-upgrade or downgrade interface that the product does not expose. The current dev-to-stable transition is NOT_APPLICABLE unless a separately documented migration/downgrade contract establishes that it is safe.

#### Scenario: Restore Panel and Node backups

- **WHEN** a valid Panel archive and a valid Node archive are restored to their respective compatible targets after real operator provisioning
- **THEN** the Panel database, environment, state, managed NGINX/ACME data, and Node environment are restored according to the archive type contract
- **AND** the Node returns to the expected registered/healthy state
- **AND** a real Xray client and a real Mihomo client can use the restored subscriptions and transfer payloads

#### Scenario: Failed channel update rolls back

- **WHEN** the supported stable-to-dev channel update is deliberately failed after its snapshot has been captured
- **THEN** the operator's actual snapshot rollback restores the previous database, binaries, frontend, environment, NGINX/ACME state, and installation state
- **AND** the previous API state and real Xray/Mihomo client data-plane behavior are verified after rollback

### Requirement: Backup archive confidentiality

The framework MUST treat Panel and Node backup archives as secret-bearing files. The current archive formats are unencrypted and contain credentials and/or private material. Archives MUST remain in a run-private ephemeral volume with restrictive permissions and MUST NOT be uploaded to CI artifacts, attached to reports, or printed to logs. Only sanitized metadata, checksums, and independent restore assertions may be exported.

#### Scenario: Backup archives are excluded from exported evidence

- **WHEN** Panel and Node backup archives are created during a test run
- **THEN** they remain mode-restricted in run-private storage
- **AND** no archive bytes or embedded credentials/private keys appear in CI artifacts, reports, or logs
- **AND** cleanup removes the run-private archive storage

### Requirement: Failure injection and recovery

The framework MUST support deterministic injection of dependency, network, service, filesystem, and process failures.

#### Scenario: Recovery after Node outage

- **WHEN** the Node is stopped or isolated during an established test
- **THEN** the expected degraded behavior is observed
- **AND** after the fault is removed, the Node returns to the expected healthy state and client traffic succeeds again

#### Scenario: Interrupted operator execution

- **WHEN** the operator is terminated during a supported lifecycle phase
- **THEN** the system is left in a documented recoverable or safely failed state
- **AND** a subsequent supported retry or rollback restores the expected state

### Requirement: Independent topology CI gates

The framework MUST publish separate required CI checks for All-in-One, Multi-Node, Panel-only, and All-in-One/Multi-Node Lifecycle and Recovery. Each traffic-plane matrix MUST run once with `--require-group recovery`, and the two recovery checks MUST verify recovery completeness from the primary matrix artifacts. Missing, skipped, or incomplete checks MUST prevent an overall PASS.

#### Scenario: One topology job is absent or incomplete

- **WHEN** CI evaluates a change requiring product-level Podman acceptance
- **THEN** All-in-One, Multi-Node, Panel-only, and their corresponding Lifecycle and Recovery checks report as separate required checks
- **AND** a missing, skipped, blocked, or incomplete job or distribution cell prevents an overall acceptance PASS

#### Scenario: Single-wave matrix proves both full suite and recovery contract without duplicate execution

- **WHEN** `podman-acceptance.yml` runs for All-in-One or Multi-Node on a `push` or `pull_request` to `develop`
- **THEN** each traffic-plane matrix invokes `--require-group recovery` directly in its single four-distribution run
- **AND** the corresponding Lifecycle and Recovery check downloads all four distribution `result.json` artifacts and runs `python3 -m tools.podman_e2e.gate --verify-group recovery` to confirm every distribution passed at one commit and declared and passed every ID in the recovery group

#### Scenario: Deleted or failing recovery case fails the recovery audit check

- **GIVEN** any distribution's downloaded `result.json` omits a recovery case ID, reports a non-PASS status for one, or records a different repository commit SHA
- **WHEN** the Lifecycle and Recovery audit job evaluates the matrix artifacts
- **THEN** the audit command exits non-zero naming the distribution and unmet recovery case or commit mismatch, keeping the required status check red

#### Scenario: Contract audit rejects unaligned single-wave recovery gates

- **WHEN** `python3 -m tools.podman_e2e.gate --check` audits `tests/cases/gates.yaml` against `.github/workflows/podman-acceptance.yml` and local composite actions
- **THEN** it fails if a traffic-plane matrix omits `--require-group recovery`, if a recovery audit check fails to download and verify all four distribution artifacts of its source matrix, or if any check loses commit/completeness enforcement

#### Scenario: Recovery audit requires routing and Cascade recovery cases

- **WHEN** CI проверяет группу `recovery` существующих матриц
- **THEN** All-in-One требует `AIO-SERVER-ROUTING-NEG`, а Multi-Node требует `MN-CASCADE-2SERVER` и `MN-CASCADE-2SERVER-NEG` в дополнение к прежним сценариям
- **AND** Panel-only остаётся без отдельной группы восстановления; дополнительные прогоны не запускаются.

### Requirement: Pre-push and pull-request acceptance gate

The full All-in-One and Multi-Node suites MUST run automatically before every push and as separate required pull-request checks, without live credentials and within the runtime budgets declared in `tests/cases/matrix.yaml` (`>= 3600s` / `75m` for All-in-One, `3600s` / `75m` for Panel-only, and single-wave PR tier total). A run that exceeds its budget or omits cases MUST report INCOMPLETE and MUST NOT pass.

#### Scenario: Pre-push run blocks a regressed change

- **GIVEN** a contributor has installed the documented pre-push entrypoint
- **WHEN** a change breaks a covered behavior
- **THEN** the affected topology reports FAIL with its case IDs
- **AND** the push is blocked until the suite passes or the run is explicitly bypassed outside the gate

#### Scenario: Budget overrun is not a truncated pass

- **WHEN** the declared runtime budget is exhausted before every case ran
- **THEN** the suite reports INCOMPLETE naming the unexecuted cases
- **AND** no aggregate job may convert that run into PASS

#### Scenario: Raised All-in-One budget prevents slow-runner exhaustion

- **WHEN** All-in-One runs its full case set including Hysteria2 on a slower CI runner that exceeds `2700s` but finishes within `3600s`
- **THEN** the suite completes all remaining cases inside its `3600s` runtime budget before the `75`-minute workflow timeout
- **AND** `gate --check` continues verifying at least `900s` headroom between `runtime_budget_seconds` and job `timeout-minutes` for every required check

#### Scenario: Panel-only budget leaves time for evidence publication

- **WHEN** GitHub Actions запускает полную ячейку Panel-only с каскадом
- **THEN** бюджет прогона составляет `3600s`, предел задания — `75m`, а проверка контракта подтверждает запас не менее `900s`.

#### Scenario: Cascade case ceiling does not mask an incomplete run

- **WHEN** исполняется один из шести сценариев `PO-CASCADE-*` или `MN-CASCADE-2SERVER*`
- **THEN** стенд применяет меньший из двух пределов: `1200s` на сценарий и остаток бюджета прогона
- **AND** исчерпание любого предела даёт `INCOMPLETE` с указанием сработавшего ограничения; провал продуктовой проверки остаётся `FAIL`
- **AND** для остальных сценариев действующие правила классификации таймаута не меняются.

### Requirement: Harness ceilings never decide a product verdict

A container command ceiling MUST be sized to the work it bounds and MUST be capped by the run's remaining budget, so it can fire inside the run. A ceiling or budget that fires MUST be published as INCOMPLETE naming the command and the limit that fired, never as a product FAIL — the command-level counterpart of *Budget overrun is not a truncated pass* — and a case whose evidence a timeout cut short MUST NOT assert about that evidence.

#### Scenario: A slow legitimate step keeps its ceiling

- **GIVEN** a deployment step whose work — an image pull, or a package install inside an image build — legitimately outlasts the default container command ceiling
- **WHEN** the harness runs that step
- **THEN** the command carries a ceiling sized for that work and no larger than the run's remaining budget
- **AND** a step that completes inside its ceiling produces no verdict about the product from the harness clock

#### Scenario: A budget kill inside a cleanup probe stays INCOMPLETE

- **GIVEN** a run whose remaining budget expires while a case is restoring a configuration it changed
- **WHEN** the case is finished
- **THEN** the case reports INCOMPLETE naming the exhausted budget
- **AND** the restore is still attempted
- **AND** the deadline is not converted into a failed assertion about the restored configuration

#### Scenario: A ceiling that fires names its own limit

- **GIVEN** a command that outlasts even the ceiling sized for it
- **WHEN** the case ends
- **THEN** the verdict names the command and the ceiling that fired
- **AND** it does not present the timeout as a defect in the product

### Requirement: Coverage completeness and error paths

The framework MUST keep a checked-in inventory mapping every in-scope behavior to at least one case, and each behavior's error paths MUST be exercised. The inventory MUST cover installation, provisioning, subscription representations, data plane, cover, TLS/DNS/ACME, network policy, lifecycle, and failure injection. The audit MUST fail when a behavior has no case or a case maps to no behavior, and shared contracts with the live acceptance capability MUST be asserted identically.

#### Scenario: Unmapped behavior or orphan case fails the audit

- **WHEN** the coverage audit runs against the inventory
- **THEN** a behavior with no case, a behavior covered only on its happy path, and a case mapped to no behavior each produce a failure naming the item

#### Scenario: Shared contract diverges from live acceptance

- **WHEN** this capability and the live acceptance capability assert the same product contract
- **THEN** their observable outcomes and expected counts agree
- **AND** a divergence is reported as a defect in this capability, not accepted as a container-only variant

### Requirement: Case incubation and promotion path

Both acceptance suites MUST share one case catalog. A new case MUST be implemented in the Podman suite first and promoted to the live suite only after its Podman runs are stable and reviewed; after promotion it MUST assert the same observable outcome in both environments. A case that cannot run in containers MUST be tagged live-only with a written reason. The suites MUST NOT keep independent definitions of the same behavior.

#### Scenario: New case starts in Podman

- **GIVEN** a product behavior needs new acceptance coverage
- **WHEN** the case is added to the catalog
- **THEN** it enters with an incubating state and a Podman driver
- **AND** no live driver is created before the promotion criteria are met

#### Scenario: Promotion keeps one definition

- **WHEN** an incubating case is promoted
- **THEN** the same case ID and assertion text run against the live environment
- **AND** the Podman suite keeps running that case as a regression
- **AND** divergent assertion text for the same ID fails the catalog audit

#### Scenario: Live-only case states its reason

- **WHEN** a live scenario cannot be reproduced in containers
- **THEN** it carries the live-only state with the specific environment limitation
- **AND** its absence from the Podman run is reported as a justified exclusion, not as an unexpected skip

### Requirement: Live scenario parity

The Podman suite MUST provide a case for every live acceptance scenario whose behavior is reproducible in containers. Partial cases MUST state which part the container proves and which part only the live run proves. The checked-in parity inventory MUST be the only record of classification counts and MUST fail when a live scenario has neither a Podman case nor a justified classification. This requirement MUST NOT restate a count.

#### Scenario: Parity inventory matches both suites

- **WHEN** the audit compares live scenario IDs against catalog entries
- **THEN** every scenario is classified as container, partial, or live-only
- **AND** an unclassified scenario fails the audit

#### Scenario: Partial case splits the proof

- **GIVEN** a partial case such as real Let's Encrypt issuance
- **WHEN** the Podman suite runs it
- **THEN** the container asserts the operator and lineage mechanics against the fixture CA
- **AND** the live run remains the only source of truth for public issuance

#### Scenario: Podman-first case has a promotion target

- **WHEN** a Podman case asserts a contract the live suite does not cover yet
- **THEN** the catalog records its promotion target and owning live requirement
- **AND** the case is still executed in the pre-push gate

#### Scenario: The specification does not restate counts

- **WHEN** the requirement text and the parity inventory are compared
- **THEN** the requirement quotes no classification count
- **AND** the audit compares the inventory with the catalog, and any disagreement fails there rather than being discovered by a reader

### Requirement: Trustworthy result and diagnostics

Every case MUST produce structured evidence and sanitized diagnostics. Unexpected skips, blocked cases, or partial execution MUST NOT be reported as a successful acceptance run. A case that needs a successful installation MUST gate on it and MUST report BLOCKED when no installation succeeded, instead of asserting about a host that was never installed.

#### Scenario: Secret redaction

- **WHEN** diagnostics contain known sentinel credentials or private material
- **THEN** exported reports and artifacts contain no occurrence of those sentinels

#### Scenario: Unexpected skip

- **WHEN** a required case is skipped or blocked without an approved NOT_APPLICABLE rationale
- **THEN** the acceptance suite fails or reports INCOMPLETE, never PASS

#### Scenario: Install-dependent case without a successful installation

- **GIVEN** a run in which the installation failed or never executed
- **WHEN** a case that needs the installed host runs
- **THEN** that case reports BLOCKED naming the install case it depends on
- **AND** the installation failure is reported once, by the install case, rather than again as a defect in whatever the dependent case would have inspected

### Requirement: Safe isolation and cleanup

Every run MUST use uniquely labelled disposable resources and cleanup MUST be scoped to resources created by that run.

#### Scenario: Cleanup after failure

- **WHEN** a suite fails, times out, or receives a termination signal
- **THEN** cleanup removes only resources carrying the current run identity
- **AND** no unrelated host/container resources or firewall configuration are modified
- **AND** any preserved debugging environment is explicit and reported

### Requirement: Parallel distribution acceptance with isolated evidence
The acceptance harness SHALL cover Debian 12, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 in parallel locally and in GitHub Actions. Each run SHALL have independent artifacts and resource ownership. Existing required GitHub status check names and event applicability SHALL remain stable.

#### Scenario: GitHub Actions runs the distribution matrix
- **WHEN** an event enables an acceptance job type
- **THEN** its four distribution cells can execute concurrently on separate runners, publish uniquely named artifacts even on failure, and its stable required check passes only if all four cells pass.

#### Scenario: Four local runs start together
- **WHEN** the operator launches one acceptance suite for all four distributions on the same Podman host
- **THEN** the harness reserves non-overlapping control and data networks without a discovery-to-creation race, runs the suites concurrently, and returns independent results plus a non-zero aggregate status if any required result is unsuccessful or missing.
- **AND** cleanup of one run does not remove another run's resources.

#### Scenario: NGINX package policy is verified
- **WHEN** the pinned-package acceptance coverage runs
- **THEN** it reads back the actual installed NGINX package revision, source and Stream capability in the applicable roles and checks the official path, permitted fallback and refusal without activation.

#### Scenario: Data-plane evidence is read from the edge's own log
- **WHEN** a data-plane case proves that a request reached the intended host
- **THEN** it reads the new lines of that host's stream access log and requires a line naming the request's SNI and client address.
- **AND** a missing line fails the case, while a request that the edge never logged is never reported as a pass.
- **AND** the raw packet capture is not the witness: it is a laboratory instrument that observes nothing in an unprivileged container namespace, so an empty capture can no longer decide a verdict.

### Requirement: Operable harness evidence and selected runs
Every finished run SHALL leave a compact, world-readable summary beside its full
result, and the suite SHALL be runnable for a named subset of cases against an
already provisioned cell. A status command SHALL report each running cell's
topology, distribution, elapsed time and current step without requiring root,
and no declared number SHALL have a second source.

#### Scenario: A finished run leaves a compact summary
- **WHEN** a run finishes, green or not
- **THEN** `summary.json` sits beside `result.json` in mode 0644 with the run id, topology, distribution, overall status, per-status counts and one bounded entry per non-PASS case.
- **AND** reading the verdict needs neither root nor the full result.

#### Scenario: The phase of a running cell is one command away
- **WHEN** the operator asks what is running
- **THEN** the status command prints one line per cell with its topology, distribution, elapsed time, the step its child command names, the diagnostic-bundle count and whether a verdict exists.
- **AND** it reads the process tree and the artifact directory rather than an unprivileged container list, because a rootful run is invisible there.

#### Scenario: Selected cases run without reinstalling the cell
- **WHEN** a fix has to be checked by a named subset of cases
- **THEN** `--only` runs exactly those cases in the suite's declared order, an unknown id exits 2 before a container exists, and `--keep` leaves the run's hosts and its run directory in place and prints how to reuse them.
- **AND** `--reuse <run_id>` adopts a kept run only when the setup that run needs still exists; a kept cell it cannot adopt is refused with the missing part named, never reinstalled under the name of reuse.
- **AND** a run records the cases it executed and its own run directory, so a selected run is never presented as a full suite.

#### Scenario: A re-provisioning step cannot run on the default timeout
- **WHEN** a harness step re-provisions a host
- **THEN** it passes an explicit budget, and a test refuses such a step that would fall back to the default exec timeout.
- **AND** declared deadlines, budgets and tier totals are read from the matrix manifest by the tests and the documentation rather than repeated as literals.

### Requirement: Node installation is proven without the GitHub API

An acceptance run SHALL be able to prove that node installation needs no request to `api.github.com` by making that host unreachable on the deployment contour, and SHALL distinguish that proof from a run that merely happened to have quota left.

#### Scenario: A blocked API contour still installs the node

- **GIVEN** an acceptance topology whose containers resolve `api.github.com` to an address nothing answers on
- **WHEN** node installation runs with `XRAY_SERVER_VERSION` unset or naming the pin
- **THEN** the installation succeeds, the core interrogated inside the node's container reports the pinned version, and the step's own record names the pinned archive digest

#### Scenario: The opt-out control fails on the same contour

- **GIVEN** the same blocked contour and a host with no installed core, so the upstream installer would have to fetch one
- **WHEN** node installation runs with `XRAY_SERVER_VERSION=latest`
- **THEN** the installation fails naming the blocked host, no `rw-core` is created, and the passing run is shown to have exercised the pinned path rather than an unreachable one

#### Scenario: Evidence is read from the installed side

- **GIVEN** a passing blocked-API run
- **WHEN** its evidence is written
- **THEN** it records the version read from the installed core inside the node's container, the archive digest the step verified, and the run's commit — three separate facts, because the pin names the release archive and the installed binary has no digest of its own

### Requirement: Host payload construction escapes operator-supplied values

A harness component that builds a Host or subscription payload SHALL serialize it with a JSON encoder and SHALL NOT concatenate an address or name into a JSON literal.

#### Scenario: A value with a quote stays a value

- **GIVEN** an address or name containing a quote or a newline
- **WHEN** the hosts block is built
- **THEN** the result is valid JSON, the value is transmitted verbatim, and no extra field or record appears

#### Scenario: Serialized payload round-trips

- **WHEN** the payload is parsed back
- **THEN** it equals the structure that was serialized

### Requirement: Credential scans cover every length and encoding they claim

A credential scan SHALL derive its search forms from the actual secret, covering short values and the encodings an argv can carry, and SHALL NOT skip a form because the value is short. A result of `absent` SHALL mean the value was searched for.

#### Scenario: A short password is still scanned

- **GIVEN** an administrator password shorter than eight characters present in a trace
- **WHEN** the scan runs
- **THEN** it is found and the result is not `absent`

#### Scenario: A short base64 form is still scanned

- **GIVEN** a secret shorter than sixteen bytes encoded as base64 in argv
- **WHEN** the scan runs
- **THEN** the encoded form is searched and found

#### Scenario: A clean trace still reports absent

- **GIVEN** a trace containing none of the secret's forms
- **WHEN** the scan runs
- **THEN** it reports absent and names the forms it searched

### Requirement: Fixtures hold no other-readable private material

A test fixture that writes a private key or credential SHALL create it mode `0600` inside a mode `0700` directory and SHALL remove both in cleanup.

#### Scenario: Fixture key mode is asserted

- **WHEN** a fixture writes a private key
- **THEN** the file mode is `0600`, its directory is `0700`, and the test asserts both

#### Scenario: Fixture cleanup removes the material

- **WHEN** the test finishes, including on failure
- **THEN** the temporary directory and its key are gone

### Requirement: Pre-push gate refuses a dirty worktree

The pre-push acceptance gate SHALL run against the commit that would be pushed and SHALL refuse a working tree with uncommitted changes, naming them. A local override SHALL be explicit and recorded in the run artifact.

#### Scenario: A modified tracked file stops the gate

- **GIVEN** a tracked file with uncommitted changes
- **WHEN** the pre-push gate runs
- **THEN** it exits non-zero and names the modified paths

#### Scenario: The override is recorded

- **GIVEN** the local override for experiments
- **WHEN** the gate runs on a dirty tree
- **THEN** it proceeds, records that the override was used, and the artifact names the dirty paths

### Requirement: Acceptance assertions are falsifiable

Every acceptance assertion SHALL fail when the property it claims is removed, and its evidence SHALL be a measurement of the product rather than a constant, a fixture default or the harness wrapper. A check that cannot go red SHALL be treated as a defect, not as coverage.

#### Scenario: An assertion made of constants is rejected

- **GIVEN** a case whose evidence field is written from the same constant the fixture asserts, or whose guard compares a value with itself
- **WHEN** the case is reviewed under this requirement
- **THEN** the field is replaced by a measured value or removed, and the case is not accepted as evidence of product behaviour

#### Scenario: Removing the property turns the case red

- **GIVEN** a case that claims a product branch, guard or observable outcome
- **WHEN** that branch or guard is removed from the product build used by the case
- **THEN** the case fails, and the recorded evidence names the failure

#### Scenario: A mutation probe is recorded

- **WHEN** a touched or newly added case is accepted
- **THEN** its evidence records the mutation that was applied and the failure it produced, or an explicit inapplicable rationale

### Requirement: Interruption evidence attributes the product process

A case that claims a signal terminated the product SHALL deliver the signal to the product process or its process group and SHALL record the product's own exit status. The exit status of a harness wrapper or shell SHALL NOT satisfy the assertion.

#### Scenario: The product, not the wrapper, is signalled

- **GIVEN** an interrupted retry launched through a shell wrapper
- **WHEN** the case sends SIGTERM
- **THEN** the signal targets the process identifier or group recorded for the product, and the case records the product's exit status

#### Scenario: A wrapper death does not prove a kill

- **GIVEN** a wrapper that exits from SIGTERM while the product keeps running
- **WHEN** the case evaluates its evidence
- **THEN** the assertion fails instead of accepting the wrapper's status as proof

#### Scenario: A trapped signal is not a terminate

- **GIVEN** a product that handles SIGTERM, compensates and exits 0
- **WHEN** the interruption case finishes
- **THEN** it reports that the product was not terminated rather than recording a successful kill

### Requirement: Acceptance probes emit no credential values

An acceptance probe that reads live subscription or provisioning payloads SHALL NOT print or persist credential values, including values it does not recognise in advance. It SHALL report counts, protocol families and non-secret endpoints, and SHALL mask by credential key before a value reaches its output.

#### Scenario: Proxy credentials never reach probe output

- **GIVEN** a Mihomo subscription whose proxies carry `password` and `uuid` values
- **WHEN** the probe reads and prints its facts
- **THEN** no value of those fields appears in stdout or in captured artifacts

#### Scenario: An unknown credential field is masked by key

- **GIVEN** a subscription field whose key names a credential and whose value the redaction registry has never seen
- **WHEN** the probe builds its facts
- **THEN** the value is masked because of its key, not because of a registry match

#### Scenario: Redaction is asserted on probe output

- **WHEN** the probe's test runs
- **THEN** it searches the probe's own output for sentinel and unknown credential values and fails on any occurrence

### Requirement: Node configuration is read through the Node's own interface

A case that asserts the configuration a Node applied SHALL read it from an interface the installed Node provides, name the interface in its evidence, and fall back to an on-disk layout only when the installed release publishes none. A path the case remembers SHALL NOT be the only place it looks.

#### Scenario: The applied configuration is the one the Node activated

- **WHEN** a case compares the Panel's assignment with the configuration a Node applied
- **THEN** it reads the configuration the Node holds for its running Xray core, and its evidence names the interface that answered

#### Scenario: A release that keeps no configuration file is still measured

- **GIVEN** a Node release that hands the configuration to Xray without writing it to a file
- **WHEN** the case runs
- **THEN** it reads the same object through the Node's own route and its claims — inbound set, API inbound, stats service, outbounds, private state — are unchanged

#### Scenario: Missing state fails loudly

- **GIVEN** a Node that publishes neither the route nor the file
- **WHEN** the case runs
- **THEN** it fails naming both places it looked rather than skipping the assertion

### Requirement: A failure phase measures from the attempt it blames

A case that reports a failed attempt as having changed nothing SHALL compare the state immediately before that attempt with the state after it, and SHALL report every attempt the phase made. A successful attempt earlier in the same phase SHALL NOT be attributed to the failure.

#### Scenario: A silent success does not become the failure's effect

- **GIVEN** an outage phase whose first attempt was answered with a certificate instead of a challenge
- **WHEN** the retried attempt fails against the installed outage
- **THEN** the lineage comparison uses the reading taken before the failing attempt, the case reports both attempts, and it does not claim the failure replaced the certificate

#### Scenario: A failing attempt that mutates is still caught

- **GIVEN** an attempt that genuinely rewrites the installed lineage and then reports failure
- **WHEN** the case compares the adjacent readings
- **THEN** the difference is reported and the case fails

### Requirement: Safe HTTP logging is verified at the emitting host
The harness SHALL verify managed HTTP log confidentiality and positive refusal evidence against records emitted on installed hosts. It SHALL export only explicitly allowed diagnostic fields, not raw journal messages, logs or diagnostic command transcripts.

#### Scenario: Refused subscription targets leave safe evidence
- **WHEN** `SUB-EDGE-BAD` sends each existing invalid subscription target through the public Panel edge
- **THEN** each connection closes without a response and a new safe refusal record is found in the corresponding probe window on that Panel.
- **AND** neither the rejected targets nor the served subscription identifier appear in the sampled request logs.

#### Scenario: HTTP log confidentiality checks cover success and failure
- **WHEN** disposable Panel and Node listeners process successful, refused and error-producing requests with distinct synthetic request markers
- **THEN** the harness scans new HTTP access and error records at the emitting host, including journal output, for those markers and publishes only safe match counts, observed outcomes and sample boundaries.
- **AND** the coverage includes port 80, primary HTTPS and managed cover listeners, with Vision fallback exercised where enabled; missing or truncated evidence cannot pass.

#### Scenario: Failure diagnostics do not serialize raw output
- **WHEN** a case failure collects diagnostics and input logs or diagnostic command output contain synthetic request markers or unexpected free text
- **THEN** the exported diagnostics and enclosing results contain only explicitly allowed fields and no raw text or markers, including when a diagnostic command fails.

### Requirement: Default Hysteria2 installation and rollback are observable
Acceptance SHALL verify Hysteria2 through the installer on All-in-One and Node, including without Vision. It SHALL verify certificate renewal, role isolation and failure compensation using observations from the node, Panel, firewall and client.

#### Scenario: Fresh nodes support both traffic planes without Vision
- **WHEN** the installer creates traffic nodes without Vision
- **THEN** a client uses the served Hysteria2 subscription on UDP/443 and existing TCP transports still transfer; the relevant nodes serve their own primary certificates, and a standalone Panel-only host has neither Hysteria2 nor its UDP rule.

#### Scenario: Late failure leaves the prior state intact
- **WHEN** an installation fails after changing Hysteria2-owned resources
- **THEN** readback verifies removal or restoration of those resources, including Panel associations, rules and listener state; unrelated resources are unchanged.

### Requirement: Per-topology echo egress allow-lists stay scoped to declared nodes
The echo fixture allow-list MUST expose only the declared egress addresses of each topology: `[.10]` for `AioTopology`, `[.10, .11]` for `MultiNodeTopology`, and `[.10, .11, .12, .13]` for `PanelOnlyTopology` with dynamic Cascade nodes.

#### Scenario: Basic AIO and Multi-Node topologies reject unowned egress IPs
- **WHEN** `AioTopology.echo_allow_sources()` or `MultiNodeTopology.echo_allow_sources()` is evaluated
- **THEN** AIO returns only `[data_target_ip]` and Multi-Node returns only `[data_target_ip, data_node_ip]`, while `PanelOnlyTopology` retains `[.10..13]` for Cascade cells

### Requirement: Local Podman image reuse avoids redundant registry pulls
Before executing `podman pull` in `Podman.ensure_image()`, the harness SHALL inspect local Podman image digests and skip the network pull whenever the pinned digest is already present in the rootful store.

#### Scenario: Cached pinned digest skips Docker Hub pull
- **GIVEN** the distribution's pinned `repo@sha256:...` digest is loaded in local Podman storage
- **WHEN** `ENV-01` or `ENV-02` invokes `ensure_image()`
- **THEN** local `podman image inspect` satisfies the digest check without invoking `podman pull`

### Requirement: ACME renewal evidence handles full per-attempt logs and archive pruning
`ACME_RENEWAL_SCRIPT` MUST scan the full per-attempt `letsencrypt.log` for HTTP-01 challenge lines rather than slicing the last 20,000 characters, and archive verification MUST compare highest certificate sequence numbers when Certbot >= 2.3.0 prunes `/etc/letsencrypt/archive` at six certificates while preserving exact archive path lists on failure.

#### Scenario: P-384 Certbot debug logs and 6-certificate archive pass ACME-01 and ACME-02
- **WHEN** a renewal produces debug logs exceeding 20 KB or renews after the archive already holds 6 pruned certificates
- **THEN** challenge detection finds the HTTP-01 line in the full log and issuance asserts `sequence(after[-1]) > sequence(before[-1])`

### Requirement: Cascade and restart Podman cases synchronize readiness and restore host state
`wait_for_node_sync()` MUST отклонять повреждённые или неготовые данные в списке `response` и `response.nodes`. При смене домена каскада восстановление `host.reality_domain` и `mn-b` обязательно в `finally`. `MN-COMPOSED-MIXED` ожидает готовности TLS после рестарта, `AIO-SERVER-ROUTING-NEG` проверяет на диске отказ при неверном SHA-256 стартового комплекта.

#### Scenario: Transient domain-change or node-restart failure cleans up and avoids races
- **WHEN** на четырёх ОС выполняются `MN-CASCADE-2SERVER`, `MN-CASCADE-2SERVER-NEG`, `MN-COMPOSED-MIXED` и `AIO-SERVER-ROUTING-NEG`
- **THEN** ожидание готовности ограничено, домены Панели и REALITY восстановлены и временные каскады удалены даже при отказе. Неверный закреплённый SHA-256 при первой поставке даёт `rc == 1` до публикации; проверяются файлы, не ошибка неизвестной команды.

### Requirement: Podman acceptance gate verifies M x N Cascade topologies across 5 transports
Приёмка SHALL проверять отдельную Панель с одной парой, схемы 1 → 2 и 2 → 1 с отдельной Панелью и обе двухсерверные схемы: Панель с локальным входом и Панель с локальным выходом. Реальные клиенты Xray и Mihomo SHALL подтверждать состав подписки, маршруты, изоляцию, учёт и сохранность конфигурации.

#### Scenario: Both two-server placements carry Cascade traffic
- **WHEN** Панель поочерёдно размещена на сервере входной и выходной ноды
- **THEN** в обеих схемах каскад достигает выбранного выхода, выданный прямой доступ сохраняется, а при локальном входе предупреждение не блокирует настройку.

#### Scenario: Real clients distinguish entry QUIC and destination UDP
- **WHEN** клиент использует записи из настоящей подписки на каждом включённом транспорте
- **THEN** HTTPS показывает адрес выбранного выхода; для HY2 отдельно подтверждаются входной QUIC на UDP/443 и доставка полезной UDP-нагрузки с уникальной меткой на конечный UDP/443 через магистраль.

#### Scenario: Fan-out isolates valid routes and fan-in preserves service identity
- **WHEN** на четырёх серверных контейнерах проверяются 1 → 2 и 2 → 1
- **THEN** оба разрешённых пути достигают своих выходов; чужая действующая и неизвестная метки не дают ни обхода, ни прямого выхода. Удаление одной связи сохраняет другую и общий служебный аккаунт, пока на него есть ссылки.

#### Scenario: Subscription modes and existing direct access coexist
- **WHEN** для новых пользователей проверяются все варианты состава, включая пересечение групп, а контрольный пользователь использует старые прямые записи
- **THEN** выдача и действительные права совпадают, дубликатов нет, старый прямой доступ включая Trojan сохраняется; после удаления метка старого подключения не отправляет трафик на другой выход.

#### Scenario: Outage, accounting, revocation and lifecycle
- **WHEN** переданы раздельные порции трафика по трём путям и испытаны отключение пользователя, отказ магистрали и операции жизненного цикла
- **THEN** после сбора статистики Панель начисляет расход пользовательскому ID один раз, служебный расход отдельно; отказ магистрали не переключает маршрут; проверяются свежие подключения после отзыва, удаление связей, запрет удаления зависимых нод, смена домена и восстановление.

#### Scenario: Shared quota blocks fresh connections on both paths
- **WHEN** один пользователь успешно передаёт отдельные порции трафика по прямой и каскадной записям из подписки и только суммарный расход достигает лимита
- **THEN** приёмка сверяет `LIMITED`, расход без повторного начисления магистрали и отказ новых соединений по обеим записям после синхронизации нод; для Hysteria2 отдельно фиксирует, когда прекращается передача в уже открытом QUIC-соединении, либо что она не прекратилась за указанное окно наблюдения.

### Requirement: Runtime-mode acceptance probes are shipped with the harness

В режиме `--runtime-archive` контейнерные пробы каскада и серверной маршрутизации и их зависимости от стенда SHALL разрешаться из `/harness` без доступа к дереву исходников. Пробы SHALL оставаться вне продуктового архива.

#### Scenario: An isolated runtime layout can execute the probes

- **WHEN** стенд готовит `/repo` из продуктового архива и отдельный `/harness`
- **THEN** контейнерные точки входа проб и их зависимости доступны по фактическим путям запуска и импорта без подстановки дерева исходников.

#### Scenario: Missing support file is detected before container acceptance

- **WHEN** дешёвая контрактная проверка получает раскладку, в которой отсутствует контейнерная проба каскада или серверной маршрутизации либо её зависимость от стенда
- **THEN** проверка завершается ошибкой и называет недоступный путь или импорт без развёртывания GoWave.

### Requirement: Product acceptance follows the unmodified user journey
Приёмка SHALL запускать настоящий установочный комплект через документированную пользовательскую точку входа. Панель, ноды, SSH, Certbot и клиенты MUST быть настоящими. Подмена функций, API, команд или импортируемых продуктовых модулей запрещена, в том числе внутри контейнеров. Управляемые DNS, ACME и получатель допустимы только как окружение, не как подмена результата.

#### Scenario: Interactive installation is driven through a real terminal
- **WHEN** проверяется первоначальное развёртывание через Мастер настройки
- **THEN** сценарий запускает поставляемую точку входа с настоящим терминалом, отвечает на фактические вопросы и проходит установку, SSH-регистрацию нод и применение выбранных настроек без вызова внутренних функций вместо пользовательских действий
- **AND** пропавший, неожиданный вопрос или превышение ограниченного ожидания не позволяют засчитать историю.

#### Scenario: Noninteractive installation is a separate supported path
- **WHEN** проверяется документированная установка полными CLI-аргументами
- **THEN** используется настоящий CLI без терминальных вопросов; его результат не заменяет проверку интерактивного пути.

#### Scenario: Test environment cannot prepare the application for the installer
- **WHEN** начинается новая история развёртывания
- **THEN** стенд измеряет отсутствие установленной Панели, ноды, продуктового состояния и компонентов, которые должен установить скрипт
- **AND** разрешённые предварительные зависимости стенда перечислены отдельно; обнаруженное продуктовое состояние останавливает историю до установки.

### Requirement: Acceptance never repairs the claimed installation result
История SHALL проверять результат действий пользователя без исправления пропущенных продуктом шагов. Диагностическое чтение допускается, скрытая запись прав, профилей, Host или дополнительное применение конфигурации — нет. Компенсация стенда MUST выполняться после фиксации исхода и не менять провал на PASS.

#### Scenario: Fresh Cascade uses the installer default user without supplementation
- **WHEN** пользователь выбирает каскад при первоначальном развёртывании
- **THEN** проверяется подписка именно штатного пользователя, созданного установкой, без нового подготовленного пользователя, ручного назначения групп и дополнительного `cascade reapply`
- **AND** отсутствие выбранного доступа или появление невыбранного прямого доступа даёт FAIL.

#### Scenario: Explicit administration remains a legitimate user action
- **WHEN** отдельная история проверяет назначение или отзыв доступа через документированный интерфейс Панели
- **THEN** она выполняет это действие настоящей Панелью и проверяет последствия у клиента; это действие не может задним числом исправить результат истории первоначальной установки.

### Requirement: User journey coverage spans deployment and lifecycle outcomes
Каталог SHALL сопоставлять пользовательские обещания с исполняемыми историями, их предусловиями, действиями и независимыми проверками. Истории MUST покрывать все три схемы размещения, добавление нод, состав подписки и каскады, серверную маршрутизацию, права/квоту, повтор, смену доменов, резервное копирование, восстановление и сбои. Прежние обязательные защитные проверки не теряются при переходе.

#### Scenario: Deployment variants produce their promised subscriptions
- **WHEN** развёртываются AIO, Панель с удалёнными нодами и Панель с локальной и удалёнными нодами
- **THEN** внешний клиент входит с выданными учётными данными и использует подписку штатного пользователя по каждому включённому протоколу согласно независимой матрице ожиданий
- **AND** отдельно покрываются Vision включён/выключен, обе двухсерверные позиции каскада, 1 → 2 и 2 → 1, каждый поддерживаемый состав прямых и каскадных прав, включая пересечения групп
- **AND** на исходной Panel-only установке нет локальной ноды и трафиковых слушателей.

#### Scenario: Fresh planned Cascade and interactive menu run without controlled probe setup
- **WHEN** свежий Мастер настройки разворачивает Panel-only с двумя удалёнными нодами и запланированным каскадом, а затем оператор добавляет каскад через интерактивное меню
- **THEN** установка извлекает исходящие IPv4-адреса нод из реального развёртывания и выполняет автоматическую проверку маршрута без предустановленных бинарников и без `GOWAVE_PROBE_*`, а меню предлагает доступ `default-user` по умолчанию и напоминает о `cascade reapply`
- **AND** каждая нода подтверждается своим SSH-отпечатком и паролем; совпадение отпечатков или переиспользование одного пароля не засчитывается, а недоступность echo-сервиса не принимается за доказанную блокировку
- **AND** для обоих каскадов (планового и добавленного через меню) композиция `cascade+direct-exit` подтверждается непустой прямой ссылкой выходной ноды и отсутствием прямой ссылки входной, STUN-событие подтверждается от data-адреса выходной ноды, независимые VLESS и HY2-потоки выходят с её data-адреса, а подписка штатного пользователя и сводный отчёт безопасности подтверждают обе ноды без ручного исправления.

#### Scenario: Adding a node preserves the existing user experience
- **WHEN** через пользовательское меню к установленной Панели добавляется удалённая нода с SSH-именем и отображаемым именем с пробелами
- **THEN** её запись перечитывается из настоящей Панели, новая подписка работает, прежние подключения сохранены, временный SSH-ключ и таймер отозваны
- **AND** реальный отказ одной ноды не уничтожает успешную соседнюю; повтор выбирает только неуспешную.

#### Scenario: Routing and access changes are visible at the consumer
- **WHEN** пользователь включает, изменяет или отключает серверную политику, отзывает доступ либо исчерпывает общую квоту прямого и каскадного путей
- **THEN** клиенты и получатель подтверждают ожидаемые разрешения, запреты и выбор выхода; нецелевые прямые пути и подписочные настройки сохраняются
- **AND** рекламная блокировка, обновление геоданных и отказ магистрали проверяются по реальным последствиям, без запасного прямого выхода.

#### Scenario: Lifecycle operations preserve usable access
- **WHEN** выполняются повтор установки, смена доменов, поддерживаемое обновление, откат или восстановление
- **THEN** после каждого действия проверяются вход в Панель и передача по сохранённой пользовательской подписке, а обещанные идентичности и права сохраняются
- **AND** восстановление дополнительно выполняется на чистую совместимую цель, где нет оставшихся файлов исходной установки.

### Requirement: Independent consumers prove delivery and deny bypass
Приёмка SHALL использовать внешние клиентские контейнеры Xray и Mihomo с настоящими подписками и независимый получатель. PASS требует коррелированных нагрузки, ответа и ожидаемого сетевого источника. Состояние Панели, профиль, счётчик, открытый порт и собственная производственная проба установщика MUST NOT заменять это доказательство.

#### Scenario: Every expected connection is individually usable
- **WHEN** получена подписка после пользовательского действия
- **THEN** её состав сравнивается с выбранными пользователем путями и матрицей поддержки, а не с количеством фактически выданных записей
- **AND** каждый обязательный клиент/протокол/путь отдельно передаёт уникальную нагрузку без автоматического выбора прокси или прямого fallback
- **AND** отсутствие ожидаемой записи, лишняя запись или непроверенный обязательный кортеж не допускают PASS.

#### Scenario: Cascade and UDP are attributed to the actual path
- **WHEN** проверяется каскадное подключение
- **THEN** получатель подтверждает источник выбранного выхода, а независимое наблюдение стенда подтверждает конкретную магистраль и отсутствие обхода
- **AND** для Hysteria2 отдельно подтверждаются входной QUIC и маркированная UDP-нагрузка с точным ответом конечного UDP/443.

#### Scenario: A negative observation requires healthy controls
- **WHEN** проверяются неверные данные доступа, чужая или неизвестная метка, недоверенный сертификат, неправильный SNI либо запрещённое назначение
- **THEN** отрицательная нагрузка не получена, а положительный контроль и контрольный интерфейс получателя исправны в том же окне
- **AND** недоступность наблюдения не засчитывается как успешная блокировка.

### Requirement: Test replacement is complete and falsifiable
Переход SHALL иметь проверяемый перечень прежних проверок с решением: реальная история-преемник, статическая проверка либо удалённое дублирование/проверка внутренностей с обоснованием. Тесты с моками и заглушками MUST быть удалены из проекта, а не переименованы в интеграционные. <!-- terminology-guard: allow --> Замена обещания требует положительного прогона и доказанного отказа на соответствующем дефекте.

#### Scenario: A missing default permission makes fresh installation red
- **WHEN** из изолированной дефектной сборки удалён шаг назначения каскадного доступа штатному пользователю
- **THEN** та же полная история первоначального развёртывания не проходит, даже если API, сервисы и прямое подключение работают
- **AND** исправная сборка проходит; результаты связывают дефект, ревизии, историю и конкретную неудачную проверку.

#### Scenario: Mocked coverage cannot survive migration under a new name
- **WHEN** переход объявляется завершённым
- **THEN** аудит всего тестового дерева, включая `tools/tests/` и встроенные shell/Python-подмены, не находит моков, fake API, поддельных системных команд или иной замены проверяемого поведения
- **AND** у каждого удалённого защитного обещания есть действительный преемник; незакрытая замена блокирует завершение.

### Requirement: Traceability resolves executable journeys without unit registries
Трассируемость SHALL связывать сценарии спецификации с историями/шагами единого каталога либо самостоятельными статическими аудитами и запускающими CI jobs. Проверка результатов MUST разрешать те же ID. Удалённые unit-классы, SUITES и старые jobs не могут оставаться источником обязательного покрытия.

#### Scenario: Catalog identities resolve through execution and reporting
- **WHEN** запускаются `trace --strict`, генерация страниц и `trace --verify-run`
- **THEN** история и шаг разрешаются по каталогу, объявленный исполнитель соответствует этим ID, а фактическое исполнение проверяется по результату и ожидаемым кортежам
- **AND** запись каталога несёт устойчивый `journey_id`, упорядоченные `step_id` с зависимостями только от более ранних шагов и явные комбинации `matrix.yaml` с полями клиента, транспорта, пути, безопасности и контроля; пропавший или лишний ID исполняемой декларации отклоняется без второго реестра
- **AND** отсутствующий ID, исполнитель, обязательный шаг или запускающий job вызывает отказ; статическая проверка не заменяет требуемую передачу трафика.

#### Scenario: Removing old tests does not leave hidden trace dependencies
- **WHEN** удалены старые TestCase, SUITES и unit-workflow
- **THEN** каталог, `traceability.yaml`, валидатор и генератор страниц не требуют unittest IDs, AST-индекса классов или удалённых jobs
- **AND** каждая прежняя ссылка имеет проверенный реальный/статический преемник либо обоснованное удаление внутреннего дублирования; открытый разрыв блокирует завершение перехода
- **AND** программное объявление настоящих кейсов допускается, если его соответствие единому каталогу проверяется без unit-реестра.

### Requirement: Cold boot evidence uses the installed disk
Свойства настоящего запуска ОС SHALL проверяться в ВМ на том же установленном диске с новым boot ID. Перезапуск служб или контейнера MUST NOT считаться холодной загрузкой. Контейнерные результаты не доказывают публичную ACME-выдачу или свойства сети провайдера.

#### Scenario: Installation and restore survive a genuine boot
- **WHEN** установленная или восстановленная система выключается и загружается с того же диска
- **THEN** новый boot ID, свежий вход в Панель и реальная передача по прежней подписке подтверждаются после загрузки без ручной починки
- **AND** отсутствующая возможность ВМ публикуется как неполная проверка, не PASS.

### Requirement: Server routing acceptance is isolated and uses native Xray refresh
Приёмка SHALL проверять политику реальным клиентом и закреплённым Xray в изолированной сети: категории, локальный выход, запреты, выключение, сохранность подписки и откат. Прохождение проверки конфигурации не заменяет доставку и независимое наблюдение маршрута. Отсутствие наблюдения не считается нулём пакетов.

#### Scenario: Offline fixtures exercise geographic alternatives
- **WHEN** запускается приёмка геопресетов без доступа в Интернет
- **THEN** у реальной пары проверяются категории; отдельные минимальные `.dat` с теми же категориями и контролируемыми доменами/адресами доказывают раздельное сопоставление. Они строятся под фактическую подсеть стенда и не входят в поставку. Для обычной ноды одинаковый IP выхода недостаточен: классификацию проверяют закреплённым Xray с различимыми выходами, блокировку — получателем. Недоступный тег не подменяют предположением.

#### Scenario: Invalid category and failed activation preserve service
- **WHEN** категория отсутствует либо активация кандидата завершается ошибкой
- **THEN** прежние профиль, состояние и маршрут сохраняются или восстанавливаются; управление и существующая подписка продолжают работать, без безусловного DIRECT.

#### Scenario: Shared whitelist preserves selected Cascade and permissions
- **WHEN** один вход обслуживает два выхода и получает общий RU-список
- **THEN** разрешённое локальное назначение выходит с входа по обеим записям без передачи через магистрали; несовпавшее использует выбранный выход, а чужая или отозванная метка блокируется. Отказ выбранного пути не переключает маршрут.

#### Scenario: Standard advertising block survives migration and overrides local exceptions
- **WHEN** новая нода получает стандарт, а действующая применяет его через `node reapply`, включая `off` и `routing disable`
- **THEN** рекламный домен не достигает контролируемого получателя ни локально, ни через каскад. Нерекламный контроль проходит; прежняя подписка, разрешения и ключи остаются рабочими.

#### Scenario: Refresh activates a distinct dataset without replacing Xray
- **WHEN** Xray получает другой комплект и отдельно испытывается сбой активации
- **THEN** получатель подтверждает отдельно новый доменный и IP-маршрут, открытое TCP-соединение и та же QUIC-сессия Hysteria2 продолжают передавать данные, PID и хеш бинарника не меняются. При частичном сбое фиксируется смешанное состояние, возврат файлов не считается откатом до восстановления обоих маршрутов; неполное восстановление видно в статусе.

#### Scenario: Legacy node timer and manual refresh are removed
- **WHEN** проверяется прежний механизм таймера ноды и ручной команды после перехода
- **THEN** `gowave-geodata-refresh.timer`, `.service`, ожидание событий xlogs и `routing refresh-data` с `--release` отсутствуют, а устаревший вызов отклоняется без изменений. Единственный путь обновления — суточный `geodata.cron` Xray со своим профилем.

#### Scenario: Xray updates both assets without a timer unit or manual command
- **WHEN** наступает заданное на стенде время `geodata.cron` без доступа к Панели и SSH
- **THEN** контролируемые HTTPS-источники и приёмник подтверждают путь загрузки обеих баз и применение. При недоступности второго источника или прерывании проверяются сохранность либо восстановление пары и отсутствие самовольного перезапуска. Нет старой службы, таймера и второго писателя. Повторная загрузка тех же байтов допустима.

#### Scenario: Проверка рабочего процесса при обновлении
- **WHEN** `AIO-SERVER-ROUTING-NEG` определяет PID действующего `rw-core`
- **THEN** требуется ровно один рабочий процесс; исключаются только доказанные вызовы `version` и проверки `-test`/`--test`. Два рабочих процесса означают отказ без выбора первого PID или повтора до успеха.
- **AND** до очистки при неоднозначности сохраняются запуск, этап, число процессов, обезличенные идентификаторы, состояния, родители и время старта либо отметка о недоступности. Не раскрываются аргументы, окружение и конфигурация. Исчезновение процесса или сбой диагностики не отменяет отказ.

#### Scenario: Восстановление маршрутов после сбоя
- **WHEN** на чистой установке All-in-One завершается `recover --boot-provision`
- **THEN** статус совпадает с фактическими доменными и IP-правилами нужного профиля ноды, чужой профиль исключён, получатель подтверждает передачу через туннель. Одного статуса недостаточно.

#### Scenario: Case ownership is complete before archive
- **WHEN** серверная маршрутизация готовится к архивированию
- **THEN** изменения PR №36 (`replace-mocked-tests-with-user-journeys`) перенесены в основные спецификации до удаления `Server routing has isolated positive and negative acceptance`. Интеграционные истории зарегистрированы в `catalog.yaml`, `behaviors.yaml`, `matrix.yaml`; каждый сценарий связан с `tests/cases/traceability.yaml`, обновлены `docs/PODMAN_E2E_TRACEABILITY.md`, `docs/PODMAN_E2E_BEHAVIORS.md`, `tests/cases/PARITY.md`.
- **AND** изменения проверок отражены в `tests/cases/check-inventory.yaml` (только затронутые отпечатки, `baseline_violations` не расширяется), `python3 -m tools.mock_audit` проходит без новых нарушений; новые модульные тесты и подмены не добавляются, покрытие удаляемого требования сохраняется до доказанной реальной замены (PR №41).
- **AND** поддерживается `--runtime-archive` (`/repo` без `tools/`, обвязка в `/harness`); самостоятельные аудиты, `catalog check`, `trace --strict`, `gate --check` проходят; `scenarios.yaml` сопоставлен 1:1 с `live-vps-e2e`.
