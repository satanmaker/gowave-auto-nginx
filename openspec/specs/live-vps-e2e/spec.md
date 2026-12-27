# Live VPS E2E Specification

## Purpose

Defines the observable behavior contract for the Live VPS E2E Test Runner — an automated acceptance tool that
validates the complete GoWave Auto NGINX distributed infrastructure lifecycle on real disposable servers over the
public internet, from bare OS through deployment, mTLS control plane, subscription delivery, and Data Plane VPN
traffic through six, seven or eight logical endpoints on the base protocol packs (pack 1 or 2: three default
protocols on each fresh VPS, including Hysteria2, plus Vision when enabled on one or both sides), and through ten,
eleven or twelve on the full compatibility packs (pack 3 or 4: five protocols per fresh VPS plus Vision when
enabled on one or both sides). The full matrix is checked separately from the base pair; Panel and Node Vision
domains are independent.

## Requirements

### Requirement: Disposable Environment Gate

The runner SHALL refuse to modify any VPS that does not satisfy a verifiable disposable baseline. It SHALL
collect a pre-install manifest (systemd services, listeners, firewall rules, GoWave directories, package
inventory, sysctl, swap, filesystem usage, certificate state) before any installation step. If existing GoWave
directories, running GoWave services, or port conflicts are detected, the runner SHALL terminate before the
first remote modification and report the disqualifying evidence.

#### Scenario: Clean VPS passes baseline gate

- **GIVEN** a VPS with fresh OS, no running GoWave services, and no listening processes on required ports
- **WHEN** the runner performs baseline inspection over SSH
- **THEN** the VPS passes the disposable gate, baseline manifest is recorded, and installation proceeds

#### Scenario: Contaminated VPS blocked before modification

- **GIVEN** a VPS with an existing GoWave installation or a listener on port 443
- **WHEN** the runner performs baseline inspection
- **THEN** the runner terminates before any remote command that modifies system state, records the rejection
  reason in `result.json`, and sets overall status to `FAIL`

---

### Requirement: Complete Mutation-Target Baseline and Resource Ownership

The runner SHALL inventory every host resource that the exact pinned Panel or Node install, failure
compensation, manual rollback, or teardown path may write, replace, enable, disable or remove. Absence of
a running GoWave service or a listening port is not proof that a system path is unowned. Unknown, unreadable,
or non-restorable pre-existing state SHALL fail the disposable gate before the first remote mutation.

#### Scenario: Existing Node system configuration is not overwritten

- **GIVEN** /etc/sysctl.d/99-gowave-node.conf exists with unrelated sentinel content, while no GoWave
  service is running and the required ports are free
- **WHEN** disposable-baseline validation runs
- **THEN** it rejects the target or captures a complete same-host restorable before-image before any write;
  Node configuration MUST NOT truncate the file and later treat it as transaction-created

#### Scenario: Existing Node service or binary paths are not removed

- **GIVEN** one or more of the Node systemd unit/drop-in paths, /usr/local/bin/xray,
  /usr/local/bin/gowave-node, or managed NGINX/webroot paths exist but GoWave services are inactive
- **WHEN** the runner validates rollback targets
- **THEN** it rejects those paths unless a complete ownership record and tested restore operation proves
  they belong to this run; rollback MUST preserve the unrelated object

#### Scenario: Existing firewall policy is preserved

- **GIVEN** UFW is active or contains non-default IPv4/IPv6 rules or default policies
- **WHEN** preflight evaluates the supported disposable baseline
- **THEN** the runner either rejects the baseline or records a complete restorable firewall before-image;
  after an injected failure, all original rules, default policies and enabled state are restored, not merely
  a selected subset of rules deleted

#### Scenario: Failure restores every transaction-owned resource

- **GIVEN** the runner has modified one or more inventoried resources and a later deployment step fails
- **WHEN** compensation completes
- **THEN** every transaction-created object is removed only while its identity/digest still match, every
  supported pre-existing object is restored to its recorded content and metadata, and any externally
  modified or unverifiable object is preserved with cleanup reported as incomplete

### Requirement: Preflight SSH Trust and DNS Verification

The runner SHALL verify SSH connectivity and DNS correctness for all required domains before the first
installation command. SSH host keys MUST be pre-pinned in `known_hosts`; automatic trust of `ssh-keyscan`
output is prohibited. DNS SHALL use at least two independent resolvers and confirm A-record → VPS IP mapping
for every domain. An unresolvable domain or wrong A-record SHALL cause preflight failure before any remote
command.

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

- **GIVEN** `PANEL_IP` or `NODE_IP` is set to a loopback, RFC-1918 private, link-local, multicast,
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

---

### Requirement: Target Address, Domain, and SSH Identity Safety

The runner SHALL target two distinct public VPS IPv4 addresses and SHALL reject duplicate mandatory Panel/REALITY FQDNs; every configured Vision FQDN SHALL also be globally unique against all mandatory and other configured Vision FQDNs. E2E v1 SHALL connect to both VPS as `root`, because the current installer/orchestrator scripts do not provide a supported non-root `sudo` execution path. These checks SHALL complete before remote locks or any remote modification.

#### Scenario: Panel and Node target addresses must differ

- **GIVEN** `PANEL_IP` and `NODE_IP` contain the same IPv4 address
- **WHEN** configuration preflight validates target identity
- **THEN** preflight fails before SSH mutation or lock acquisition; the runner does not treat two ports on one public address as two independently verified VPS instances

#### Scenario: Mandatory domains are pairwise unique

- **GIVEN** the four mandatory Panel/Node Panel and REALITY domains are configured
- **WHEN** configuration preflight validates the FQDNs
- **THEN** all four names are distinct; duplicates fail preflight before SSH

#### Scenario: Non-root SSH account is rejected in v1

- **GIVEN** either `PANEL_SSH_USER` or `NODE_SSH_USER` is not `root`
- **WHEN** configuration or read-only SSH preflight validates execution identity
- **THEN** preflight fails before remote lock acquisition or any mutation; no implicit `sudo` fallback is attempted

---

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

### Requirement: Pinned Version Fidelity

Every test run SHALL record and verify the exact version of each software component: repository commit,
GoWave Panel version, GoWave Node version, upstream Node installer commit and SHA256, Xray server/rw-core
and client versions, Mihomo, NGINX, OpenSSL, OS and kernel, and SHA256 of installed binaries. If any required version cannot be
unambiguously pinned or verified, preflight SHALL terminate before installation.

#### Scenario: Version mismatch detected post-installation

- **GIVEN** `GOWAVE_PANEL_VERSION` is set to `1.2.3` in configuration
- **WHEN** the installed Panel binary is interrogated after installation
- **THEN** the runner records the installed version; if it does not match the configured version, the
  `panel_install` result is set to `FAIL`

#### Scenario: Floating installer branch or installer digest mismatch rejected

- **GIVEN** `GOWAVE_NODE_INSTALLER_COMMIT` is not an explicit 40-hex commit, or the installer artifact SHA256
  does not match mandatory `GOWAVE_NODE_INSTALLER_SHA256`
- **WHEN** preflight validates the pinned Panel and Node installer sources
- **THEN** the runner terminates before installation; neither path may fall back to floating `main` or execute
  an installer whose bytes do not match the configured digest

#### Scenario: Server and client Xray versions are independently pinned

- **GIVEN** `XRAY_SERVER_VERSION` and `XRAY_CLIENT_VERSION` are configured
- **WHEN** preflight and post-install checks inspect the Node-managed server core and Control Machine client
- **THEN** both exact versions are recorded and compared independently; Node version alone is not accepted as
  evidence of the installed Xray core version; inability to identify either version prevents overall PASS

---

### Requirement: All-in-One Panel VPS Installation Verification

After running `gowave-auto.sh install` on the Panel VPS, the runner SHALL verify: exit code 0; Panel binary
version matches configuration; required systemd services are active; Panel and Node listeners are on correct
ports; NGINX listens on port 443; TLS certificates exist with correct SAN and valid chain; a local mTLS health
check succeeds; the Panel's own update helper is armed; and `gowave-auto.sh health` returns `HEALTHY`.

#### Scenario: Panel service active and API ready

- **GIVEN** `gowave-auto.sh install` completed with exit code 0
- **WHEN** the runner verifies Panel installation
- **THEN** `gowave.service` is active, Panel responds to an authenticated API call at `127.0.0.1:3000`,
  and the same HTTPS endpoint is reachable from the Control Machine through NGINX on port 443

#### Scenario: Installer TLS/SNI probe trusts only the per-run CA bundle

- **GIVEN** `ACME_MODE=staging` and the runner has validated the D9 mode-specific CA bundle
- **WHEN** `gowave-auto.sh install` runs `verify_public_tls_sni` on Panel
- **THEN** the runner stages that bundle in a root-only `/run` file and supplies `GOWAVE_TLS_CA_FILE`; the probe uses `-CAfile`, `-verify_return_error`, and `-verify_hostname`, so the staging certificate succeeds without adding Staging roots to `/etc/ssl/certs`; an untrusted test CA fails; the temporary bundle is removed on success or failure

#### Scenario: Credentials file has correct permissions and content

- **GIVEN** install completed successfully
- **WHEN** the runner checks `/root/gowave-credentials.txt` via SSH on Panel
- **THEN** owner is root, mode is `0600`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and `SCOPED_API_TOKEN` are
  present, and no credential values appear in runner logs or reports

#### Scenario: Panel services active and listeners correct

- **GIVEN** `gowave-auto.sh install` completed with exit code 0
- **WHEN** the runner checks systemd service status, port listeners and the in-panel update helper on Panel
- **THEN** `gowave.service`, `gowave-node.service`, `nginx.service`, and `fail2ban.service` are all active;
  Panel listens on `127.0.0.1:3000`, Node on `3002`, and NGINX publicly on `443`; both
  `gowave-update.service` and `gowave-update.path` exist, the path unit is enabled and active over a
  `/run/gowave` directory of mode `0700` owned by `gowave`, and no
  `gowave.service.d/90-unprivileged.conf` exists before the first in-panel update

#### Scenario: TLS certificate valid and shortUuid retrievable

- **GIVEN** Panel installation completed with exit code 0
- **WHEN** the runner verifies certificates and retrieves the default user identity
- **THEN** TLS certificates for `PANEL_PANEL_DOMAIN` and `PANEL_REALITY_DOMAIN` have correct SAN and valid
  chain; `shortUuid` is retrieved via `GET /api/users/by-username/default-user` or confirmed from `state.json`
  — it is NOT read from `/root/gowave-credentials.txt`

---

### Requirement: Effective Panel service policy on the Panel

The live runner SHALL verify the running Panel's effective sandbox and database permissions after fresh installation on the Panel in All-in-One and Multi-Node deployments. The equivalent Podman probe SHALL run in both topologies. The live probe SHALL NOT trigger an update.

#### Scenario: Panel reports the effective service policy

- **GIVEN** a fresh Panel installation completed with exit code 0
- **WHEN** the runner reads `systemctl show gowave.service` on Panel and stats `/opt/gowave/gowave.db`
- **THEN** the service is active, `ProtectSystem` is `strict`, `ProtectHome`, `PrivateDevices`, `PrivateTmp`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictSUIDSGID` and `LockPersonality` are `yes`, `UMask` is `0077`, `CapabilityBoundingSet` is `cap_net_bind_service`, and `ReadWritePaths` includes `/opt/gowave` without a broader writable exception
- **AND** no `gowave.service.d/90-unprivileged.conf` exists and the database is `0600 gowave:gowave`

### Requirement: Distributed Node VPS Deployment Verification

After `gowave-auto.sh node add node-1`, the runner SHALL verify successful registration,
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
- **THEN** a node named `node-1` with address `NODE_IP` and port `3002` appears with `isConnected: true`

#### Scenario: Node deployment details verified

- **GIVEN** Node deployment completed with exit code 0
- **WHEN** the runner audits the Node state
- **THEN** installer commit matches configuration; Node binary version matches `GOWAVE_NODE_VERSION`;
  deploy hook exists and is executable; cover-reality assets are present with SHA256 matching transmitted
  payload; `nginx -t` passes on Node

---

### Requirement: Public mTLS Control Plane Verification (Panel → Node)

The runner SHALL verify public mTLS 1.3 control-plane connectivity from Panel to Node:3002 using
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

### Requirement: TLS-aware Bounded Panel API Client

The runner SHALL query Panel REST APIs over public HTTPS with strict hostname and certificate validation.
The client SHALL support an injected SSLContext and configurable `API_TIMEOUT` via backward-compatible
optional constructor parameters passed to `urllib.request.urlopen`, preserving existing defaults when omitted.

#### Scenario: Panel API client uses scoped trust and configured timeout

- **GIVEN** `ACME_MODE=staging` and a validated combined CA bundle
- **WHEN** `panel_api.py` logs in and requests the real Panel API over HTTPS
- **THEN** the request uses an SSL context loaded from that bundle, retains hostname verification, uses
  `API_TIMEOUT` per request attempt, and does not use `allowInsecure` or a trust bypass; normal production
  callers that omit the optional parameters retain their current behavior

---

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

### Requirement: UFW Firewall Isolation Verification

The runner SHALL verify isolation of TCP/3002 on Panel and Node. A timeout alone is not sufficient evidence of UFW DROP. Each negative probe MUST be paired with a known-good positive probe to establish that the listener and route are functional. The runner SHALL inspect the effective UFW rules and, where available, rule counters or packet capture evidence on the target VPS.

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

The runner SHALL verify NGINX Stream routing behavior on port 443 for both Panel and Node. Expected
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

- **GIVEN** both Vision domains are configured and NGINX Stream is active
- **WHEN** runner connects with vision domain SNI using a non-VLESS HTTP probe
- **THEN** traffic routes to loopback port 8444 and falls back to loopback port 9444 returning cover site content via PROXY protocol

---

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

### Requirement: Negative Scenario and Fault Injection Tests

The runner SHALL execute fifteen negative scenarios (NEG-01 through NEG-15) and verify each designated failure
boundary. Preflight tests NEG-01..NEG-04 SHALL use isolated local fixtures without mutating live host state,
NEG-05 SHALL use an isolated Certbot failpoint or staging domain, and live VPS tests NEG-06..NEG-15 SHALL
execute guaranteed cleanup and post-case baseline verification.

#### Scenario: Matrix of fifteen fault scenarios verified (NEG-01..NEG-15)

- **GIVEN** a valid E2E config with isolated local preflight fixtures and a confirmed disposable VPS testbed for the live fault-injection cases
- **WHEN** the runner executes the negative test suite
- **THEN** all 15 scenarios terminate at their designated boundaries per the following matrix:

| Scenario ID | Component / Area | Fault Injection Method | Expected Failure Boundary & Outcome |
|-------------|------------------|------------------------|--------------------------------------|
| **NEG-01**  | Preflight SSH    | Host key absent or mutated in `known_hosts` | Terminate before any remote modification |
| **NEG-02**  | Preflight SSH    | Target SSH port closed / unreachable | Terminate with connectivity timeout before execution |
| **NEG-03**  | Preflight DNS    | Domain resolves to wrong IP address | Terminate before remote modification |
| **NEG-04**  | Preflight DNS    | Missing, incorrect or extra AAAA when `ENABLE_IPV6=true`, or any published AAAA when `ENABLE_IPV6=false` | Preflight terminates before remote execution; no remote mutation |
| **NEG-05**  | ACME Install     | Certbot challenge failure (NXDOMAIN / blocked 80) | Installation aborts; services not marked healthy |
| **NEG-06**  | NGINX Config     | Syntax corruption in `/etc/nginx/conf.d/*.conf` | `nginx -t` fails; runner blocks activation |
| **NEG-07**  | Node      | `systemctl stop gowave-node` on Node | Panel detects offline; `isConnected` becomes `false` |
| **NEG-08**  | Node      | `systemctl start gowave-node` on Node | Panel recovers; `isConnected` returns `true` |
| **NEG-09**  | Subscription     | Request without User-Agent header | Real Panel rejects with upstream policy code (e.g. 403) |
| **NEG-10**  | mTLS Control     | Forged / self-signed client certificate | Node TLS 1.3 rejects handshake before HTTP handler |
| **NEG-11**  | Backup Restore   | Corrupted archive header / invalid tar format | Preflight check rejects before mutating live files |
| **NEG-12**  | Backup Restore   | SQLite DB file in archive corrupted | SQLite integrity check fails before replacing live DB |
| **NEG-13**  | Node Deploy    | SSH pipeline interrupted mid-execution | Panel recovery journal does NOT enter `COMMITTED` |
| **NEG-14**  | Node Deploy    | `node add` claims a name `state.json` already holds for another address | Explicit fail-fast rejection before API mutation; no duplicate DB entities or hosts |
| **NEG-15**  | Panel API Auth   | API request with expired or forged JWT | Panel returns 401 Unauthorized |

#### Scenario: A registered Node name claimed for another address is rejected without mutation (NEG-14)

- **GIVEN** `node-1` is registered in Panel `state.json` for one address, and all associated API objects exist
- **WHEN** `gowave-auto.sh node add node-1` is invoked with the same name and a different address
- **THEN** the command exits nonzero with the existing-name rejection naming the address the record holds, before constructing `GoWaveClient` or issuing any Panel API request; `state.json` is unchanged and the existing single node, profile, hosts, and inbounds remain unchanged
- **AND** the same name at the address the record already holds is the same node answering again — the retry the wizard re-enters — so it is accepted and keeps that node's uuid

#### Scenario: Partial SSH deployment leaves no false COMMITTED journal state (NEG-13)

- **GIVEN** SSH connection to Node is interrupted mid-installation
- **WHEN** the runner inspects the recovery journal on Panel
- **THEN** journal state is NOT `COMMITTED`; it is in a failure or recovery-required state requiring operator
  action before the Node is considered registered
- **AND** the recorded rollback removes the partial Panel entities and the Node entry from `state.json`, leaving
  its content equal to the pre-dispatch snapshot apart from the update timestamp, and releases the host mutation lock

#### Scenario: Preflight, lifecycle, and protocol scenarios verified (NEG-01..NEG-10)

- **GIVEN** isolated fixtures for NEG-01..NEG-04, an isolated ACME failure setup for NEG-05, and a confirmed disposable VPS for the live scenarios
- **WHEN** runner executes NEG-01 through NEG-10 per the normative matrix
- **THEN** each scenario terminates or fails at the expected boundary; NEG-07 and NEG-08 bound Panel
  detection of Node unavailability and reconnection within configured timeouts; NEG-10 rejects forged
  client certificate at TLS handshake before HTTP handler executes

#### Scenario: Backup and restore negative scenarios verified (NEG-11, NEG-12)

- **GIVEN** disposable VPS confirmed and negative test suite enabled
- **WHEN** runner executes NEG-11 (corrupted archive) and NEG-12 (corrupted SQLite DB in archive)
- **THEN** NEG-11: restore rejects before modifying live data; NEG-12: restore fails before stopping or
  replacing the live DB

#### Scenario: Forged or expired Panel JWT is rejected (NEG-15)

- **GIVEN** the runner has an otherwise valid authenticated Panel API session
- **WHEN** it sends a protected Panel API request with a forged or expired JWT
- **THEN** the Panel returns HTTP 401 and the request is recorded as an authentication-negative PASS

---

#### Scenario: Negative suite PASS requires all fifteen scenarios to pass

- **GIVEN** `TEST_NEGATIVE_SUITE=true`
- **WHEN** the negative phase completes with any scenario `FAIL`, `SKIP`, `NOT_RUN`, `PARTIAL`, or `INCOMPLETE`
- **THEN** `negative_tests` is not `PASS` and overall status cannot be `PASS`; it is `FAIL` for a failed
  assertion and `INCOMPLETE` when required evidence or execution is missing

#### Scenario: Negative suite cannot be silently skipped for a passing run

- **GIVEN** `TEST_NEGATIVE_SUITE=false`
- **WHEN** the full run reaches the negative-test phase
- **THEN** all 15 negative scenarios are explicitly recorded as `SKIP` and overall status is `INCOMPLETE`;
  the run MUST NOT be reported as `PASS`

---

### Requirement: Global Certbot Deploy Hook Ownership

Installers SHALL protect the shared Certbot deploy hook through explicit transaction ownership.
A pre-existing unowned hook blocks mutation; a transaction-created hook is journaled and may be removed only
while its recorded identity and digest still match. Unverifiable ownership requires incomplete recovery.

#### Scenario: Pre-existing global deploy hook blocks installation safely

- **GIVEN** Panel or Node already has a deploy hook at the managed path, including a symlink or non-regular object
- **WHEN** the runner performs disposable-baseline and hook-ownership preflight
- **THEN** it fails before remote mutation and preserves the original path, target, bytes, owner, group, and mode

#### Scenario: Transaction-created hook is cleaned up only while still owned

- **GIVEN** the hook path was absent at preflight and the current transaction creates the managed hook
- **WHEN** a later installation failure triggers compensation
- **THEN** rollback removes the hook only if the journal proves transaction ownership and the current identity/digest still match; a modified/replaced path is preserved and cleanup is marked incomplete

#### Scenario: Uncatchable Node termination is recovered before the next mutation

- **GIVEN** a previous Node deployment was terminated by SIGKILL, kernel panic or power loss after writing an uncommitted transaction journal
- **WHEN** the next authenticated Node management or recovery entrypoint is invoked
- **THEN** it discovers and reconciles the uncommitted journal before accepting any new mutation; if recovery cannot be fully verified, it rejects the new operation, retains the journal and reports INCOMPLETE

#### Scenario: PRESERVE reports package-manager residuals without claiming OS baseline restoration

- **GIVEN** the installation transaction has installed or upgraded OS packages and package post-install scripts have created service defaults
- **WHEN** compensation or teardown completes under TEST_TEARDOWN_POLICY=PRESERVE
- **THEN** the report records the package changes as retained residual state and distinguishes transaction compensation from restoration of the original OS baseline; the VPS is not eligible for another clean-baseline run until re-imaged or restored through the verified snapshot procedure

### Requirement: Signal-Safe and Verifiable Transaction Compensation

Node deployment and Panel orchestration SHALL provide crash/signal-safe, transaction-scoped compensation.
A cleanup attempt SHALL NOT be considered successful until each required resource has been verified against
the ownership journal and pre-install baseline.

#### Scenario: Node deployment is interrupted by a signal

- **GIVEN** remote Node deployment has mutated at least one resource and has not committed
- **WHEN** the remote shell receives HUP, INT or TERM
- **THEN** it stops starting new mutations, persists interruption state, executes compensation exactly once,
  verifies the result, and exits nonzero; secret/temp-file cleanup alone is not sufficient

#### Scenario: Remote rollback cannot claim success after a failed cleanup step

- **GIVEN** the Node rollback encounters a Certbot, filesystem, NGINX, systemd, UFW or sysctl cleanup error
- **WHEN** the compensator reports its result to Panel
- **THEN** it returns a versioned per-resource result with status INCOMPLETE, nonzero exit and retained
  recovery journal; exit zero and ROLLED_BACK are permitted only after all required final states are verified

#### Scenario: Node and Panel API rollback results are both required

- **GIVEN** Node compensation succeeds but Panel API rollback fails, or vice versa
- **WHEN** Panel finalizes the failed node add transaction
- **THEN** it retains both recovery records, reports the overall operation as INCOMPLETE, and MUST NOT
  mark the transaction rolled back or committed until both sides are verified

### Requirement: Teardown Policy Enforcement

The runner SHALL accept one mutually exclusive `TEST_TEARDOWN_POLICY`: `PRESERVE` (default) or
`RESTORE_SNAPSHOT`. `DESTROY` and invalid restore configurations fail preflight before remote modification.
Teardown is reported separately from test outcome; overall `PASS` requires the selected policy to complete.

#### Scenario: Destroy policy rejected before the run starts

- **GIVEN** `TEST_TEARDOWN_POLICY=DESTROY`
- **WHEN** configuration preflight validates the teardown policy
- **THEN** preflight fails before any remote modification and records that destruction is unsupported in v1

#### Scenario: Preserve policy after success or failure

- **GIVEN** `TEST_TEARDOWN_POLICY=PRESERVE`
- **WHEN** the test run completes with any test outcome
- **THEN** diagnostics are collected, the actual test outcome is retained, and teardown is recorded separately as
  `PASS`; `PRESERVE` itself does not uninstall, restore, reimage, or destroy either VPS, so all mutations made by
  the test run remain in place and the next run requires operator re-image or verified snapshot restoration

#### Scenario: Snapshot restore hook configuration and protocol are validated

- **GIVEN** `TEST_TEARDOWN_POLICY=RESTORE_SNAPSHOT`
- **WHEN** configuration preflight validates the teardown policy
- **THEN** both `PANEL_SNAPSHOT_ID` and `NODE_SNAPSHOT_ID`, an absolute `SNAPSHOT_RESTORE_HOOK` path,
  and `SNAPSHOT_RESTORE_HOOK_SHA256` MUST be supplied; the hook MUST be an absolute path to a non-symlink regular executable owned by the
  runner user or root, not group/world-writable, and its digest MUST match before the run and immediately before execution. Missing or invalid values fail
  preflight before remote modification.

#### Scenario: Restore hook receives a versioned request and returns both restored resources

- **GIVEN** preflight accepted both snapshot IDs and the SHA256-pinned external restore hook
- **WHEN** teardown invokes the hook directly without a shell, passing JSON on stdin
- **THEN** the request contains `schema_version: 1`, `action: "restore"`, `test_run_id`, and
  `panel`/`node` objects containing `address` and `snapshot_id`; the hook exits zero and returns valid
  JSON with `schema_version: 1`, `status: "RESTORED"`, and matching `snapshot_id` plus `restored: true`
  for both hosts. Hook execution is bounded by `RESTORE_TIMEOUT`.

#### Scenario: Snapshot restore reacquires the remote lock pair before baseline verification

- **GIVEN** snapshot restoration has rebooted one or both VPS; the original lock-holder session on a non-rebooted host may still be alive
- **WHEN** both restored VPS become reachable again
- **THEN** the runner explicitly closes/releases both original holder sessions (including any surviving session), confirms termination, then reacquires a fresh pair in deterministic address order before validating saved run identity and the clean baseline. It never acquires a replacement lock while its own previous holder may still own that host lock. If another controller acquires either lock during the release/reacquisition window, any lock already reacquired is released and teardown becomes `TEARDOWN_FAILED`; failure to reacquire, identity mismatch, or baseline mismatch also yields `TEARDOWN_FAILED`, never `PASS`

#### Scenario: Single-host snapshot reboot does not self-deadlock lock reacquisition

- **GIVEN** only Panel (or only Node) is rebooted by the restore hook and the other VPS remains online with its original SSH lock-holder session
- **WHEN** both hosts become reachable and the runner prepares the post-restore baseline check
- **THEN** it closes/releases the surviving old holder before acquiring the pair again; the test proves no self-deadlock, both locks are held during baseline verification, and a competing controller winning either lock causes safe `TEARDOWN_FAILED`

#### Scenario: Snapshot restore hook success requires baseline verification

- **GIVEN** the restore hook returns valid `RESTORED` JSON with matching IDs and the runner has reacquired both remote locks
- **WHEN** the runner recollects the Phase 0 baseline manifest while holding both locks
- **THEN** the required clean-baseline invariants match the pre-install manifest; only then may teardown be `PASS`

#### Scenario: Snapshot restore hook does not restore both hosts

- **GIVEN** preflight accepted the SHA256-pinned restore hook and both snapshot IDs
- **WHEN** the hook times out, exits nonzero, returns invalid/mismatched JSON, or restored VPS fail the baseline check
- **THEN** teardown is `TEARDOWN_FAILED`; neither test nor teardown status may be represented as overall `PASS`

---

### Requirement: Pair-Wide Run Locking

The runner SHALL prevent concurrent mutating runs against either target VPS, including runs started from
different Control Machines. It SHALL use a local process lock as a fast guard and authoritative kernel locks
on both Panel and Node, held for the complete mutating operation. Remote locks SHALL be acquired in
deterministic address order and MUST be held through dedicated SSH lock-holder sessions.

#### Scenario: A second Control Machine cannot acquire an occupied VPS

- **GIVEN** one runner holds the authoritative remote lock on either target VPS
- **WHEN** another runner attempts a run against the same Panel or Node from another Control Machine
- **THEN** it fails before remote modification; a lock-file's mere existence is not treated as ownership

#### Scenario: Loss of a remote lock-holder session fails closed

- **GIVEN** a mutating run holds both remote locks
- **WHEN** either SSH lock-holder session is lost
- **THEN** the runner stops starting mutating phases, records `INCOMPLETE`, and MUST NOT resume until it has
  reacquired both locks and revalidated the saved run state

---

### Requirement: Shared Mutation Lock Across All Management Entry Points

The runner SHALL coordinate with every supported GoWave mutation command on both VPS through the same
host-wide kernel lock protocol. A separate E2E-only lock does not provide exclusivity against ordinary
operator commands.

#### Scenario: Existing management command is blocked while the E2E run owns the host

- **GIVEN** the E2E runner holds the pair-wide lock on Panel and Node
- **WHEN** another session invokes gowave-auto.sh install, node add/rollback, domain-change,
  channel switch, uninstall, backup restore, or Node remote_payload/remote_rollback without the
  active run's re-entrant lease
- **THEN** the command fails before its first mutation; it cannot bypass the E2E lock by using a separate
  lock file or by not acquiring a lock

#### Scenario: Runner-owned nested command does not release exclusivity

- **GIVEN** the E2E runner holds both remote locks and supplies a valid run-bound lease through stdin to a
  child deployment/rollback command
- **WHEN** that child performs its authorized mutations
- **THEN** it is accepted only while the original kernel lock holder and lease remain valid; another
  controller still fails to acquire either host lock, and a stale/replayed lease is rejected after holder loss

#### Scenario: Unsafe remote lock path is rejected

- **GIVEN** the remote lock file or any parent directory is a symlink, non-regular object, wrong-owner
  file, or has unsafe permissions
- **WHEN** the runner acquires the pair-wide lock
- **THEN** it fails closed before any remote modification and does not follow, replace or unlink the object

### Requirement: Durable Run State for Partial CLI Modes

The runner SHALL persist an atomic mode-`0600` `run-state.json` under `artifacts/live-vps/<TEST_RUN_ID>/`
containing non-secret execution metadata, phase statuses, and timestamps. Partial modes following `preflight`
SHALL require `--run-id` and a matching state record. The runner SHALL never overwrite existing run directories
or persist credentials, tokens, or secret keys.

#### Scenario: Run ID cannot escape the artifact root

- **GIVEN** an operator supplies a `--run-id` containing `..`, a path separator, NUL, or a symlinked path component
- **WHEN** the CLI validates the run ID and constructs its artifact directory
- **THEN** the CLI rejects it before creating files or contacting either VPS; accepted IDs match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and resolve strictly below `artifacts/live-vps/`

#### Scenario: Partial mode cannot resume a different run or repeat completed installation

- **GIVEN** preflight has created a stored run state for a specific repository commit, Panel/Node addresses
  and non-secret config identity
- **WHEN** `install`, `verify`, `traffic`, `negative`, or `teardown` is invoked with the printed run ID
- **THEN** the runner verifies the matching state and prerequisite phase statuses before remote modification;
  completed phases are not repeated implicitly; missing state, mismatched identity or unmet prerequisites fail
  closed. `install` requires preflight PASS, reacquires both remote locks, and re-collects the disposable
  baseline while holding those locks; any drift from the stored preflight snapshot fails before modification.
  `verify` requires install PASS, `traffic` requires verification PASS, `negative` requires an installed
  disposable environment, and `teardown` requires the original baseline and diagnostic state.

---

### Requirement: Redacted Diagnostic Artifact Collection
The runner SHALL write `result.json`, `junit.xml`, `summary.txt`, and structured diagnostics to `artifacts/live-vps/<TEST_RUN_ID>/`. Artifacts SHALL exclude credentials, `.env` values, private keys, passwords, scoped tokens, private subscription parameters, raw subscription identifiers, dashboard prefixes, raw HTTP requests and sensitive headers. Diagnostic collection SHALL export only explicitly allowed facts, not raw logs or command transcripts followed by redaction.

#### Scenario: Redacted copy of credentials file
- **GIVEN** diagnostics collection runs on Panel
- **WHEN** the runner checks `/root/gowave-credentials.txt` for a diagnostic summary
- **THEN** only known field names and presence or absence are recorded; no credential value appears in any artifact.

#### Scenario: Diagnostic files contain required safe fields
- **GIVEN** a completed test run (any outcome)
- **WHEN** the runner writes diagnostic files to the artifacts directory
- **THEN** they record structured OS/kernel and package versions, managed unit state, listener protocols and ports, NGINX validation outcome, firewall facts, public certificate metadata, API object summaries, traffic outcomes and timing metrics.
- **AND** unavailable facts are identified without copying journal messages or command output into the artifacts.

#### Scenario: Collector failure cannot publish request data
- **WHEN** a collected source contains synthetic request markers or a remote diagnostic command fails with arbitrary text
- **THEN** the exported diagnostics and enclosing result files retain only allowed facts or a bounded failure category; no raw output or request marker appears.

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

### Requirement: Local Operator Credential Bootstrap and Cleanup

Live VPS acceptance SHALL use the local Linux operator controller. GitHub Actions MUST NOT store target VPS
passwords or permanent SSH private keys. The controller SHALL verify host identity before password auth and
revoke temporary keys after the run.

#### Scenario: Host identity is verified before password authentication

- **GIVEN** the controller has opened an unauthenticated SSH connection
- **WHEN** the operator does not confirm the provider-console SHA-256 fingerprint exactly
- **THEN** the controller aborts before requesting or sending the password

#### Scenario: Temporary access is bounded and revoked

- **GIVEN** the operator has authenticated and the controller is bootstrapping a VPS
- **WHEN** the temporary public key is installed
- **THEN** a persistent two-hour remote expiry timer is already enabled
- **AND** the controller attempts immediate revocation and independently verifies marker removal and timer inactivity
- **AND** unverified cleanup downgrades an otherwise successful run to INCOMPLETE

### Requirement: Per-Case Data-Plane Packet Evidence

Each Xray and Mihomo request SHALL use simultaneous inbound captures on both VPS. PASS requires intended-host ingress, zero matching ingress on the other host, and the expected egress IPv4. Missing evidence SHALL be INCOMPLETE; aggregate counters MUST NOT be a PASS fallback. PCAP files and payloads MUST NOT be persisted. A case recorded `FAIL` or `INCOMPLETE` SHALL carry what each capture produced, per side, and a missing summary SHALL be recorded as missing.

#### Scenario: Selected VPS receives the proxy request

- **GIVEN** a single Xray or Mihomo proxy request is in progress
- **WHEN** both VPS packet captures are active, filtered only by the exact proxy destination port, and their observed source addresses are compared with the control-machine IPv4 each target reports on the runner's SSH session
- **THEN** the intended VPS records at least one matching packet and the other VPS records zero
- **AND** the observed egress IPv4 matches the expected egress of the intended VPS

#### Scenario: Packet evidence is unavailable or ambiguous

- **GIVEN** tcpdump, target-reported source-IP identity, endpoint port, or a valid capture summary is unavailable, or every captured packet came from an address other than the reported control IPv4
- **WHEN** the traffic case is evaluated
- **THEN** the case is INCOMPLETE, the non-matching source addresses are recorded, and aggregate interface counters MUST NOT be used to mark it PASS
- **AND** no PCAP or packet payload is persisted

#### Scenario: Traffic reaches the wrong VPS

- **WHEN** the other VPS captures matching inbound packets during a proxy case
- **THEN** the individual case MUST be FAIL even if the egress IPv4 matches the expected value, and even when the measured path verdict is `relayed`, `undetermined` or `unknown`

#### Scenario: A non-PASS case carries the evidence its captures produced

- **GIVEN** one request fails or is classified unmeasured while both captures were started
- **WHEN** the case record is written
- **THEN** it carries the packet counts, the expected source address and the observed other addresses of each capture side separately
- **AND** a side whose capture returned no summary is recorded as missing, while a completed side keeps its counts
### Requirement: Local interactive operator entrypoint

The system MUST provide a Linux local operator entrypoint that collects both targets' public IPv4 addresses, SSH ports, logins and hidden SSH passwords, the Panel and REALITY domains, the Node NGINX and REALITY domains, and the ACME registration email. Exactly two Panel domains and two Node domains are required; each host's Vision domain is independently optional and adds only its own inbound.

#### Scenario: Five-domain input is validated before network access

- **WHEN** the operator enters the two target addresses and the domain names (five when both Vision domains are enabled, four when neither is)
- **THEN** the controller validates all values with the strict configuration parser before opening either SSH connection
- **AND** invalid IPs, duplicate domains, invalid FQDNs, or unsupported SSH accounts abort without contacting either VPS

#### Scenario: Password is hidden and not persisted

- **WHEN** the operator enters an SSH password
- **THEN** the password is read through a hidden prompt and passed only to the in-memory SSH authentication call
- **AND** the password MUST NOT appear in argv, environment variables, config files, logs, reports, or CI secrets

### Requirement: Out-of-band SSH host identity verification

The controller MUST verify each target's SSH host key before sending its password. It MUST display the SHA-256 fingerprint and require the operator to confirm the exact fingerprint obtained independently from the VPS provider's trusted console. It MUST NOT silently trust a key obtained only from the network.

#### Scenario: Host key is confirmed

- **WHEN** the observed SSH host-key fingerprint exactly matches the operator-confirmed fingerprint
- **THEN** password authentication may proceed
- **AND** the exact host key is written to a private temporary known_hosts file for subsequent OpenSSH connections

#### Scenario: Host key is not confirmed

- **WHEN** the fingerprint does not match or the operator declines confirmation
- **THEN** the controller aborts before sending the password and before modifying the VPS

### Requirement: Temporary SSH access with remote expiry

After successful password authentication, the controller MUST generate a per-run Ed25519 keypair and install only the public key with a unique run marker. It MUST install and enable a persistent remote expiry timer before appending the key. The expiry action MUST remove only the exact key entry created by this run and MUST survive VPS reboot.

#### Scenario: Temporary key is installed

- **WHEN** password authentication and root identity verification succeed
- **THEN** a per-host temporary public key is added without replacing existing authorized_keys entries
- **AND** a persistent two-hour expiry timer is active before the key becomes usable

#### Scenario: Bootstrap fails after expiry is armed

- **WHEN** any bootstrap operation fails after timer installation
- **THEN** the controller attempts immediate cleanup
- **AND** the remote timer remains the bounded fallback if immediate cleanup cannot be verified

### Requirement: Immediate credential revocation gates overall status

The controller MUST attempt immediate removal of temporary SSH access after the E2E subprocess exits. It MUST independently verify that the run-specific marker is absent and the remote expiry timer is inactive. An unverified cleanup MUST downgrade an otherwise successful run to INCOMPLETE and update JSON, JUnit, and text reports.

#### Scenario: Immediate revocation succeeds

- **WHEN** the run-specific authorized_keys marker is absent and the expiry timer is inactive
- **THEN** the cleanup phase is PASS

#### Scenario: Immediate revocation cannot be verified

- **WHEN** SSH cleanup fails or the marker/timer state cannot be independently verified
- **THEN** the cleanup phase is INCOMPLETE
- **AND** an otherwise PASS overall result MUST become INCOMPLETE
- **AND** the persistent remote expiry timer MUST remain armed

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
- **THEN** производственные доступы остаются на локальной машине, а исполнитель использует временные SSH-ключи со строгой проверкой ключа сервера.

#### Scenario: Controller access lifecycle is exercised against real sshd
- **WHEN** интеграционный сценарий проходит успешный запуск, ошибку и прерывание контроллера на одноразовых целях
- **THEN** настоящие sshd и systemd подтверждают отказ при неверном отпечатке, ограниченный срок доступа, непосредственный отзыв ключа и таймера и отсутствие тестовых секретов в экспортируемых результатах
- **AND** невозможность подтвердить отзыв не превращается в PASS; ни один адрес назначения не выходит за разрешённую изолированную топологию.

### Requirement: Redaction writes never follow symlinks

A redaction writer SHALL create its temporary file in the target directory with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`, write, fsync and rename over the target, so a pre-planted symlink cannot redirect captured output.

#### Scenario: A planted symlink is not followed

- **GIVEN** a symlink placed at the temporary path a redaction writer would use
- **WHEN** the writer runs
- **THEN** it refuses or replaces the temporary path without writing through the link, and the link target is unchanged

#### Scenario: Captured output is written atomically

- **WHEN** redaction completes
- **THEN** the target holds the redacted text, its mode is `0600`, and no temporary sibling remains

### Requirement: Prerequisite and verification failures report their real status

A live-run failure caused by an absent prerequisite SHALL be recorded and exited as INCOMPLETE, and a verification failure SHALL fail the run naming the case; neither SHALL be swallowed or converted into a skipped case.

#### Scenario: A missing prerequisite is INCOMPLETE

- **GIVEN** a run whose prerequisite (a tool, a host or a credential) is absent
- **WHEN** the run ends
- **THEN** the exit status and the artifact both say INCOMPLETE, not FAIL

#### Scenario: A signature failure is not swallowed

- **GIVEN** a case whose signature or integrity check raises
- **WHEN** the runner records the case
- **THEN** the run fails, the case is named, and no case silently disappears from the report

### Requirement: Startup advisory for a run that cannot measure everything

The runner SHALL state whether its ACME mode makes delivered subscriptions untrusted to ordinary clients, printed before the first host contact, and, as soon as the path is measured and before any installing phase, what the UDP path to each target permits. Both statements SHALL lead `summary.txt` before the phase breakdown and SHALL be recorded in `result.json`. A production run with direct paths SHALL print one neutral line and no warning block.

#### Scenario: A staging run announces untrusted links before any host contact

- **WHEN** the operator starts a run with `ACME_MODE=staging`
- **THEN** the first lines of the run state that links from this run will not be accepted by ordinary clients
- **AND** that statement is printed before the first SSH connection to either target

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


### Requirement: Positive-control probe of the Hysteria2 UDP path

The runner SHALL measure, per existing target and per Hysteria2 port, whether datagrams sent from the Control Machine arrive, capturing that port over UDP and a TCP control in one window. It SHALL report `arrived/direct`, `arrived/relayed` with the observed address, `blocked`, or `unknown` with a reason. `blocked` SHALL require a completed UDP summary, zero datagrams from the target-reported control address, and at least one control packet from that address; anything else is `unknown`.

#### Scenario: Datagrams arrive from the control address

- **GIVEN** the target reports the Control Machine's SSH source address
- **WHEN** the UDP capture counts datagrams whose sources include that address
- **THEN** the verdict is `arrived/direct` and the number sent and received is recorded
- **AND** any other source address is recorded without changing the verdict

#### Scenario: Datagrams arrive only through another address

- **WHEN** the UDP capture counts datagrams and none of them came from the target-reported control address
- **THEN** the verdict is `arrived/relayed` and the observed source address is recorded with it

#### Scenario: The target reports no control address

- **WHEN** the target does not report the Control Machine's address for the SSH session
- **THEN** the verdict is `arrived/undetermined` and it is gated like `relayed`, never as direct

#### Scenario: Datagrams are absent while the control arrives

- **WHEN** the UDP capture completes with zero datagrams from the control address and the TCP capture counted at least one packet from that address
- **THEN** the verdict is `blocked`, and both counts are recorded

#### Scenario: The measurement itself cannot be trusted

- **WHEN** the capture produces no summary, the Control Machine cannot send, or the only control packet came from another address
- **THEN** the verdict is `unknown` with its reason and MUST NOT be reported as `blocked`
- **AND** the verdict never changes a case verdict by itself

### Requirement: Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups
The Live VPS E2E runner SHALL verify Cascade routing on real servers (обе двухсерверные схемы — с локальным входом или выходом; опционально три сервера через разрешённые ключи `EXIT_*` в `tools/live_vps/config.py`) across the five Cascade transports using pinned Xray and Mihomo clients consuming real HTTPS subscriptions, proving Exit IP egress, Mihomo/Xray HY2 UDP/443 markers, optional direct/bypass Entry egress, отсутствие прямого выхода при отказе магистрали, and clean teardown.

#### Scenario: Real clients prove Cascade, Mihomo HY2 UDP/443, bypass, and fail-closed outage on live VPS
- **WHEN** the Live VPS runner executes Cascade verification with real Xray and Mihomo clients in 2-server or 3-server (`EXIT_*`) mode
- **THEN** Cascade probes show Exit server egress IP and Entry-to-Exit ingress across the 5 Cascade transports, для Xray и Mihomo отдельно подтверждены входной QUIC на UDP/443 и доставка полезной UDP-нагрузки с уникальной меткой на конечный UDP/443; отказ магистрали не перенаправляет трафик на DIRECT или другой выход.

#### Scenario: Live quota combines direct and Cascade usage for one identity
- **WHEN** проверочный пользователь успешно передаёт трафик по прямой и каскадной записям из HTTPS-подписки и лимит достигается только суммой этих передач
- **THEN** прогон сверяет расход того же ID и статус `LIMITED` в Панели, а после синхронизации нод подтверждает отказ свежих соединений по обеим записям без повторного начисления расхода магистрали. Для Hysteria2 результат по уже открытому QUIC-соединению и окно наблюдения записываются отдельно от отказа свежих соединений и проверки доставки UDP-нагрузки.

#### Scenario: Cascade live run restores or tears down managed state cleanly
- **WHEN** a Live VPS Cascade test finishes or aborts on a failure
- **THEN** rollback or teardown restores Panel profiles, squads, Hosts, and `state.json` cleanly, leaving no leaked credentials or orphaned services.

### Requirement: Базовая пара проверяется дополнительно к полной матрице
Приёмка SHALL отдельно от полной матрицы проверять наборы 1 и 2 через реальные подписки и оба закреплённых клиента, включая подтверждение входа, выхода и UDP Hysteria2. Отсутствие ожидаемой записи не уменьшает расчётный объём проверки.

#### Scenario: Умолчания новой установки
- **WHEN** две новые ноды принимают набор 1 по умолчанию
- **THEN** ожидаются шесть подключений и 12 проверок; добавление Vision на одной стороне даёт семь и 14, на обеих — восемь и 16. Пропущенная проверка исключает PASS. Полные 20/22/24 проверки выполняются отдельно с явно выбранной совместимостью. Максимум на ноду — шесть прямых транспортов, на каскад — пять: Trojan gRPC доступен только напрямую.
