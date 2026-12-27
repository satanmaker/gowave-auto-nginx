# traffic-routing Specification

## Purpose

Provides high-performance SNI stream multiplexing on managed TCP/443, TLS termination, REALITY fallback cover, inbound transport proxying via NGINX with strict PROXY protocol boundaries, and native Hysteria2 QUIC/TLS termination on managed UDP/443 using each traffic node's primary certificate identity.

## Requirements

### Requirement: NGINX Stream SNI Demultiplexing on Port 443
The routing subsystem SHALL bind public TCP 443 through NGINX Stream, route visible TLS SNI to role-specific loopback listeners and preserve PROXY protocol boundaries. Explicit Panel server Cover domain names SHALL route directly to its Cover site. Remote node domain SNI SHALL reach its transport/Cover-site listener without exposing Panel/API; REALITY and optional Vision SHALL retain authenticated traffic and Cover-site-only fallback.

#### Scenario: Route traffic for panel domain
- **WHEN** public TLS SNI matches `panel_domain`
- **THEN** Stream forwards with PROXY protocol v1 to `127.0.0.1:7443` for Panel UI/API/subscriptions and configured TLS transports.

#### Scenario: Route traffic for REALITY domain
- **WHEN** SNI matches the server's REALITY domain
- **THEN** traffic reaches local REALITY at `127.0.0.1:8443` with PROXY protocol v1, or directly reaches the Cover site on a Panel-only server with no local REALITY inbound.

#### Scenario: Route default or missing SNI to REALITY
- **WHEN** SNI is unknown or absent
- **THEN** a traffic node server routes to local REALITY for Cover site fallback and a Panel-only server routes to the Cover site; neither route exposes Panel/API.

#### Scenario: Route traffic for optional Vision domain
- **WHEN** SNI matches enabled `vision_domain`
- **THEN** Stream forwards with PROXY protocol v1 to `127.0.0.1:8444`; disabled Vision creates no route.

#### Scenario: Xray Vision loopback PROXY protocol and HTTP fallback
- **WHEN** unauthenticated non-VLESS HTTP reaches Vision at 8444
- **THEN** Xray consumes PROXY protocol, terminates TLS and sends fallback with PROXY protocol to cleartext loopback Cover site listener 9444, never Panel.

#### Scenario: Route cover domain website directly to the cover site
- **WHEN** Panel server receives SNI matching its explicitly selected Cover domain or optional www alias
- **THEN** Stream routes directly to `127.0.0.1:9443`, serving the generated Cover site with a certificate valid for that name.

#### Scenario: Node edge NGINX Stream and HTTPS proxying
- **WHEN** public SNI matches a Remote node's Node domain, REALITY domain or enabled Vision domain
- **THEN** it reaches local 7443, 8443 or 8444 respectively; Node domain serves transport paths and the Cover site, its management and subscription paths are denied, and a same-zone Panel server's Cover domain is not adopted by the Remote node.

#### Scenario: XHTTP stream-up over a loopback HTTP/2 upstream
- **WHEN** an Xray or Mihomo client uses its issued XHTTP `stream-up` profile on `/xhttp-down/` through the Local node or Remote node
- **THEN** NGINX retains HTTP/2 on the TLS listener and forwards this path over cleartext HTTP/2 to `127.0.0.1:10001` using `grpc_pass`, without changing the public port, client transport, or WebSocket and Trojan routes.
- **AND** acceptance requires the expected payload through each client on both roles; TLS negotiation or a response to an invalid XHTTP request is insufficient.

#### Scenario: Xray REALITY loopback PROXY protocol acceptance
- **WHEN** Stream forwards a PROXY protocol v1 header to REALITY
- **THEN** Xray consumes it with `acceptProxyProtocol`, restores client source and proceeds without TLS framing errors.

### Requirement: Strict PROXY Protocol Boundaries and Sender/Receiver Isolation
The routing subsystem SHALL enforce PROXY protocol reception strictly from loopback addresses, rejecting injected PROXY headers from untrusted external networks.

#### Scenario: Enforce loopback trust for PROXY protocol
- **GIVEN** NGINX HTTPS listener at 7443 and Cover site listener at 9443 configured with `proxy_protocol`
- **WHEN** traffic arrives with PROXY protocol v1 from `127.0.0.1`
- **THEN** NGINX extracts the real client IP via `real_ip_header proxy_protocol;` and `set_real_ip_from 127.0.0.1;`, refusing PROXY headers from non-loopback IPs.

### Requirement: REALITY Cover Site Fallback
The routing subsystem SHALL serve the generated Cover site on loopback 9443 for unauthenticated REALITY fallback with PROXY protocol v1 and on the Remote node's primary HTTPS static route. The Panel server Cover domain and optional www SHALL be explicit owned names. Cover site responses SHALL NOT expose Panel, API or subscription content and unknown ordinary paths SHALL use the branded 404 page.

#### Scenario: Scanner probe fallback to Cover site
- **WHEN** an unauthenticated supported TLS probe reaches REALITY
- **THEN** Xray forwards to `127.0.0.1:9443` with `xver: 1`; NGINX terminates TLS 1.3, restores the source IP, serves Cover site content only and retains the dedicated safe probe audit policy.

#### Scenario: Rendered Cover site deployment
- **GIVEN** explicitly selected Panel server Cover domain `example.com` and optional `www.example.com`
- **WHEN** the Cover site is deployed
- **THEN** the site is rendered from bundled assets with directory mode 0755, all placeholders are substituted and surviving placeholders fail deployment; only selected names resolving to the intended server are included in direct routes and certificate SANs, with no last-two-label inference.

#### Scenario: Node primary static route and management denial
- **WHEN** a client requests the Remote node domain root, a known static asset, an unknown ordinary path or a Panel/API/subscription path
- **THEN** root and assets return the generated Cover site, unknown paths return branded 404, management paths are denied without control content, and valid XHTTP/WS/gRPC paths continue operating.

#### Scenario: Routing probes cannot reach management content
- **WHEN** unknown or absent SNI, mismatched HTTP Host or malformed ClientHello is probed on public 443
- **THEN** no unintended Panel/API/subscription content is returned; unsupported malformed handshakes may close without an HTTP response and public access to internal fallback listeners remains denied.

### Requirement: XHTTP Inbound Reverse Proxy
NGINX SHALL завершать TLS на 7443 для основного имени локальной или удалённой ноды и передавать XHTTP `stream-up` через HTTP/2 к локальному Xray, без буферизации и обрезания тела. Источник адреса — доверенный NGINX Stream, не внешняя цепочка заголовков.

#### Scenario: Client XHTTP streaming session
- **WHEN** клиент отправляет GET или POST по `/xhttp-down/` с собственным `X-Forwarded-For`
- **THEN** применяется `grpc_pass grpc://127.0.0.1:10001`, `client_max_body_size 0`, `access_log off`; `grpc_set_header` передаёт `X-Real-IP` и `X-Forwarded-For` как `$remote_addr`, не дополняя входной заголовок. Проверяются поток и IP со стороны Xray.

### Requirement: WebSocket and gRPC Inbound Proxying
При включённой совместимости NGINX на 7443 SHALL передавать WS и gRPC только на локальные обработчики. На локальной и удалённой нодах оба заголовка `X-Real-IP` и `X-Forwarded-For` заменяются на `$remote_addr`, восстановленный от доверенного NGINX Stream. Xray доверяет только сформированному `X-Forwarded-For` на этих локальных входах.

#### Scenario: WebSocket inbound upgrade
- **WHEN** клиент запрашивает `/ws` с Upgrade и присланной цепочкой адресов
- **THEN** NGINX сохраняет Upgrade и Connection для `http://127.0.0.1:10002`, не дописывает адрес через `$proxy_add_x_forwarded_for`, а Xray видит наблюдаемый адрес клиента, не первый адрес из запроса и не loopback.

#### Scenario: gRPC inbound pass-through
- **WHEN** клиент передаёт через `/trojan-grpc` один поток HTTP/2 с объёмом отправки 16 МиБ и подложным заголовком адреса
- **THEN** `grpc_pass` направляет поток на `grpc://127.0.0.1:10003`, Xray видит адрес клиента, приёмник подтверждает все байты в обе стороны. Проверка размера тела отключена для этого пути, не для всей Панели.

#### Scenario: Без совместимости
- **WHEN** выбран набор 1 или 2
- **THEN** пути WS и Trojan gRPC не ведут в Xray, порты 10002 и 10003 не заняты этими входами. XHTTP остаётся `stream-up` на `/xhttp-down/` с `grpc_pass` на 127.0.0.1:10001.

### Requirement: IPv4 and IPv6 Edge Listener Validation
The routing subsystem SHALL bind port 443 (Stream) and port 80 (HTTP) on IPv6 only after confirming an active global IPv6 address and default route on the server.

#### Scenario: Dual-stack binding on confirmed IPv6 host
- **GIVEN** a server (Panel server or Remote node server) with a global unicast IPv6 address and default IPv6 route (`ip -6 route show default`)
- **WHEN** NGINX configuration is generated
- **THEN** listeners include both `listen 443;` and `listen [::]:443;` in stream, and `listen 80;` and `listen [::]:80;` in HTTP block.

#### Scenario: Graceful omission of IPv6 listeners when IPv6 disabled
- **GIVEN** a server with IPv6 disabled in kernel (`net.ipv6.conf.all.disable_ipv6=1`) or lacking an IPv6 default route
- **WHEN** NGINX configuration is compiled
- **THEN** listeners bind strictly to IPv4 (`listen 443;` and `listen 80;`), omitting `[::]` directives to prevent fatal `Address family not supported` socket errors.

### Requirement: 3-Stage Dual-Lineage Let's Encrypt TLS Bootstrap Sequence
The installer SHALL issue primary, REALITY and optional Vision certificates through a temporary HTTP-01 webroot, activate production Stream/HTTPS, then dry-run renewal of each owned lineage without a randomized delay. The REALITY lineage SHALL include the Cover domain and optional www only when explicitly selected and owned by the Panel server. Without an explicit Cover domain, no Cover domain SHALL be inferred or added. Remote node certificates SHALL NOT claim Panel server cover names.

#### Scenario: Bootstrap certificates on fresh host
- **GIVEN** a clean server without pre-existing Let's Encrypt certificates
- **WHEN** the installer initiates TLS provisioning
- **THEN** it deploys temporary port 80 webroot `/var/www/gowave-acme`, binds IPv6 only when server IPv6 is active, starts NGINX, issues primary and REALITY certificates and optional Vision certificate via `certbot certonly --webroot`, adds only explicitly selected and validated Panel server cover names to the REALITY lineage, deploys production Stream and HTTPS using the selected live paths, verifies `certbot renew --dry-run` with NGINX online and refuses unmanaged host traffic.

#### Scenario: Port 80 serves ACME for every managed name
- **GIVEN** an active production port 80 vhost
- **WHEN** a plain HTTP request arrives for the server's primary, REALITY, enabled Vision or explicitly selected owned Cover domain name
- **THEN** `/.well-known/acme-challenge/` is served from `/var/www/gowave-acme` without redirection, other paths return `301 https://$host$request_uri`, and unmanaged names terminate with `444`.

#### Scenario: Prohibition of self-signed fallback certificates and fail-fast validation
- **GIVEN** an installer or domain-change process issuing certificates via Certbot ACME
- **WHEN** certificate issuance fails or produces an error
- **THEN** the affected provisioning operation halts with nonzero status without activating incomplete virtual hosts, no self-signed production fallback is generated, and certificate existence, validity exceeding 24 hours and private-public key consistency must be verified before production activation.

#### Scenario: Automated Certbot renewal deploy hook
- **GIVEN** an active installation with deployed Let's Encrypt certificates
- **WHEN** background ACME renewal succeeds via `certbot.timer`
- **THEN** `/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh` executes `nginx -t -q` and reloads NGINX with `nginx -s reload` only after successful validation, without manual intervention.

#### Scenario: Positional installation without explicit cover
- **GIVEN** a complete positional install invocation with no explicit cover configuration
- **WHEN** TLS bootstrap runs without interactive prompts
- **THEN** only the selected primary, REALITY and optional Vision identities receive certificates and routes; no Cover domain or www is inferred, requested as a SAN or activated as a cover alias, and REALITY fallback still serves the Cover site under its configured identity.

#### Scenario: Node shares the Panel's DNS zone
- **GIVEN** the Panel server owns `example.com` and optional `www.example.com`, and a Remote node on another IP uses `node-1.example.com`, `reality-node-1.example.com` and optional `vision-node-1.example.com`
- **WHEN** Remote node bootstrap or renewal runs
- **THEN** only the Remote node identities are issued or renewed, Panel server Cover domain and www are absent from Remote node SANs and ACME routes, and Panel server DNS, certificates and routes remain unchanged.

#### Scenario: Installation dry runs only the named owned lineages without delay
- **GIVEN** a Panel server or Remote node with its production NGINX configuration online and an unrelated Certbot lineage on the same server
- **WHEN** installation verifies certificate renewal
- **THEN** it dry-runs each selected owned lineage by name without a randomized pre-renewal delay, does not select the unrelated lineage, and does not replace active certificates or change the scheduling policy for ordinary renewals.

#### Scenario: Production issuance settings do not select the dry-run endpoint
- **WHEN** an installation that uses Let's Encrypt reaches the renewal dry run, including when its production issuance endpoint was set explicitly
- **THEN** the dry run uses Let's Encrypt staging, never production.
- **AND** an installation in the existing validated local ACME fixture mode uses its pinned fixture instead, with its configured trust checks intact.

#### Scenario: Failed dry run still fails installation
- **WHEN** any selected lineage fails its renewal dry run on either role
- **THEN** installation names the failing lineage, fails the provisioning operation, and follows the existing recovery path instead of reporting success.

### Requirement: Stream edge keeps an operational access log
The port-443 stream router SHALL write one access-log line per connection to a managed name on the server's own NGINX log. The line SHALL carry the SNI the client sent, the negotiated transport protocol, the client address and the local port. Normal Panel and transport HTTP requests SHALL NOT add access-log records; safe edge refusal events are separate from Stream records.

#### Scenario: A connection on a managed name is logged at the edge
- **WHEN** a client completes a request through the Panel server's or Remote node's 443 under a managed domain
- **THEN** the stream access log on that server holds a line with that domain as the SNI, the client's address and the port, and the request's own result is unchanged.

#### Scenario: The edge log does not become a request log
- **WHEN** the Panel or a transport location proxies a request behind the stream router
- **THEN** no additional stream line is written for it, and the Panel's and transports' normal HTTP access logging stays off.

#### Scenario: The log is rotated and its retention is documented
- **WHEN** the edge log grows on a long-running server
- **THEN** a logrotate rule rotates and compresses it, and the operator documentation states that the file records client addresses.

### Requirement: Explicit certificate identity and lineage ownership
Certificate provisioning SHALL map each role hostname to its owning server, intended SANs and selected live lineage. Panel server and Remote node SHALL adopt existing valid matching lineages consistently, reject unsuitable or unowned material, and verify served identity after activation. Same-zone Remote nodes SHALL NOT issue or renew the Panel server's Cover domain or www names.

#### Scenario: Three Node names share a Panel zone
- **WHEN** Remote node certificates are provisioned for Node domain, REALITY domain and enabled Vision domain
- **THEN** every lineage covers its intended Remote node identity, none claims the Panel server Cover domain and DNS ownership is checked before issuance.

#### Scenario: Existing suffixed lineage
- **GIVEN** a valid owned certificate under a suffixed lineage matches intended SANs and key
- **WHEN** either server role adopts it
- **THEN** generated listeners use its selected live path rather than an assumed basename, and the served certificate is verified from the client side.

#### Scenario: Invalid or cross-owned certificate
- **WHEN** a candidate has wrong SANs, an invalid lifetime, mismatched key, incompatible issuer mode or unsafe ownership
- **THEN** activation is refused without overwriting unrelated material and the operator receives a specific correction route.

#### Scenario: HTTP-01 ownership and renewal
- **WHEN** certificates are issued or renewal is exercised
- **THEN** TCP 80 serves ACME challenges locally for each owned managed name without redirect, non-challenge managed requests redirect to that name's HTTPS endpoint, unmanaged names are refused, and renewal reloads only a validated NGINX configuration.

#### Scenario: Failed certificate transition
- **WHEN** issuance, route activation, served-identity verification or renewal setup fails during a migration
- **THEN** previous owned routes and certificate references are restored and verified; unrelated lineages and the other server's Cover domain ownership remain untouched.

### Requirement: New Panels have a persistent dashboard prefix

A new managed Panel SHALL mount its dashboard on a `PANEL_BASE_PATH` of at least 16 characters from `[A-Za-z0-9]`, generated by a CSPRNG, whose first segment is neither `api` nor `metrics`, and SHALL NOT automatically migrate existing Panels. It SHALL NOT silently fall back to the standard dashboard path when the selected release cannot support the mount.

#### Scenario: Browser opens the prefixed login
- **WHEN** an administrator opens the generated HTTPS login URL through the public NGINX endpoint
- **THEN** the browser can load the login page, sign in, reload a dashboard route, and sign out with assets served under the configured prefix

#### Scenario: No unprefixed path serves the dashboard
- **WHEN** a visitor requests any path without the configured prefix on a new prefixed installation, including `/` and `/auth/login`
- **THEN** the response is `404`, carries no `Location` header pointing at the prefix, and contains no dashboard shell

#### Scenario: Two fresh installations differ
- **WHEN** two fresh installations are provisioned from the same release
- **THEN** each receives a different mixed-case prefix matching `^/[A-Za-z0-9]{16,}/?$`

#### Scenario: Unacceptable generated value is refused early
- **WHEN** the generated segment is shorter than the minimum, contains a character outside the accepted alphabet, or starts with `api` or `metrics`
- **THEN** the installation replaces or refuses that value before activating the public route rather than starting a Panel that will not serve the dashboard

#### Scenario: Existing installations retain their URL
- **WHEN** an existing Panel without a prefix is updated or reconfigured
- **THEN** its previous dashboard path remains unchanged unless the operator explicitly changes it outside this feature

#### Scenario: Selected release lacks prefix support
- **WHEN** a fresh managed installation would use an unsupported Panel release
- **THEN** installation reports why it cannot provide the required dashboard path before exposing a public dashboard

### Requirement: Dashboard login URL is separate from API and subscription URLs

A prefixed deployment SHALL publish its full HTTPS login URL as `PANEL_LOGIN_URL` in `/root/gowave-credentials.txt` while `PANEL_URL` stays the API origin, and public subscription paths and authentication policy stay unchanged. Managed lifecycle operations SHALL preserve the prefix and keep `PANEL_LOGIN_URL` consistent with the active hostname.

#### Scenario: Clients and automation keep using existing paths
- **WHEN** a client fetches an existing subscription path or automation uses the saved API origin
- **THEN** both use their existing root-based endpoints and the protected API still requires authentication

#### Scenario: Lifecycle preserves the dashboard path
- **WHEN** a prefixed Panel is reapplied, updated, restored from its backup, or moved to a new managed domain
- **THEN** the prefix stays the same and the protected saved URL points to the active hostname and prefix

#### Scenario: Failed domain change restores the saved login URL
- **GIVEN** a domain change has rewritten `PANEL_BASE_PATH` or the saved login URL and then fails its own verification
- **WHEN** the operation rolls back
- **THEN** the restored configuration and `/root/gowave-credentials.txt` describe the previous hostname, so the file never names a URL the restored Panel does not serve

#### Scenario: Completion output names the real login URL
- **WHEN** a prefixed installation finishes and prints its summary
- **THEN** the web UI line and the wizard's installed notice give the prefixed login URL or point to `/root/gowave-credentials.txt` for it, and no summary line offers a bare origin as the dashboard address

### Requirement: Managed HTTP logs exclude request secrets
Managed NGINX HTTP listeners SHALL NOT write raw request targets, paths, query strings, referrers, authorization headers, cookies, dashboard prefixes, or subscription identifiers to access or error logs, including inherited logs and service journal output. Intentional edge refusals SHALL leave a fixed event category and numeric outcome without request text.

#### Scenario: Successful HTTP requests leave no private fields
- **WHEN** a managed Panel UI, API, subscription, transport, ACME or Cover site route handles a successful request carrying distinct private markers
- **THEN** no new HTTP access or error record contains those markers or the raw request target, and response behavior is unchanged.

#### Scenario: Intentional HTTP refusals leave a safe event
- **WHEN** the Panel server rejects an invalid subscription target or a scanner path, or a Remote node denies a management request
- **THEN** the existing refusal behavior is unchanged and the server records a fixed event category and numeric outcome without request-derived text.

#### Scenario: HTTP processing errors leave no private fields
- **WHEN** a request on a managed listener is rejected before route handling, encounters a missing static resource, or fails to reach its upstream
- **THEN** new access and error records, including service journal output, contain no raw target or private fields, and the listener retains its existing response or close behavior.

#### Scenario: Cover audit retains the restored client address
- **WHEN** a client reaches the managed Cover site directly or through REALITY or enabled Vision fallback
- **THEN** the server retains a Cover site audit with the PROXY-restored client address and outcome, without recording request text.

#### Scenario: Managed configuration activation applies the safe policy
- **WHEN** an installer-managed NGINX configuration is newly activated or regenerated on a Panel server or Remote node
- **THEN** the active managed listeners use the safe HTTP policy without editing unrelated vhosts or deleting pre-existing log records.

#### Scenario: Bootstrap and production listeners coexist safely
- **GIVEN** смена домена требует временный ACME-сервер рядом с постоянным управляемым сервером порта 80
- **WHEN** конфигурация активируется
- **THEN** оба сервера применяют безопасную политику, а для каждого IPv4 и доступного IPv6 сокета существует не более одного сервера по умолчанию.
- **AND** запросы, отклонённые до выбора имени, не раскрывают данные в журналах.

#### Scenario: An unmanaged default server prevents safe activation
- **GIVEN** безопасную обработку управляемого сокета нельзя обеспечить без изменения чужого vhost или возникает конфликт сервера по умолчанию
- **WHEN** установщик проверяет и активирует конфигурацию
- **THEN** активация отклоняется, прежняя конфигурация сохраняется, а чужой vhost не изменяется.

### Requirement: Hysteria2 uses the node primary TLS identity
Xray supervised by GoWave Node SHALL terminate Hysteria2 QUIC/TLS on public UDP/443 using the owning node's selected primary certificate lineage. TCP/443 routing SHALL remain unchanged. Vision SHALL NOT be a dependency. The UDP listener SHALL NOT forward unauthenticated requests to the Panel, subscription API or other internal services.

#### Scenario: Each traffic node serves its own primary identity without Vision
- **GIVEN** a new All-in-One or Remote node without Vision
- **WHEN** a client connects to that node's primary public name over Hysteria2
- **THEN** the Local node presents the certificate selected for the Panel domain, or the Remote node presents the certificate selected for its own public Node domain. The client verifies the chain and hostname, including when the owned lineage has a suffix. No Vision certificate or new hostname is needed.

#### Scenario: Subjects outside the advertised name are refused
- **WHEN** a QUIC client supplies unknown SNI, or the advertised hostname does not match the served certificate
- **THEN** the listener or validating client rejects the connection; no administrative or subscription response is served by that UDP listener.

#### Scenario: Primary renewal is visible to an external QUIC client
- **WHEN** the selected primary certificate is renewed through the established ACME lifecycle
- **THEN** a fresh external QUIC connection sees the renewed certificate within one hour of successful deployment plus probe allowance and still transfers traffic with hostname and chain verification enabled. Renewal requires no Node restart and the same hostname's existing TCP routes keep serving. The result is not inferred solely from an NGINX reload or a file change.

### Requirement: Локальный приём REALITY
Xray SHALL принимать REALITY только на 127.0.0.1:8443 с `acceptProxyProtocol: true`. NGINX Stream сохраняет `proxy_protocol on`, сайт-прикрытие на 127.0.0.1:9443 получает `xver: 1`. Hysteria2 остаётся непосредственно в Xray на UDP/443.

#### Scenario: TCP и UDP на одном публичном порту
- **WHEN** проверяют сокеты ноды, прямое и каскадное подключение на TCP/443 и обычный HTTPS-запрос к имени REALITY
- **THEN** нет внешней или общей привязки 8443 ни в одном семействе IP, оба подключения работают, обычный запрос получает сайт-прикрытие, а UDP/443 не проходит через NGINX.
