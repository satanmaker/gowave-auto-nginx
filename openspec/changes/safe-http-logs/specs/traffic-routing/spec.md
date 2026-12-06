# Spec Delta

## ADDED Requirements

### Requirement: Managed HTTP logs exclude request secrets
Managed NGINX HTTP listeners SHALL NOT write raw request targets, paths, query strings, referrers, authorization headers, cookies, dashboard prefixes, or subscription identifiers to access or error logs, including inherited logs and service journal output. Intentional edge refusals SHALL leave a fixed event category and numeric outcome without request text.

#### Scenario: Successful HTTP requests leave no private fields
- **WHEN** a managed Panel UI, API, subscription, transport, ACME or cover route handles a successful request carrying distinct private markers
- **THEN** no new HTTP access or error record contains those markers or the raw request target, and response behavior is unchanged.

#### Scenario: Intentional HTTP refusals leave a safe event
- **WHEN** the Master rejects an invalid subscription target or a scanner path, or a Worker denies a management request
- **THEN** the existing refusal behavior is unchanged and the host records a fixed event category and numeric outcome without request-derived text.

#### Scenario: HTTP processing errors leave no private fields
- **WHEN** a request on a managed listener is rejected before route handling, encounters a missing static resource, or fails to reach its upstream
- **THEN** new access and error records, including service journal output, contain no raw target or private fields, and the listener retains its existing response or close behavior.

#### Scenario: Cover audit retains the restored client address
- **WHEN** a client reaches the managed cover directly or through REALITY or enabled Vision fallback
- **THEN** the host retains a cover audit with the PROXY-restored client address and outcome, without recording request text.

#### Scenario: Managed configuration activation applies the safe policy
- **WHEN** an installer-managed NGINX configuration is newly activated or regenerated on a Master or Worker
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

## MODIFIED Requirements

### Requirement: Stream edge keeps an operational access log
The port-443 stream router SHALL write one access-log line per connection to a managed name on the host's own NGINX log. The line SHALL carry the SNI the client sent, the negotiated transport protocol, the client address and the local port. Normal Panel and transport HTTP requests SHALL NOT add access-log records; safe edge refusal events are separate from Stream records.

#### Scenario: A connection on a managed name is logged at the edge
- **WHEN** a client completes a request through the Master's or the Worker's 443 under a managed domain
- **THEN** the stream access log on that host holds a line with that domain as the SNI, the client's address and the port, and the request's own result is unchanged.

#### Scenario: The edge log does not become a request log
- **WHEN** the Panel or a transport location proxies a request behind the stream router
- **THEN** no additional stream line is written for it, and the Panel's and transports' normal HTTP access logging stays off.

#### Scenario: The log is rotated and its retention is documented
- **WHEN** the edge log grows on a long-running host
- **THEN** a logrotate rule rotates and compresses it, and the operator documentation states that the file records client addresses.
