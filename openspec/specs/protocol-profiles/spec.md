# protocol-profiles Specification

## Purpose

Defines the configuration standards, GoWave API provisioning lifecycle, transport parameters, Host record entities, deterministic per-user subscription links (Xray and Mihomo), and verification scenarios for the five default native VPN transport profiles (plus optional VLESS XTLS Vision) supported in the MVP release.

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
The system SHALL support VLESS over WebSocket transport with TLS encryption for maximum CDN and proxy compatibility.

#### Scenario: VLESS WebSocket TLS connection
- **GIVEN** a client configured with VLESS WebSocket parameters matching `panel_domain` and `<ws_path>`
- **WHEN** the client negotiates a WebSocket connection via port 443
- **THEN** NGINX terminates TLS on 7443 and upgrades the TCP connection to Xray port 10002.

### Requirement: Native Trojan gRPC TLS Profile
The system SHALL support Trojan protocol over gRPC transport with TLS multiplexed behind `panel_domain`.

#### Scenario: Trojan gRPC TLS handshake
- **GIVEN** a client configured with Trojan gRPC parameters and valid user password
- **WHEN** the client sends gRPC calls over HTTP/2 to the Trojan service path
- **THEN** NGINX routes gRPC frames to Xray port 10003 and authenticates user traffic.

### Requirement: Optional Native VLESS XTLS Vision Profile
The system SHALL support an optional VLESS with direct XTLS-Vision flow (`xtls-rprx-vision`) routed through NGINX Stream port 443 into Xray port 8444 when a dedicated 3rd domain/subdomain (`vision_domain`) is provided.

#### Scenario: Optional VLESS XTLS Vision provisioning with 3rd domain
- **WHEN** a node is provisioned with `vision_domain`
- **THEN** Let's Encrypt issues certificates for `vision_domain`, Xray terminates TLS on port 8444 with `acceptProxyProtocol: true`, NGINX routes that domain to 8444, and non-VLESS HTTP fallback reaches loopback 9444. Vision adds one inbound and one Host to the five defaults.

#### Scenario: Default provisioning without optional Vision
- **WHEN** a new node is provisioned without `vision_domain`
- **THEN** exactly five default inbounds and five Hosts are provisioned, including Hysteria2; no Vision certificate, route or fallback vhost is created.

### Requirement: Automated Profile Provisioning via GoWave API
The installer SHALL provision five default inbounds plus optional Vision in one managed Config Profile per new node using the GoWave API. It SHALL associate exactly those inbounds to the node and verify the computed and applied Xray configuration.

#### Scenario: Single unified Config Profile provisioning with 5 inbounds
- **GIVEN** a newly installed GoWave Panel and registered Node
- **WHEN** the provisioning script executes
- **THEN** it creates one profile containing five default inbounds, or six with Vision, with unique node-scoped tags, `acceptProxyProtocol: true` only on REALITY 8443 and optional Vision 8444, loopback and cloud metadata egress blocks and random REALITY short IDs. It associates all generated inbound UUIDs and verifies `/api/config-profiles/{uuid}/computed-config` and the node's applied configuration.

#### Scenario: Cross-profile inbound association rejection (negative test)
- **GIVEN** an active GoWave Node associated with a primary Config Profile
- **WHEN** an API request attempts to link an inbound UUID belonging to a different Config Profile into `configProfile.activeInbounds`
- **THEN** GoWave rejects the transaction and leaves the Node's active profile and inbounds unmutated.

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
The system SHALL create and verify one corresponding Host through GoWave API for each provisioned inbound, with its public endpoint, node, profile, squad and transport settings. It SHALL keep the existing REALITY and TLS-over-TCP fingerprint policy.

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

### Requirement: Automatic Per-User Xray and Mihomo Subscription Links
The system SHALL provide two deterministic, per-user subscription URLs for every user: an Xray subscription URL (`GET /api/sub/{shortUuid}/v2ray-json`) and a Mihomo subscription URL (`GET /api/sub/{shortUuid}/mihomo`), ensuring Response Rules, templates, and User-Agent policies are properly configured, and displaying both links in the installer summary and CLI management commands.

#### Scenario: Deterministic retrieval of Xray subscription
- **GIVEN** an active user with short UUID `<shortUuid>` and a client sending a valid Xray User-Agent
- **WHEN** an HTTP GET request is made to `https://<public-domain>/api/sub/<shortUuid>/v2ray-json`
- **THEN** GoWave responds with HTTP 200, `Content-Type: application/json`, non-empty body (`body.strip() != ""`), valid Xray JSON containing at least 4 inbounds and zero internal loopback endpoints, and forwards `profile-update-interval: 24` and `Subscription-Userinfo` headers.

#### Scenario: Deterministic retrieval of Mihomo subscription
- **GIVEN** an active user with short UUID `<shortUuid>` and a client sending a valid Mihomo User-Agent
- **WHEN** an HTTP GET request is made to `https://<public-domain>/api/sub/<shortUuid>/mihomo`
- **THEN** GoWave responds with HTTP 200, `Content-Type: text/yaml` (or `text/yaml; charset=utf-8`), non-empty body (`body.strip() != ""`), valid Mihomo YAML containing at least 4 proxies matching `assets/mihomo/expected.yaml` with `GEOIP,private,DIRECT,no-resolve` private network bypass, and forwards `profile-update-interval: 24` and `Subscription-Userinfo` headers.

#### Scenario: Verification of GoWave Response Rules and Subscription Templates
- **GIVEN** a fresh or updated GoWave deployment
- **WHEN** subscription settings, templates, and User-Agent evaluation are tested
- **THEN** `DisableSubscriptionAccessByPath` is verified as false in `subscription_settings`, default subscription templates for `MIHOMO` (`DefaultTemplateMihomo`) and `XRAY_JSON` (`DefaultTemplateXrayJson`) exist in `subscription_templates`, requests with valid client User-Agents return HTTP 200, and requests with missing or empty User-Agent headers return HTTP 403 Forbidden.

#### Scenario: Live Trojan gRPC handshake and data transfer verification
- **GIVEN** a running All-in-One deployment and active Trojan gRPC inbound
- **WHEN** a client initiates an HTTP/2 gRPC handshake to port 443 with valid Trojan password and service path
- **THEN** NGINX terminates TLS, proxies gRPC frames via `grpc_pass` to port 10003, and Xray establishes an authenticated bidirectional VPN data session.

#### Scenario: Client parser and import validation
- **GIVEN** fetched Xray JSON and Mihomo YAML subscription payloads
- **WHEN** the Xray JSON payload is validated using official Xray core (`v24.11.30`+ / `v25.x` via `xray run -test -c`) and the Mihomo YAML payload is validated using Mihomo (`v1.19.22`+ / `v1.20.0`+ via `mihomo -t -f`)
- **THEN** both tools complete validation with exit code 0, verifying proxy outbounds contain valid public server addresses, port 443, and zero internal loopback or socket references.

#### Scenario: Protocol update reflection in subscriptions
- **GIVEN** an active user with working Xray and Mihomo subscriptions
- **WHEN** an administrator adds, updates, or disables an MVP protocol profile or Host record in GoWave
- **THEN** subsequent requests to both `/api/sub/<shortUuid>/v2ray-json` and `/api/sub/<shortUuid>/mihomo` immediately reflect the updated protocol configuration.

### Requirement: Validated Public Subscription Link Generation
The subscription engine SHALL publish client configuration links containing valid public addresses, port 443, and correct paths, never leaking internal loopback endpoints.

#### Scenario: Subscription format and endpoint verification
- **GIVEN** an active user requesting a subscription from `/api/sub/{shortUuid}`
- **WHEN** the subscription response is parsed in Xray JSON, Clash/Mihomo, or sing-box format
- **THEN** the server address points to the public domain or worker IP, port is 443, and loopback addresses (`127.0.0.1`, `::1`) or internal ports (`3000`, `3001`, `3002`, `7443`, `8443`, `9443`, `10001-10003`) are completely absent.

### Requirement: Scoped API Token Generation for External Frontends
The system SHALL support issuing long-lived API tokens via `POST /api/tokens` with granular scopes for external web subscription interfaces and bot integrations.

#### Scenario: Provisioning long-lived API token with defined scopes
- **GIVEN** an authenticated GoWave administrative session
- **WHEN** the installer requests a new API token via `POST /api/tokens` with scopes for subscription page configurations and user lookups
- **THEN** GoWave generates a persistent API token, returns the bearer token, and the installer records the token and panel endpoint into `/root/gowave-credentials.txt` with mode `0600`.

### Requirement: Formal Scope Boundaries for Auxiliary Protocols
The installer SHALL NOT provision AmneziaWG. Native Hysteria2 SHALL belong to the default profile set, independently of optional Vision.

#### Scenario: Rejection of deferred non-MVP protocol options
- **WHEN** a new node's managed protocol profile is evaluated
- **THEN** it contains the five defaults and Vision only when selected, and AmneziaWG remains a documented non-goal.

### Requirement: Native Hysteria2 profile is provisioned by default
Every newly provisioned local Node and Worker SHALL have one native Xray Hysteria2 inbound, one corresponding Host and managed Internal Squad access for eligible users. Authentication SHALL use GoWave per-user credentials. Hysteria2 SHALL work without Vision. A binary-only update SHALL preserve whether Hysteria2 was already provisioned; Panel-only SHALL have no local Hysteria2.

#### Scenario: An eligible user transfers traffic from the served subscription
- **WHEN** an eligible user imports the Panel-issued Hysteria2 entry
- **THEN** a supported client connects to that node's primary public name over UDP/443, verifies its TLS identity and transfers traffic through that node without changing the existing TCP entries.

#### Scenario: Revoked and unrelated users cannot use the inbound
- **WHEN** a user without membership attempts a new connection, or an eligible user's access is revoked and synchronization completes
- **THEN** a new Hysteria2 connection with that user's credentials is rejected; another eligible user retains access.

#### Scenario: Existing inventory survives update and recovery
- **WHEN** a deployment is updated without provisioning a new node, resumed or recovered from a supported backup
- **THEN** no new Hysteria2 endpoint is implicitly added to a node that previously lacked it; any already managed Hysteria2 entry remains usable with its original associations and intended certificate identity.
