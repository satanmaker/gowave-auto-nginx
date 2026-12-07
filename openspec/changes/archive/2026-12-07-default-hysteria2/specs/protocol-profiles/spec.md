# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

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

### Requirement: Formal Scope Boundaries for Auxiliary Protocols
The installer SHALL NOT provision AmneziaWG. Native Hysteria2 SHALL belong to the default profile set, independently of optional Vision.

#### Scenario: Rejection of deferred non-MVP protocol options
- **WHEN** a new node's managed protocol profile is evaluated
- **THEN** it contains the five defaults and Vision only when selected, and AmneziaWG remains a documented non-goal.
