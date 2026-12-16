# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: Cascade profiles reuse verified server routing assets
Каскад SHALL использовать уже проверенные данные `server-routing` и его стандартную блокировку рекламы, без своего установщика `.dat` или источника данных.

#### Scenario: Maintenance does not downgrade Cascade geodata
- **WHEN** общий набор ранее обновлён независимо от ядра и профиль каскада пересобирается
- **THEN** сохраняются активный выпуск данных, `geodata.cron` и блокировка рекламы до прямых и магистральных разрешений. Расписанием и восстановлением геоданных управляет только `server-routing`; каскадные мутации согласуются с локальной блокировкой ноды.

### Requirement: Route-only sniffing on compiled Cascade Entry inbounds
When compiling a Config Profile for an active Cascade Entry node, the compiler SHALL set `sniffing.routeOnly` to `true` on managed client inbounds without adding extra Cascade inbounds, mutating existing direct `assets/xray/*.json` template defaults, or renaming existing node inbound tags (`GoWave Node <name> Profile`).

#### Scenario: Entry profile enables routeOnly sniffing while keeping standard inbound inventory
- **WHEN** a Cascade Entry Config Profile is compiled
- **THEN** all managed Entry client inbounds have `sniffing.routeOnly: true`, pre-existing inbound tags are preserved dynamically, and no extra Cascade Trojan inbound is emitted.
