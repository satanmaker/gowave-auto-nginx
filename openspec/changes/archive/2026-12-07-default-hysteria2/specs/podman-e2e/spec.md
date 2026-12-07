# Spec Delta

## MODIFIED Requirements

### Requirement: Versioned protocol and client coverage matrix

The framework MUST maintain a versioned, machine-readable protocol/client matrix derived from the authoritative product inventory and pinned generated configuration. Every applicable inbound on every installed node MUST be tested with both Xray and Mihomo using the corresponding Panel-issued representation. The `/singbox` representation MUST be validated by a pinned sing-box client of version 1.14.6 or newer.

#### Scenario: Complete client and inbound matrix is executed

- **WHEN** the suite executes against a pinned product version and selected Vision configuration
- **THEN** the matrix includes VLESS REALITY, VLESS XHTTP/TLS, VLESS WebSocket/TLS, Trojan gRPC/TLS and Hysteria2 on each newly provisioned node, plus VLESS Vision/TLS when enabled on that node
- **AND** it validates actual Panel-issued Xray JSON and Mihomo YAML subscriptions against generated inbound/host configuration
- **AND** Xray JSON is consumed as served: a list entry is validated as the complete per-profile config it is, a bare outbound object is wrapped with only the minimal runtime wrapper the pinned Xray binary needs, and the Panel-issued outbound is never replaced with a hand-built equivalent
- **AND** runs every applicable inbound with both Xray and Mihomo, attributing Hysteria2 to UDP ingress at the selected host and preserving the no-bypass checks
- **AND** reports exactly 10 or 12 positive cases for a fresh All-in-One and 20, 22 or 24 for a fresh two-node deployment according to independently enabled Vision inbounds
- **AND** fails on any unexplained count mismatch, missing client, missing node/inbound tuple, or silently skipped case

#### Scenario: Sing-box client pin is 1.14.6 or newer

- **GIVEN** the matrix declares `singbox_client_version`
- **WHEN** the client image is built
- **THEN** the artifact URL carries that version, its SHA-256 matches the downloaded bytes, and the binary reports `sing-box version 1.14.6`
- **AND** the representation check uses that binary rather than a JSON parser

## ADDED Requirements

### Requirement: Default Hysteria2 installation and rollback are observable
Acceptance SHALL verify Hysteria2 through the installer on All-in-One and Worker, including without Vision. It SHALL verify certificate renewal, role isolation and failure compensation using observations from the node, Panel, firewall and client.

#### Scenario: Fresh nodes support both traffic planes without Vision
- **WHEN** the installer creates traffic nodes without Vision
- **THEN** a client uses the served Hysteria2 subscription on UDP/443 and existing TCP transports still transfer; the relevant nodes serve their own primary certificates, and a standalone Panel-only host has neither Hysteria2 nor its UDP rule.

#### Scenario: Late failure leaves the prior state intact
- **WHEN** an installation fails after changing Hysteria2-owned resources
- **THEN** readback verifies removal or restoration of those resources, including Panel associations, rules and listener state; unrelated resources are unchanged.
