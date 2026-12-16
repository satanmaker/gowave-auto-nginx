# Spec Delta: Protocol Profiles

## ADDED Requirements

### Requirement: Retired-only Cascade protection preserves direct user lifecycle
When a node hosts zero active Entry Cascades while preserving retired `vlessRoute` marks, the profile compiler SHALL keep `outbounds[0]` set to `BLOCK`, preserve `AsIs` resolution, emit an explicit `BLOCK` rule for every retired mark before allow rules, and allow Panel direct credentials and live Exit Trunk identities without freezing per-user IDs.

#### Scenario: Newly created Panel direct user works after last Cascade removal
- **GIVEN** a node whose last Entry Cascade was removed with retired marks recorded in `cascadeRetiredRoutes`
- **WHEN** an operator creates a new direct user in the Panel without rebuilding Node profiles
- **THEN** the new user's UUIDv4 `vlessRoute` traffic (and Trojan-gRPC / Exit Trunk traffic) routes via `DIRECT` while retired marks and unknown non-UUIDv4 marks stay blocked

#### Scenario: Active-Cascade mode continues to enforce per-user lists
- **GIVEN** a node hosting at least one active Entry Cascade
- **WHEN** `validate_compiled_protected_routing` checks the compiled Config Profile
- **THEN** every `DIRECT` and cascade allow rule for non-Trojan inbounds MUST carry a non-empty per-user allow list so `cascade-only` users cannot hit `DIRECT`

#### Scenario: Retired-only compiled rules pass pinned Xray validation
- **GIVEN** a retired-only Entry Config Profile with comma-separated retired `vlessRoute` marks routed to `BLOCK` and UUIDv4 `16384-20479` marks routed to `DIRECT`
- **WHEN** the pinned Xray binary validates the compiled configuration
- **THEN** validation succeeds and routes retired marks exclusively to `BLOCK`

### Requirement: Protected routing enables routeOnly sniffing on every managed non-API inbound
The server-routing compiler MUST apply `sniffing.routeOnly = true` to every managed non-API inbound—including inbounds named in `trunk_inbound_tags`—whenever either geographic/custom server routing is active or Cascade `protected_mode` is enabled.

#### Scenario: Trunk inbound in protected mode passes validation
- **GIVEN** a Node Config Profile carrying a managed inbound in `trunk_inbound_tags` with default `"routeOnly": false` and `protected_mode = true`
- **WHEN** `apply_server_routing_to_config` compiles and validates the profile
- **THEN** every managed non-API client and trunk inbound has `sniffing.routeOnly = true` and passes `validate_compiled_protected_routing` without mutating `trunk_inbound_tags` `DIRECT` exclusions
