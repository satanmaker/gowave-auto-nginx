# Spec Delta

## MODIFIED Requirements

### Requirement: Exact Node Config Profile and Inbound Association Payload

The system SHALL link Config Profiles and active inbounds to GoWave nodes using the exact API structure required by GoWave backend (`activeConfigProfileUuid` and `activeInbounds`), enforcing that all active inbounds assigned to the Node belong to that single active Config Profile. The managed profile is named `GoWave MVP Unified Profile - <node name>`, so each node's profile carries the suffix of the node it serves.

#### Scenario: Successful node profile association

- **GIVEN** an active GoWave Node and a newly provisioned unified Config Profile with five default inbounds, including Hysteria2, plus one if Vision is enabled
- **WHEN** `POST /api/nodes` or `PATCH /api/nodes/{uuid}` is sent with `configProfile.activeConfigProfileUuid` and array `configProfile.activeInbounds` containing every UUID belonging to that profile
- **THEN** GoWave responds with HTTP 200/201 confirming `activeConfigProfileUuid` and `activeInbounds` are bound to the node, and the node receives the compiled Xray config.

#### Scenario: Rejection of inbounds from differing config profiles (negative test)

- **GIVEN** an active GoWave Node with an assigned active Config Profile
- **WHEN** an update is dispatched attempting to add an inbound UUID that belongs to a different Config Profile
- **THEN** GoWave rejects the transaction with an error indicating the inbound does not belong to the active config profile, and leaves the Node's active profile and inbounds unmutated.

#### Scenario: Algorithmic idempotency and state reconciliation via state.json

- **GIVEN** an existing deployment where resources have previously been provisioned
- **WHEN** the installer runs subsequent provisioning or reconciliation cycles
- **THEN** it reads `/var/lib/gowave-auto-nginx/state.json`, queries GoWave API to verify resource existence by name and remark, adopts existing UUIDs without creating duplicate entries, and atomically updates `state.json`.

#### Scenario: Verification checklist for compiled Xray config

- **GIVEN** a provisioned unified Config Profile in GoWave Panel
- **WHEN** the installer queries `GET /api/config-profiles/{uuid}/computed-config`
- **THEN** GoWave responds with HTTP 200 and parseable JSON containing exactly the expected profile inventory, with populated `streamSettings.security` fields, valid REALITY keys on port 8443 and zero top-level error fields. For a new node this is five inbounds without Vision and six with it. GoWave Node applies Hysteria2 on UDP/443 alongside the existing TCP transports.

#### Scenario: Internal squad inbound union update via PATCH /api/internal-squads

- **GIVEN** an existing Internal Squad (`Default MVP Squad`)
- **WHEN** additional worker inbounds are associated during worker node onboarding
- **THEN** the orchestrator dispatches `PATCH /api/internal-squads` with `uuid`, `name`, and the full union array of master and worker inbound UUIDs in the request body (calling `UpdateInternalSquadCommand`), avoiding 405 Method Not Allowed errors on `/api/internal-squads/{uuid}`, and GoWave updates the squad membership.
