# Panel–node integration delta

## MODIFIED Requirements

### Requirement: Exact Node Config Profile and Inbound Association Payload

The system SHALL link Config Profiles and active inbounds to GoWave nodes using the exact API structure required by GoWave backend (`activeConfigProfileUuid` and `activeInbounds`), enforcing that all active inbounds assigned to the Node belong to that single active Config Profile. The managed profile is named `GoWave MVP Unified Profile - <node name>`, so each node's profile carries the suffix of the node it serves.

#### Scenario: Successful node profile association

- **GIVEN** an active GoWave Node and a provisioned unified Config Profile containing that Profile's inbounds — four without a Vision inbound and five with it enabled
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
- **THEN** GoWave responds with HTTP 200, `response.config` is valid parseable JSON containing exactly the profile's inbounds — four without Vision and five with an enabled Vision inbound — with populated `streamSettings.security` fields, REALITY settings with valid keys on port 8443, and zero top-level error fields.

#### Scenario: Internal squad inbound union update via PATCH /api/internal-squads

- **GIVEN** an existing Internal Squad (`Default MVP Squad`)
- **WHEN** additional worker inbounds are associated during worker node onboarding
- **THEN** the orchestrator dispatches `PATCH /api/internal-squads` with `uuid`, `name`, and the full union array of master and worker inbound UUIDs in the request body (calling `UpdateInternalSquadCommand`), avoiding 405 Method Not Allowed errors on `/api/internal-squads/{uuid}`, and GoWave updates the squad membership.

### Requirement: Multi-Node Distributed Edge Podman Verification Gate

The verification harness SHALL execute the multi-node data-plane cases in the container gate with their independently enabled Vision inbounds, and SHALL keep the dual-container Podman scaffold (`./tests/podman_testbed.sh multi-node`) as the transport-only check it is. A scaffold that returns without running them SHALL NOT be accepted as their result.

#### Scenario: Multi-node Podman testbed scaffold status

- **GIVEN** the isolated Podman bridge network scaffold in `tests/podman_testbed.sh`
- **WHEN** `./tests/podman_testbed.sh multi-node` is executed
- **THEN** it proves the transport between the two containers — a pinned-key Master-to-Worker SSH command, a TLS 1.3 mTLS request and Worker port filtering — and installs no product
- **AND** the catalog's multi-node data-plane cases are run by `tools.run_podman_e2e --topology multi-node`, and a scaffold that refuses or does nothing is not accepted as the result of those cases

#### Scenario: Multi-node discovery and node address uniqueness

- **GIVEN** a panel managing `local-node` on address `127.0.0.1`
- **WHEN** an operator provisions an additional worker node
- **THEN** GoWave enforces address uniqueness (`UNIQUE(address)`), requiring distinct network addressing for the worker, and subsequent queries to `GET /api/nodes` return both `local-node` and the worker node with their respective profiles and inbounds.
