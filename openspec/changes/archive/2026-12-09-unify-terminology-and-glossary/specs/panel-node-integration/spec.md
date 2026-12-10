# Spec Delta

## RENAMED Requirements
- FROM: `### Requirement: Remote Worker Node Deployment with Firewall Whitelisting`
- TO: `### Requirement: Remote Node Deployment with Firewall Whitelisting`
- FROM: `### Requirement: Explicit Worker edge migration`
- TO: `### Requirement: Explicit Remote Node edge migration`
- FROM: `### Requirement: The worker mTLS wrapper consumes the verifier's verdict`
- TO: `### Requirement: The remote node mTLS wrapper consumes the verifier's verdict`
- FROM: `### Requirement: Worker transaction ownership is recorded before the first mutation`
- TO: `### Requirement: Remote node transaction ownership is recorded before the first mutation`
- FROM: `### Requirement: Worker resume verifies the recorded machine`
- TO: `### Requirement: Remote node resume verifies the recorded machine`

## MODIFIED Requirements

### Requirement: Exact Node Config Profile and Inbound Association Payload
The system SHALL link Config Profiles and active inbounds to GoWave nodes using the exact GoWave backend API structure (`activeConfigProfileUuid` and `activeInbounds`), enforcing that all active inbounds assigned to the Node belong to that single active Config Profile. Every managed profile (both Local node and Remote node) SHALL be named `GoWave Node <node name> Profile`.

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
- **WHEN** additional Remote node inbounds are associated during Remote node onboarding
- **THEN** the orchestrator dispatches `PATCH /api/internal-squads` with `uuid`, `name`, and the full union array of Local node and Remote node inbound UUIDs in the request body (calling `UpdateInternalSquadCommand`), avoiding 405 Method Not Allowed errors on `/api/internal-squads/{uuid}`, and GoWave updates the squad membership.

### Requirement: Remote Node Deployment with Firewall Whitelisting
The installer SHALL provide an independent automated node script (`gowave-node-auto.sh`) that provisions `gowave-node` on Remote node servers using upstream installer routines, configures `NODE_PORT` (recommended default 3002), and whitelists access strictly from the Panel server IP (both IPv4 and IPv6).

#### Scenario: Remote node installation and firewall lockdown
- **GIVEN** a Node server designated as a Remote node and a Panel server `PANEL_IP`
- **WHEN** `gowave-node-auto.sh` is executed
- **THEN** `gowave-node` is installed under user `root`, UFW allows `NODE_PORT` strictly from `PANEL_IP`, all other external access to `NODE_PORT` is dropped, and the daemon starts supervising Xray core.

#### Scenario: External inaccessibility verification of local node port
- **GIVEN** a running All-in-One installation where `gowave-node` listens on wildcard `:3002`
- **WHEN** external probes attempt to connect to public IPv4 or IPv6 port 3002
- **THEN** connections are dropped or refused by UFW across both enabled families while local loopback connections succeed.

#### Scenario: Node complete edge traffic plane deployment
- **GIVEN** a Remote node server running `gowave-node-auto.sh`
- **WHEN** traffic plane configuration is applied using `00-node-acme-challenge.conf`, `00-bootstrap-node-acme.conf`, `00-gowave-node-log-formats.conf`, `gowave-node-https.conf`, `gowave-node-cover.conf`, `gowave-node-vision-fallback.conf`, and `gowave-node-stream.conf`
- **THEN** NGINX Stream routes REALITY SNI to local 8443, Node domain SNI to local HTTPS 7443 for XHTTP/WS/gRPC and generated Cover site, and enabled Vision to local 8444 with Cover-site-only fallback; management/subscription paths are denied, all fallback listeners are loopback-only, and the Remote node does not adopt Panel server Cover domain/www routes or SANs. Port 80 serves owned HTTP-01 challenges, redirects other owned requests to HTTPS and refuses unmanaged names, enabling direct VPN traffic without traversing Panel.

#### Scenario: Remote node orchestration via SSH stdin streaming
- **GIVEN** an operator targeting a Remote node server over SSH
- **WHEN** deployment begins
- **THEN** variables (`GOWAVE_NODE_DOMAIN`, `GOWAVE_NODE_PRIMARY_CERT_DIR`, `GOWAVE_NODE_INTERACTIVE_DEPLOYMENT`, `GOWAVE_NODE_LEASE_TOKEN`), functions, `GOWAVE-NODE-STAGE:` stage markers, and the checksummed base64 Cover site payload are streamed over SSH stdin to `bash -s` without scp or unmanaged remote staging files, and SECRET_KEY is scoped to upstream installer execution.

#### Scenario: Automated node registration via CLI node add command
- **GIVEN** an active Panel and accessible Remote node server
- **WHEN** `gowave-auto.sh node add <name> <ip> <node-domain> <reality-domain> [user] [port]` runs
- **THEN** same-server nodes enforce port 3002, a dedicated `GoWave Node <name> Profile` and unique tags are associated with the node and squad, Host records are provisioned, payload is streamed over SSH stdin and versioned `state.json` preserves UUID, `nodeDomain`, and domain-ownership (`panel`/`node`) associations.

#### Scenario: Remote node deployment failure compensating rollback
- **GIVEN** a Remote node deployment transaction
- **WHEN** firewall, NGINX, ACME, upstream installation or mTLS verification fails
- **THEN** remote and Panel compensation restore the pre-install baseline for owned changes, remove only newly created owned services/configuration/certificates and entities, restore firewall state and managed swap/sysctl changes, unset secrets and verify recovery; adopted or unrelated resources and completed sibling nodes remain untouched.

#### Scenario: Failed re-apply leaves a serving Node serving
- **GIVEN** a Remote node that is already installed and serving, whose Panel registration this run does not change
- **WHEN** the re-apply fails after it stopped the managed service
- **THEN** compensation restores the run's before-image and starts that service again with its enablement intact, so the server is not left registered and silent; only a run that found the service inactive disables it, and a restoration that could not put every owned path back reports the recovery as failed instead of starting a half-restored server.

### Requirement: Multi-Node Distributed Edge Podman Verification Gate

The verification harness SHALL execute the multi-node data-plane cases in the container gate with their independently enabled Vision inbounds, and SHALL keep the dual-container Podman scaffold (`./tests/podman_testbed.sh multi-node`) as the transport-only check it is. A scaffold that returns without running them SHALL NOT be accepted as their result.

#### Scenario: Multi-node Podman testbed scaffold status

- **GIVEN** the isolated Podman bridge network scaffold in `tests/podman_testbed.sh`
- **WHEN** `./tests/podman_testbed.sh multi-node` is executed
- **THEN** it proves the transport between the two containers — a pinned-key Panel-to-Node SSH command, a TLS 1.3 mTLS request and Remote node port filtering — and installs no product
- **AND** the catalog's multi-node data-plane cases are run by `tools.run_podman_e2e --topology multi-node`, and a scaffold that refuses or does nothing is not accepted as the result of those cases

#### Scenario: Multi-node discovery and node address uniqueness

- **GIVEN** a Panel managing `local-node` on address `127.0.0.1`
- **WHEN** an operator provisions an additional Remote node
- **THEN** GoWave enforces address uniqueness (`UNIQUE(address)`), requiring distinct network addressing for the Remote node, and subsequent queries to `GET /api/nodes` return both `local-node` and the Remote node with their respective profiles and inbounds.

### Requirement: Persisted node edge identity
The deployment state SHALL record each server's role, node identity, explicit domain roles, certificate SAN ownership and selected lineage paths with a schema version. State SHALL remain secret-free for draft and report use, preserve existing UUID associations and be reconciled with Panel and server readback before adoption or resume.

#### Scenario: Resume does not duplicate resources
- **WHEN** a resumed deployment finds the expected node, profile and Host records already registered
- **THEN** it verifies their identity and readiness, retains their UUIDs and runs only confirmed incomplete work rather than creating replacements.

#### Scenario: Legacy identity needs confirmation
- **WHEN** legacy state lacks explicit cover ownership or certificate paths
- **THEN** the installer derives a read-only candidate from actual configuration, shows ambiguities and waits for migration confirmation rather than inferring a new Cover domain from the Node domain.

### Requirement: Explicit Remote Node edge migration
Existing Remote node routes and certificate ownership SHALL change only after an explicit migration preview and confirmation. Migration SHALL preserve Node supervision, profile associations, valid transport sessions' configuration and immutable upstream interfaces. Failure SHALL restore prior owned configuration with verified recovery and report unresolved state without claiming readiness.

#### Scenario: Existing Node adopts static primary cover
- **WHEN** the operator confirms migration from generic primary-host refusal to the Cover site
- **THEN** primary root and assets serve the generated Cover site, management paths remain denied, XHTTP/WS/gRPC and optional Vision keep their selected identities and no Panel is installed on the Node server.

#### Scenario: Shared-zone migration fails
- **WHEN** a Remote node migration fails after changing owned NGINX or certificate references
- **THEN** previous owned routes and references are restored and verified, Panel server Cover domain and certificates remain unchanged, and the report distinguishes deployment failure from recovery failure.

### Requirement: The remote node mTLS wrapper consumes the verifier's verdict
A wrapper that gates on the node mTLS verifier SHALL consume the verifier's structured verdict and exit status and SHALL NOT match a substring of its output. It SHALL pass only on `authenticated` and SHALL fail with the verifier's reason otherwise.

#### Scenario: A verified authenticated response passes
- **GIVEN** the verifier reports `authenticated`
- **WHEN** the wrapper evaluates the result
- **THEN** it reports success

#### Scenario: A 401 without a verified token fails the wrapper
- **GIVEN** the verifier reports `mtls_only` or `failed`
- **WHEN** the wrapper evaluates the result
- **THEN** it fails and names the verifier's verdict

#### Scenario: The wrapper does not read a status substring
- **GIVEN** verifier output that contains `200 OK` on an unrelated line
- **WHEN** the wrapper evaluates the result
- **THEN** it does not report success unless the verifier's verdict is `authenticated`

### Requirement: Remote node transaction ownership is recorded before the first mutation
A Remote node install or re-apply SHALL persist the paths it intends to create (`node-install-ownership.json`, `node-targets-before-image`, and `rollback_sides.node`) before creating the first of them, and SHALL refuse to start when that record cannot be persisted. Rollback SHALL delete only recorded intent paths confined below an owned root.

#### Scenario: A failure after creating a vhost still removes it
- **GIVEN** a first Remote node install whose ACME issuance fails after the HTTP-01 bootstrap vhost was created
- **WHEN** compensation runs
- **THEN** it deletes the vhost the run created, leaves pre-existing files untouched, and reports the restoration as complete

#### Scenario: Ownership cannot be persisted
- **GIVEN** a Remote node install that cannot write its intent record
- **WHEN** the run starts
- **THEN** it refuses before creating anything rather than mutating paths it could not later delete

#### Scenario: Pre-existing paths survive rollback
- **GIVEN** a path that existed before the transaction and a path the transaction created
- **WHEN** compensation runs
- **THEN** only the created path is removed and the pre-existing path is kept with its ownership recorded as prior

### Requirement: Reconcile compensates every stage its journal covers

Reconcile SHALL restore every stage that has a before-image and SHALL either compensate explicitly or refuse to close a journal covering a stage without one, keeping that transaction's evidence for the next attempt.

#### Scenario: A journal covering hardening is not closed silently

- **GIVEN** an aborted Remote node transaction whose journal covers the hardening stage and has no image for it
- **WHEN** reconcile inspects the journal
- **THEN** it names the uncovered stages and either compensates them or refuses to close the journal, keeping `packages-before.txt` and the ACME snapshots

#### Scenario: A fully imaged journal still reconciles

- **GIVEN** an aborted transaction whose every covered stage has a before-image
- **WHEN** reconcile runs
- **THEN** it restores the images, closes the journal and reports the restoration

### Requirement: Fail-closed Node API isolation before first start

The installer SHALL establish and verify the role ingress policy before any step that can start `gowave-node`, and SHALL refuse to start it when that policy is not in force. The Node API port SHALL be denied to every non-loopback source on All-in-One, allowed only from configured Panel server sources on Remote node, and absent on Panel-only. A policy that cannot be applied or verified SHALL stop the run before a listener exists.

#### Scenario: The policy is in force before the Node starts

- **GIVEN** a fresh All-in-One server whose UFW is inactive
- **WHEN** the installer reaches the Local node step
- **THEN** the role policy is already applied, enabled and verified, the Node API port is denied to every non-loopback source, and the upstream installer is invoked only after that reading

#### Scenario: A policy that cannot be established stops the run

- **GIVEN** a server where UFW is absent, or the role policy cannot be applied or verified
- **WHEN** the installer reaches the Local node step
- **THEN** it exits non-zero before invoking the installer, no `gowave-node` listener is created, and the captured firewall before-image is restored

#### Scenario: Node ordering is unchanged and pinned

- **GIVEN** a Remote node server
- **WHEN** `gowave-node-auto.sh` provisions it
- **THEN** the role policy is applied and enabled before the upstream installer runs, the Node API port is reachable only from the configured Panel server sources and loopback, and a source-order test fails if the two calls are swapped

#### Scenario: Panel-only starts no Node

- **GIVEN** a Panel-only installation
- **WHEN** the installation completes
- **THEN** no `gowave-node` unit, no Node API listener and no Node API firewall rule exist

#### Scenario: A rerun repairs drift before deciding to keep a serving Node

- **GIVEN** an All-in-One server whose Local node already serves and whose firewall drifted
- **WHEN** the installer is rerun
- **THEN** the role policy is re-applied and verified, the drift is repaired, and the serving Node is not restarted

#### Scenario: The first-start window is observable from outside

- **GIVEN** an installation whose upstream installer is stalled after the service starts and before it returns
- **WHEN** a foreign source probes the Node API port during the stall
- **THEN** the connection is refused by the kernel policy while the loopback health check succeeds

### Requirement: Remote node resume verifies the recorded machine
The installer SHALL record a locally comparable machine binding (`gowave-node-binding-v1`) through trusted SSH before registering a planned Remote node in the Panel. Resume and selective retry SHALL confirm that binding before accepting a saved registration, repairing its associations or recreating missing Panel objects. The binding SHALL NOT contain credentials or expose raw machine identifiers in diagnostics.

#### Scenario: Matching Node keeps its registration
- **WHEN** trusted SSH confirms the recorded server and readback confirms its existing Panel records and readiness
- **THEN** resume preserves the recorded UUID associations and does not reinstall the Remote node.

#### Scenario: Verified Node has repairable association drift
- **WHEN** trusted SSH confirms the recorded server and independent Panel readback identifies a repairable association drift without ownership ambiguity
- **THEN** any repair SHALL be limited to that Remote node's recorded associations under the existing recovery contract, and resume SHALL verify the resulting state before reporting success.

#### Scenario: Replacement or unreadable Node is held
- **WHEN** the observed server differs, trusted SSH fails, or the machine evidence is unavailable or unusable
- **THEN** resume reports the specific reason, leaves that Remote node's Panel objects untouched, and neither accepts the saved registration as verified nor schedules it for recreation.

#### Scenario: A legacy registration has no machine binding
- **WHEN** an existing or possibly registered Remote node has a readable checkpoint without a machine binding
- **THEN** resume leaves its Panel objects untouched and explains how to reconcile the Remote node explicitly outside automatic resume; it does not adopt the first server that answers.

#### Scenario: Verified machine with ambiguous Panel ownership is held
- **WHEN** trusted SSH confirms the recorded server but Panel ownership cannot be established unambiguously
- **THEN** resume and selective retry report the ownership uncertainty, leave that Remote node's Panel objects untouched, and neither accept the saved registration nor schedule recreation.

#### Scenario: A never-started Node follows fresh onboarding
- **WHEN** durable operation evidence establishes that registration never started for the reviewed Remote node and Panel readback shows no conflicting records
- **THEN** the normal confirmed onboarding can proceed after obtaining and persisting a new trusted machine binding for that plan key.

#### Scenario: Missing operation evidence does not prove first onboarding
- **WHEN** operation evidence is missing or inconclusive and Panel readback finds no registration
- **THEN** resume and selective retry hold that Remote node for explicit reconciliation instead of treating it as never started or creating Panel objects.
