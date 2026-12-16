# panel-node-integration Specification

## Purpose

Automates the deployment, mutual TLS communication, upstream installer usage, and lifecycle integration of GoWave Panel (Control Plane) and GoWave Node (Traffic Plane) across All-in-One and Distributed Edge topologies without port collisions.

## Requirements

### Requirement: Conflict-Free All-in-One Provisioning
The installer SHALL deploy GoWave Panel, local GoWave Node, and Xray core on a single host with distinct port bindings, assigning port 3000 to the Panel API, port 3001 to Panel Metrics, and port 3002 to the local Node, with the local Node's wildcard listener isolated from external networks via firewall rules.

#### Scenario: Clean All-in-One installation without port collision
- **GIVEN** a supported clean Linux host
- **WHEN** the installer is executed in All-in-One standalone mode
- **THEN** GoWave Panel binds to `127.0.0.1:3000`, Panel Metrics bind to `127.0.0.1:3001`, GoWave Node binds to port 3002 (`addr := ":3002"`), UFW denies external incoming connections to port 3002, and both services run concurrently without listener conflicts.

#### Scenario: Abort before mutation on occupied port
- **GIVEN** a host where port 3000, 3001, or 3002 is already occupied by another service
- **WHEN** installer preflight port checks are executed
- **THEN** the installer outputs the conflicting process name and port number, and halts before creating users or writing configuration files.

#### Scenario: Abort on unmanaged NGINX port 443 conflict
- **GIVEN** a host where `/etc/nginx/` contains existing unmanaged virtual hosts listening on port 443
- **WHEN** installer preflight checks scan `/etc/nginx/` for conflicting `listen ... 443` directives
- **THEN** the installer detects the conflicting files, outputs the file paths and line numbers, and halts before applying the NGINX Stream configuration.

### Requirement: Upstream Installer Orchestration for GoWave Node
The orchestration system SHALL utilize the upstream `gowave-node/install.sh` installer as its primary mechanism for installing, updating, and initializing `gowave-node`, preparing parameters (`SECRET_KEY`, `NODE_PORT`, `GOWAVE_NODE_VERSION`) via environment variables rather than duplicating binary downloads and unit definitions.

#### Scenario: Node deployment using upstream installer
- **GIVEN** a target host for local or remote GoWave Node deployment
- **WHEN** the orchestration script initiates node installation
- **THEN** it sets `NODE_PORT=3002` (or remote port), passes `SECRET_KEY` via stdin or temporary mode 0600 file, runs `gowave-node/install.sh`, verifies checksums and systemd unit creation, and confirms active service status.

#### Scenario: Node port configuration override and systemd drop-in verification
- **GIVEN** an All-in-One deployment where `NODE_PORT=3002` is exported
- **WHEN** `gowave-node/install.sh` executes
- **THEN** the upstream installer validates the numeric port, writes `NODE_PORT=3002` to `/opt/gowave-node/.env`, the orchestrator writes systemd drop-in `10-port.conf` with `Environment="NODE_PORT=3002"` and fail-closed loopback TCP listener check (`ss -Hltn` and `/dev/tcp`), and `gowave-node` binds to port 3002 without triggering mTLS SNI handshake errors.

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

### Requirement: Mutual TLS 1.3 Control Plane Protocol with Strict SNI Verification
All panel-to-node management communication SHALL use TLS 1.3 with mutual certificate verification, derived HKDF SNI (`rw-v1`), RS256 JWT bearer token authentication, and strict SNI enforcement.

#### Scenario: Verified node health check
- **GIVEN** a running GoWave Node with active Xray core and `SNI_VERIFICATION=true`
- **WHEN** the GoWave Panel issues an authenticated GET request to `/node/xray/node-health-check` using HKDF-derived SNI and a valid client certificate signed by the panel CA
- **THEN** the node accepts the connection and returns HTTP 200 with Xray core status and inbound statistics.

#### Scenario: Cryptographic verification of node mTLS payload and health check handshake
- **GIVEN** a base64-encoded mTLS payload (`SECRET_KEY`) streamed via standard input containing `caCertPem`, `jwtPublicKey`, `nodeCertPem`, and `nodeKeyPem`
- **WHEN** node health verification executes via `verify_node_mtls_health`
- **THEN** it validates JSON structure, confirms the client certificate matches the EC private key, validates X.509 CA certificate, verifies RSA public key format, computes the exact upstream HKDF-SHA256 SNI (`rw-v1`, salt=32 zeros, okm 22 bytes), performs a mutual TLS 1.3 client handshake against the node daemon, queries `/node/xray/healthcheck`, and halts with a non-zero exit code on any cryptographic, handshake, or HTTP failure.

#### Scenario: Reject mismatched SNI or unauthorized client certificate
- **GIVEN** a running GoWave Node with `SNI_VERIFICATION=true`
- **WHEN** a client connects with an invalid certificate or an SNI hostname differing from the HKDF derivation
- **THEN** the node terminates the TLS handshake before any HTTP request processing occurs.

### Requirement: Zero-Leak Node Secret Provisioning
The installer SHALL provision `SECRET_KEY` to `gowave-node` strictly via standard input or a temporary mode `0600` file, never passing sensitive cryptographic material in command-line arguments.

#### Scenario: Secret key delivery without command-line exposure
- **GIVEN** a newly generated base64 256-bit secret key for node provisioning
- **WHEN** `gowave-node` is configured by the automated installer
- **THEN** the base64 payload is piped via stdin or read from a mode `0600` file that is immediately unlinked, and process inspection of both local `ssh` processes and remote runners via `/proc/<pid>/cmdline` or `ps aux` reveals zero credentials.

### Requirement: Exact Node Config Profile and Inbound Association Payload
The system SHALL link Config Profiles and active inbounds to GoWave nodes using the exact GoWave backend API structure (`activeConfigProfileUuid` and `activeInbounds`), enforcing that all active inbounds assigned to the Node belong to that single active Config Profile. Every managed profile (both Local node and Remote node) SHALL be named `GoWave Node <name> Profile`.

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

### Requirement: Native Xray Core Supervision
The `gowave-node` daemon SHALL directly supervise the Xray core child process without external systemd watchdog timers or parallel process managers.

#### Scenario: Xray child process auto-restart
- **GIVEN** a running `gowave-node` daemon supervising Xray core
- **WHEN** the Xray core process terminates unexpectedly
- **THEN** `gowave-node` detects process exit and automatically respawns Xray core.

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

### Requirement: Pinned Xray Core Delivery Before the Upstream Installer

On an installation that restarts the node, the orchestrator SHALL install the pinned Xray core at `<install_dir>/rw-core` before the upstream installer runs, from an artifact whose SHA-256 matches the pin for the host architecture. An executable `rw-core` makes the upstream installer skip its own core installation, so a node installation on the default version SHALL complete without any request to `api.github.com`. `XRAY_SERVER_VERSION=latest` is the specified exception.

#### Scenario: Node installation completes while the GitHub API is unreachable

- **GIVEN** a host where `api.github.com` is unreachable and no Xray core is installed
- **WHEN** node installation runs with `XRAY_SERVER_VERSION` unset or naming the pin
- **THEN** installation succeeds, `<install_dir>/rw-core` reports the pinned version, and no `core install` request is made

#### Scenario: The upstream installer finds a runnable core and does not fetch one

- **GIVEN** the pinned core is already installed at `<install_dir>/rw-core` and executable
- **WHEN** the upstream installer runs
- **THEN** it skips its own core installation step and starts the node with that core

#### Scenario: A core that fails verification is never installed

- **GIVEN** a release artifact whose bytes do not match the pinned SHA-256
- **WHEN** the pinned core step fetches it
- **THEN** no `rw-core` is created and the installation stops with the mismatch named

### Requirement: Single Meaning for Each XRAY_SERVER_VERSION Value

`XRAY_SERVER_VERSION` SHALL have exactly one meaning per value: unset, or naming the pin itself, installs the pinned core; `latest` delegates the core to the upstream installer as an explicit opt-out; any other version is left to the upstream installer and the existing explicit-version path. The pin SHALL be Xray 26.11.9, the release verified against mihomo 1.19.34 for REALITY.

#### Scenario: An unset version installs the pin

- **GIVEN** `XRAY_SERVER_VERSION` is unset or empty
- **WHEN** node installation runs
- **THEN** the installed core is 26.11.9 and the upstream core installation is skipped

#### Scenario: An explicit value naming the pin installs the pin

- **GIVEN** `XRAY_SERVER_VERSION` is `26.11.9` or `v26.11.9`
- **WHEN** node installation runs
- **THEN** the pinned step installs 26.11.9 and no upstream core installation is attempted

#### Scenario: latest opts out of the pin

- **GIVEN** `XRAY_SERVER_VERSION` is `latest`
- **WHEN** node installation runs
- **THEN** the pinned step does not install a core and the upstream installer selects the core itself

#### Scenario: An explicit foreign version is not overridden

- **GIVEN** `XRAY_SERVER_VERSION` names a version other than the pin
- **WHEN** node installation runs
- **THEN** the pinned step does not act and the requested version is handled by the explicit-version path

### Requirement: Version-Based Idempotency of the Pinned Core Step
При установке с перезапуском ноды готовый комплект SHALL иметь точную закреплённую версию ядра и проверенные `geosite.dat`/`geoip.dat` из именованного выпуска Loyalsoldier в каталоге assets службы. Полный комплект не скачивается повторно. Починка данных не заменяет исправное ядро и не понижает уже обновлённый выпуск.

#### Scenario: A repeat installation does not download the core again
- **GIVEN** ядро сообщает закреплённую версию, оба файла геоданных соответствуют активному выпуску ноды
- **WHEN** установка повторяется
- **THEN** архив не скачивается повторно и ядро не заменяется.

#### Scenario: A foreign core is replaced instead of accepted
- **GIVEN** установленное ядро сообщает другую версию
- **WHEN** установка выполняется с версией по умолчанию
- **THEN** до upstream-установщика доставляется закреплённый комплект из проверенного для архитектуры архива.

#### Scenario: Missing geodata is not a successful fast path
- **WHEN** версия ядра верна, но один из файлов геоданных отсутствует или не соответствует закреплённому комплекту
- **THEN** быстрый путь не объявляет готовность; файлы доставляются с правами `0644` и проверяются до применения зависимого профиля.

### Requirement: Fail-Closed Delivery on the Pinned Path

When the pinned artifact cannot be delivered or fails verification, node installation SHALL fail with a message naming the artifact and the pinned version, and SHALL name `XRAY_SERVER_VERSION=latest` as the opt-out. The step SHALL NOT hand the installation to the upstream core installation path, because that path is the API dependency this change removes.

#### Scenario: An unavailable artifact stops the installation

- **GIVEN** no artifact host can deliver the pinned core
- **WHEN** node installation runs with the default version
- **THEN** installation fails, the failure names the pinned version and `XRAY_SERVER_VERSION=latest`, and no upstream core installation is attempted

#### Scenario: The failure is reported once and located

- **GIVEN** the pinned artifact cannot be delivered
- **WHEN** node installation fails
- **THEN** the installation log carries one message naming the pinned version and `XRAY_SERVER_VERSION=latest`, the run exits non-zero, and no upstream `core install` attempt follows

### Requirement: One Authoritative Core Pin Table

The product SHALL keep one table mapping a supported (version, architecture) pair to an artifact URL and SHA-256 digest — for each architecture the acceptance matrix also names, the same digest that matrix pins. An unknown version or architecture SHALL make the pinned step abstain rather than select a near-matching artifact.

#### Scenario: The product pin and the acceptance matrix name the same bytes

- **GIVEN** the product pin table and `tests/cases/matrix.yaml`
- **WHEN** both are read for the supported version and architecture
- **THEN** they state the same URL and the same SHA-256 digest

#### Scenario: An unsupported architecture is not guessed

- **GIVEN** a host whose architecture the pin table does not describe
- **WHEN** node installation runs with the default version
- **THEN** the pinned step does not install a core and the reason is reported

### Requirement: Host remark uniqueness holds on update

Host provisioning SHALL verify that no other record claims the target `remark` on both create and update, and SHALL refuse an update that would leave two indistinguishable records.

#### Scenario: A PATCH does not duplicate a remark

- **GIVEN** an installation-owned Host and another record holding the same remark
- **WHEN** the installation updates its Host with that remark
- **THEN** the update is refused and the Panel keeps one record per remark

#### Scenario: A unique remark still updates

- **GIVEN** an installation-owned Host whose remark is unique
- **WHEN** the installation updates it
- **THEN** the update succeeds

### Requirement: Cluster inspection counts Host UUIDs

The cluster inspection report SHALL report the number of Host UUIDs, not the number of nodes that have at least one Host record.

#### Scenario: A node with two Host records counts two

- **GIVEN** a node carrying two Host records
- **WHEN** the inspection report is produced
- **THEN** the Host count is two

#### Scenario: A node with no Host record counts zero

- **GIVEN** a node without a Host record
- **WHEN** the report is produced
- **THEN** the Host count is zero and the node is still reported as connected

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

### Requirement: Verification verdicts fail closed when credentials cannot be built

An mTLS verification SHALL report exactly one of `authenticated`, `mtls_only` or `failed`: `authenticated` only when a signed token and a loaded client identity produced a `200`; `mtls_only` when the mutual-TLS handshake succeeded but the HTTP layer did not authenticate the client; `failed` otherwise. Only `authenticated` SHALL be reported as PASS.

#### Scenario: Signing failure is unverified

- **GIVEN** a private key that cannot sign the JWT or a client certificate that cannot be loaded
- **WHEN** the node mTLS verifier runs
- **THEN** it reports `failed`, names the failure, and exits non-zero

#### Scenario: Unauthorized response is not a pass

- **GIVEN** a verifier that has no signed token because signing failed
- **WHEN** the node answers `401 Unauthorized`
- **THEN** the verdict is `failed` because the token could not be built, the signing failure is named, and the authenticated route is recorded as not proven

#### Scenario: Mutual TLS without authorization is its own verdict

- **GIVEN** a signed token and a loaded client identity
- **WHEN** the node completes the mutual-TLS handshake and rejects the request with `401`
- **THEN** the verifier reports `mtls_only`, which is not PASS and not the same as `failed`

#### Scenario: Authenticated route still passes

- **GIVEN** a signed token and a loaded client identity on a healthy node
- **WHEN** the verifier queries the health endpoint
- **THEN** the node returns 200 and the verifier reports `authenticated` and PASS

### Requirement: Node country is a Panel attribute
The installer SHALL write a node's confirmed exit country to the Panel node record as its two-letter `countryCode`, and SHALL NOT encode that country as an emoji in the node's name. A node whose country was never confirmed SHALL keep the Panel's own unset value and SHALL NOT receive a country guessed from its address.

#### Scenario: Registration carries the country
- **WHEN** a node's exit country is confirmed as NL
- **THEN** the Panel record holds `countryCode` NL, the node name contains no flag emoji, and the Panel shows one flag before that name.

#### Scenario: A known country reaches an existing node
- **WHEN** a repeated run reconciles a node whose country is already recorded
- **THEN** its `countryCode` is set and its name, address, port, config profile and Host records are left as they were.

#### Scenario: Unknown country stays unknown
- **WHEN** no country was confirmed for a node
- **THEN** `countryCode` keeps the Panel's unset value, no flag is shown, and nothing is derived from the address.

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

### Requirement: Orphaned temporary deploy hooks are swept

A certbot deploy hook SHALL be installed by atomic rename from a temporary sibling, and temporary siblings SHALL be covered by the transaction record and removed by compensation, reconcile or a start-of-run sweep.

#### Scenario: A kill during hook installation leaves no orphan

- **GIVEN** a process killed between making a temporary deploy hook executable and renaming it into place
- **WHEN** compensation or the next run sweeps the deploy-hook directory
- **THEN** no executable `*.tmp.*` sibling remains and the managed hook is the only executable file the installation owns there

#### Scenario: Renewal never executes an orphan

- **GIVEN** a deploy-hook directory after any interrupted or completed run
- **WHEN** certbot renews a lineage
- **THEN** every executable file it runs is the managed hook, not a leftover temporary sibling

### Requirement: Node installer is digest-verified unless explicitly opted out

The default node installation path SHALL fetch the pinned installer and verify its SHA-256 against the authoritative pin before executing it, and SHALL fail when the pin or digest is unavailable. A floating-branch installer SHALL require an explicit opt-out and SHALL print a warning naming the mutable source.

#### Scenario: A digest mismatch refuses installation

- **GIVEN** a fetched installer whose bytes do not match the pin
- **WHEN** the default installation path runs
- **THEN** it does not execute the installer and exits non-zero naming the mismatch

#### Scenario: A missing pin refuses installation

- **GIVEN** no authoritative pin is available
- **WHEN** the default installation path runs
- **THEN** it refuses instead of falling back to the floating branch

#### Scenario: The floating path is explicit and visible

- **GIVEN** `GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1` set by the operator
- **WHEN** the installer is fetched from the mutable branch
- **THEN** the run prints a warning naming that branch, records the override, and the manager never sets this variable itself

### Requirement: One authoritative installer pin

The node installer commit and digest SHALL be defined once and read by every consumer, and a consumer SHALL NOT carry a duplicate constant.

#### Scenario: Both readers resolve the same pin

- **WHEN** the manager and the acceptance harness resolve the installer pin
- **THEN** both return the same commit and digest from the same table

#### Scenario: Updating the pin updates every reader

- **WHEN** the single pin entry changes
- **THEN** no consumer needs an edit and no duplicated constant remains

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

### Requirement: Pinned Panel and Node releases

The product SHALL pin the Panel and the Node to named releases, and the acceptance matrix SHALL name the same two releases. `GOWAVE_PANEL_VERSION=latest` and `GOWAVE_NODE_VERSION=latest` SHALL remain the only way to install an unnamed build, and no other default SHALL resolve to `latest`. Для новой стабильной установки скрипт SHALL по умолчанию устанавливать GoWave Panel 1.5.0.

#### Scenario: The product pin and the acceptance matrix name the same release

- **GIVEN** the product defaults and `tests/cases/matrix.yaml`
- **WHEN** both are read for the Panel and the Node
- **THEN** they state the same two versions, and an installed Panel or Node reports that version

#### Scenario: The floating build stays an explicit opt-out

- **GIVEN** an operator who sets `GOWAVE_NODE_VERSION=latest`
- **WHEN** the Node is installed
- **THEN** the installer follows the upstream default instead of the pin, and the documentation states the cost of doing so

#### Scenario: A release moves the pin and the matrix together

- **GIVEN** a script release that moves either pin
- **WHEN** the acceptance suite runs
- **THEN** the configured version, the matrix entry and the installed binary agree, and a case that still expects the previous layout fails

#### Scenario: Контрольная ячейка проверяет именно запрошенную версию

- **GIVEN** одна ревизия стенда Podman с неизменённой матрицей и двумя чистыми прогонами — контрольным на 1.4.1 и кандидатным на 1.5.0
- **WHEN** стенд устанавливает и проверяет Панель
- **THEN** установка, проверка и отчёт используют одну ожидаемую версию в каждой ячейке, отдельно фиксируется фактическая версия запущенной Панели, а несовпадение проваливает сценарий

#### Scenario: Чистая установка кандидата сохраняет рабочий путь от Панели до клиента

- **GIVEN** изолированный стенд Debian 13, явный выбор Panel 1.5.0 и неизменённые версии GoWave Node, Xray и геоданных из проверяемой базовой ветки
- **WHEN** установщик развёртывает Панель и подключает локальную и удалённую ноды в применимых топологиях
- **THEN** через внешний NGINX работает вход в Панель по настроенному префиксу, выдаются подписки Xray и Mihomo, а реальные клиенты передают трафик через вновь применённые профили; после перезапуска Панели и повторной синхронизации результат сохраняется
- **AND** на готовой конфигурации каскада и серверной маршрутизации получатель подтверждает прямой и каскадный маршруты, включая доставку UDP/443 без незаметного прямого выхода, и ожидаемый выход для контрольных назначений серверной маршрутизации
- **AND** отзыв каскадного доступа прекращает новые каскадные соединения, сохраняя разрешённый прямой путь; трафик разрешённых соединений учитывается у того же пользователя Панели в соответствии с контрактом каскада

#### Scenario: Заполненная установка сохраняет данные после миграции

- **GIVEN** рабочая Panel 1.4.1 с заполненной SQLite, настроенными нодами, пользователем, профилями, Host, внутренними группами, подпиской и ненулевым учётом трафика, а также предобновленческий снимок
- **WHEN** штатный запрос Панели запускает помощник через systemd, помощник получает фиксированные артефакты `v1.5.0` с опубликованными SHA-256 без обращения к внешнему `latest`, и Панель выполняет миграции 012–014
- **THEN** SHA-256 исполняемого файла работающего процесса совпадает с опубликованным бинарником 1.5.0, SQLite проходит проверку целостности, прежние сущности, связи и исторический учёт сохраняются, а вход, старая подписка и контрольный клиентский трафик работают без повторного развёртывания нод
- **AND** эффективная обязательная политика systemd сохраняется, а БД остаётся `0600 gowave:gowave`; другой выпуск или неверная контрольная сумма не засчитываются

#### Scenario: После миграции изменённый доступ применяется к существующему пользователю

- **GIVEN** обновлённая Панель обслуживает прежних пользователя и ноды, а каскадный и прямой трафик подтверждены до изменения доступа
- **WHEN** Панель 1.5.0 отзывает каскадный доступ у того же пользователя и синхронизирует ноды без их регистрации заново и без перевыпуска пользователя
- **THEN** свежие загрузки по прежним URL Xray и Mihomo отражают отзыв, новая попытка по сохранённой каскадной конфигурации не доставляет трафик, а новое разрешённое прямое соединение доставляет его
- **AND** у того же пользователя отдельно от исторического значения измеряется прирост учёта разрешённой передачи

#### Scenario: Восстановление возвращает рабочую установку после миграции

- **GIVEN** на отдельной копии заполненной установки доказано, что 1.5.0 уже применила миграции SQLite и добавила отсутствовавший до обновления `90-unprivileged.conf`
- **WHEN** проверка после обновления управляемо завершается неуспехом и при остановленной Панели применяется полный предобновленческий снимок с перечитыванием systemd до запуска
- **THEN** восстановлены согласованные бинарник 1.4.1, фронтенд, `.env`, БД `0600 gowave:gowave` со схемой и контрольными данными до миграций, исходный состав units и drop-in, их состояния и эффективная политика, а через прежние имена и подписку снова работают вход в Панель и клиентский трафик
- **AND** замена одного бинарника, HTTP 200 без проверки версии или один успешный выход команды не считаются доказательством восстановления

#### Scenario: Новый пин допускается только поверх готовых доработок

- **GIVEN** оба контрольных опыта завершены и доработки каскада и серверной маршрутизации готовы в целевой ветке
- **WHEN** рассматривается слияние смены пина в целевую ветку
- **THEN** на дереве, включающем эти доработки и новый пин, пройдены All-in-One, Multi-Node и Panel-Only на Ubuntu 24.04, Ubuntu 26.04, Debian 12 и Debian 13
- **AND** непройденный, неполный или устаревший результат не разрешает слияние

### Requirement: A pinned release is the supported combination

The documentation SHALL name the Panel and Node releases this tree is written against, state that the pins move with a script release, and state that changing a version by hand is unsupported and carries no guarantee. The documented versions SHALL be the versions the product pins.

#### Scenario: The documented release is the pinned release

- **GIVEN** the settings tables in the operator documentation and the product defaults
- **WHEN** both are read
- **THEN** every documented default version equals the pinned one, and a documentation entry that drifts from the pin fails the check that compares them

#### Scenario: Updating is described as a script release

- **GIVEN** an operator who asks how to move to a newer Panel or Node
- **WHEN** the documentation answers
- **THEN** it says the update arrives with a script release and that a manual version change is unsupported and carries no guarantee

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

### Requirement: Remote node compensation confines geodata timer cleanup to NODE_HOST_ROOT
Remote node rollback compensation (`compensate_remote_node`) SHALL prefix all geodata refresh systemd unit, executor script, and state marker deletions with the resolved `NODE_HOST_ROOT` root so isolated tests and root-prefixed runs cannot delete files from `/`.

#### Scenario: Isolated NODE_HOST_ROOT compensation preserves live host files
- **GIVEN** `compensate_remote_node` executes with `NODE_HOST_ROOT` set to an isolated directory and `_NODE_SERVICE_WAS_ACTIVE=0`
- **WHEN** compensation removes geodata refresh timer artifacts
- **THEN** only paths beneath `NODE_HOST_ROOT` are deleted and `/usr/local/lib/gowave-node/geodata_refresh.py` and systemd units on `/` remain untouched

#### Scenario: Default production NODE_HOST_ROOT cleans host units
- **GIVEN** `NODE_HOST_ROOT` is unset or `/` on a failed initial Remote node install
- **WHEN** `compensate_remote_node` runs
- **THEN** `/etc/systemd/system/gowave-geodata-refresh.{timer,service}`, `/usr/local/lib/gowave-node/geodata_refresh.py`, and `/var/lib/gowave-node/geodata-refresh/timer-initialized` are removed

### Requirement: Local geodata timer readiness tolerates transient Panel-Node resync
Timer installation (`_install_local_geodata_timer_locked`) MUST perform a bounded retry when `read_node_internal_config` or `check_hot_reload_ready` reports a transient `GeodataHotReloadUnsupportedError` immediately after profile reconciliation, and UFW before-image rollback MUST quiesce `fail2ban` and emit a normalized ruleset diff on mismatch across all shipped `firewall_image.py` copies.

#### Scenario: Transient empty geodata.cron converges within retry window
- **WHEN** `/internal/get-config` transiently returns an empty or pre-sync `geodata.cron` immediately after profile convergence and stabilizes within the retry deadline
- **THEN** `_install_local_geodata_timer_locked` retries, observes `@every 15m`, and installs and enables the geodata refresh timer

#### Scenario: Firewall before-image rollback stops fail2ban and surfaces diffs
- **WHEN** UFW rollback restores `iptables`/`ip6tables` before-images while `fail2ban` is installed or when a post-restore ruleset differs
- **THEN** all four synchronized firewall helper copies quiesce `fail2ban` before restoring rules and print the unified normalized diff if verification still fails

### Requirement: New remote nodes activate policy after delivery
Свежая удалённая нода SHALL добавляться двухфазно: базовый профиль, remote_payload с ядром и геоданными, проверка кандидата на ноде, PATCH политики и runtime readback, фиксация state. Это выполняется до отзыва временного ключа; ошибка компенсируется родительской транзакцией node_add.

#### Scenario: Fresh host needs no preexisting core
- **WHEN** node add развёртывает чистый хост, в том числе с геопресетом `off`
- **THEN** отсутствие ядра до remote_payload не мешает созданию базового профиля, но политика не объявляется применённой до проверки установленного комплекта и runtime readback.

### Requirement: Geodata hashes support offline fast path
Таблица пинов SHALL включать SHA-256 обоих `.dat` во всех копиях, матрице и parity-тесте. Исправление данных не перезаписывает работающий бинарник. Повторный install обслуживающей локальной ноды не выполняет скрытый backfill; явные reapply/set обеспечивают данные перед зависимым профилем.

#### Scenario: Default provisioning needs no release discovery
- **WHEN** новая нода получает стартовый комплект по умолчанию
- **THEN** файлы загружаются по URL закреплённого выпуска и сверяются с заранее записанными SHA-256 без запроса к `api.github.com`; поиск следующего выпуска выполняется только по явной команде обновления.

#### Scenario: Data repair leaves running executable intact
- **WHEN** исправляется только неверный геофайл
- **THEN** rw-core не заменяется; корректный комплект проверяется без скачивания ZIP.

### Requirement: Geographic policies require verified target assets
Включение геопресета SHALL требовать закреплённого ядра и проверки файлов, категорий и кандидата на целевой ноде. Для удалённой ноды используется разовый проверенный SSH-доступ без сохранения временного ключа; для локальной — проверка на месте. Серверу только с Панелью ядро не требуется.

#### Scenario: No inspection access means no profile mutation
- **WHEN** доступ для проверки удалённой ноды отсутствует либо кандидат не проходит проверку
- **THEN** операция прекращается до PATCH профиля и не выдаёт проверку локальной копии архива за состояние ноды.

#### Scenario: Unpinned version cannot silently enable a geographic policy
- **WHEN** оператор включает RU/CN/IR с `latest` либо иной незакреплённой версией ядра
- **THEN** операция отказывает до изменения профиля. Явный `latest` без геопресета остаётся доступен, если фактическое ядро проходит проверку стандартного профиля с рекламной категорией.
