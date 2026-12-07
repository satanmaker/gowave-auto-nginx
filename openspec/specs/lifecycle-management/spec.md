# Lifecycle Management Specification

## Purpose

Defines how the GoWave Auto NGINX lifecycle manager behaves for operators: its CLI and interactive surface, exclusive mutation locking, external proxy ownership, channel switching, transaction-safe updates with crash recovery, atomic reconfiguration, targeted uninstallation, and ACME endpoint selection with certificate lineage isolation.

## Requirements

### Requirement: Explicit ACME Endpoint Selection and Certificate Lineage Isolation

The installer and distributed orchestrator SHALL accept `GOWAVE_ACME_SERVER` (defaulting to Let's Encrypt
production when unset) restricted to official Let's Encrypt staging and production directory URLs. The runner
SHALL map `ACME_MODE` to the matching URL, propagate it over SSH stdin to Worker, and prevent cross-lineage
staging and production reuse.

#### Scenario: Runner maps ACME mode to the official staging directory

- **GIVEN** E2E config has `ACME_MODE=staging`
- **WHEN** the runner invokes Master installation and subsequent `node add`
- **THEN** it passes exactly `https://acme-staging-v02.api.letsencrypt.org/directory` as `GOWAVE_ACME_SERVER`; for `ACME_MODE=production` it passes exactly `https://acme-v02.api.letsencrypt.org/directory`; no arbitrary URL is accepted

#### Scenario: Staging certificate issued on a clean disposable Master

- **GIVEN** `GOWAVE_ACME_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory` and a clean disposable Master
- **WHEN** `gowave-auto.sh install` provisions the Panel and REALITY certificates
- **THEN** every Certbot issuance call uses the staging directory; the resulting certificate chain is staging-issued; no production ACME endpoint is contacted

#### Scenario: Master installer TLS probe uses scoped staging trust

- **GIVEN** the Master receives a staging-issued Panel certificate and the runner has built the D9 mode-specific CA bundle
- **WHEN** `gowave-auto.sh install` invokes `verify_public_tls_sni`
- **THEN** the runner supplies the bundle through `GOWAVE_TLS_CA_FILE`, the probe uses `-CAfile` with hostname and chain verification, and the staging certificate passes without installing Staging roots into system trust; an untrusted test certificate still fails. The same optional override applies to `domain-change`; with no override, legacy `-CApath` behavior is unchanged.

#### Scenario: Staging parameter propagated to Worker

- **GIVEN** the Master installation uses the staging directory
- **WHEN** `gowave-auto.sh node add` invokes the remote Worker deployment
- **THEN** the exact ACME directory URL is serialized through SSH stdin and every Worker Certbot issuance call uses that URL

#### Scenario: Vision certificates use the selected ACME directory on both hosts

- **GIVEN** both `MASTER_VISION_DOMAIN` and `WORKER_VISION_DOMAIN` are configured
- **WHEN** Master and Worker certificates are issued
- **THEN** Master and Worker each issue and verify a third Vision certificate using the same selected ACME directory as their two mandatory certificates; before Worker issuance, its HTTP-01 bootstrap vhost includes `WORKER_VISION_DOMAIN` in `server_name`; each Vision renewal lineage MUST match that directory

#### Scenario: Vision certificate failure is not silently ignored

- **GIVEN** the paired Vision domains are configured but Certbot issuance or certificate validation fails on either VPS
- **WHEN** the corresponding installation phase runs
- **THEN** that host's installation fails and rolls back; on Worker, the HTTP-01 bootstrap vhost must have included the Vision name before issuance, and rollback must remove any transaction-created Vision certificate/renewal lineage, stream-map entry, 9444 fallback vhost and generated profile/host state. It MUST preserve pre-existing/unowned lineages and unrelated resources. Deployment MUST NOT proceed with a profile or NGINX route advertising an unusable Vision inbound

#### Scenario: Master and Worker Vision domains are independently optional

- **GIVEN** either, both, or neither of `MASTER_VISION_DOMAIN` and `WORKER_VISION_DOMAIN` is configured
- **WHEN** the runner validates its configuration and invokes the corresponding Master/Worker install paths
- **THEN** preflight accepts each valid independently configured domain
- **AND** only the host with a configured Vision domain provisions its Vision certificate, inbound, Panel host, NGINX route, and fallback
- **AND** an unset Vision domain does not block installation on the other host
- **AND** no Vision artifacts are created on a host whose Vision domain is unset

#### Scenario: Missing or unknown renewal directory fails closed

- **GIVEN** an existing Certbot lineage has no readable `server` field or an unrecognized ACME directory URL
- **WHEN** installation checks whether that lineage can be reused
- **THEN** the installer MUST NOT infer the directory from the generic Let's Encrypt issuer; it fails closed or
  provisions a separately named lineage with all consumers and renewal hooks migrated atomically

#### Scenario: Existing certificate is reused only for the same ACME directory

- **GIVEN** a valid certificate lineage exists for the requested domain
- **WHEN** installation is repeated with the same ACME directory URL
- **THEN** Certbot may reuse the lineage without unnecessary issuance, after validating its renewal configuration and certificate SAN/expiry

#### Scenario: Failed transaction preserves pre-existing certificate lineages

- **GIVEN** a requested-domain certificate lineage existed before installation and is valid for the selected ACME directory
- **WHEN** a later Master or Worker provisioning step fails and compensation runs
- **THEN** rollback MUST NOT delete the pre-existing lineage; if Certbot changed it, restore and verify its certificate, private key, renewal configuration, live symlink targets, ownership and modes from the same-host snapshot under `/var/lib/gowave-auto-nginx/recovery/<transaction-id>/acme/<domain>/` (root-owned `0700` directories, root-owned `0600` private-key files). Snapshots MUST NOT be copied to runner/CI artifacts or logs. Only lineages proven to have been absent before the failed transaction may be deleted. Remove snapshots only after verified commit/rollback; retain them and report incomplete recovery if restoration fails. If safe restoration cannot be guaranteed, the install MUST fail before issuance or report cleanup incomplete rather than claim rollback success.

#### Scenario: ACME directory changes between staging and production

- **GIVEN** the domain has a certificate lineage issued by the other ACME directory
- **WHEN** the operator changes `GOWAVE_ACME_SERVER`
- **THEN** the installer MUST NOT treat the old lineage as a valid reusable certificate; it MUST require a fresh disposable baseline or create a separately named lineage and atomically update all consumers; it MUST never mix staging and production certificates

#### Scenario: Existing NGINX certificate path contract is preserved

- **GIVEN** Master or Worker has NGINX consumers referencing `/etc/letsencrypt/live/<domain>/`
- **WHEN** a staging or production lineage is issued or migrated
- **THEN** every consumer continues to resolve the expected certificate and private-key paths; any isolated
  lineage migration updates all consumers and renewal hooks atomically before reload, or fails without
  replacing the active certificate

#### Scenario: Existing global deploy hook is not overwritten or removed

- **GIVEN** Master or Worker already contains
  `/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh` from another workflow
- **WHEN** GoWave installation checks its ACME hook prerequisites or rollback executes
- **THEN** installation fails before replacing the existing hook; rollback never deletes it, including when it is a symlink or non-regular object. A hook created by the current transaction is recorded with host-local ownership metadata and may be removed only if its current identity and digest still match that transaction

#### Scenario: ACME parameter is unset

- **GIVEN** `GOWAVE_ACME_SERVER` is unset
- **WHEN** the existing installer is run
- **THEN** the production endpoint and existing certificate behavior remain backward-compatible

### Requirement: The unified menu can add nodes to an existing Panel

The interactive entrypoint SHALL offer adding remote nodes to the Panel installed on the host that runs it, and SHALL verify that Panel over the loopback before collecting or applying node changes. It SHALL NOT offer, verify or target a Panel on another host, and SHALL refuse the action when no Panel is installed here or its service is not active.

#### Scenario: A local Panel is detected

- **GIVEN** a local GoWave Panel is installed and its API is available
- **WHEN** the operator chooses to add nodes
- **THEN** the flow names the local Panel, offers `Ctrl+C` as the only way out before any question, and proceeds to node planning

#### Scenario: No local Panel or multiple candidates are found

- **GIVEN** no usable local Panel is detected on this host
- **WHEN** the operator chooses to add nodes
- **THEN** the flow reports that nodes are added only from the Panel host, asks for no address, and changes nothing

#### Scenario: The Panel is installed but its service is not active

- **GIVEN** a GoWave Panel is installed on this host while its service is stopped
- **WHEN** the operator chooses to add nodes
- **THEN** the flow reports the stopped service as the reason and changes nothing

#### Scenario: The selected Panel cannot be verified

- **GIVEN** the Panel on this host does not answer its own health endpoint
- **WHEN** target validation runs
- **THEN** the flow reports the failed verification and does not begin remote node mutations

#### Scenario: An unverified certificate or a plaintext address is refused

- **GIVEN** the operator supplies an address that is not the Panel on this host, whether it presents a certificate the trust store rejects or answers only over plaintext HTTP
- **WHEN** the target is validated
- **THEN** the flow refuses the target before any credential is sent and reports that nodes are added only to the Panel on this host

### Requirement: Installation layout accepted by the Panel updater

The installer SHALL place the Panel dashboard at `<install-dir>/frontend/dist` and MUST NOT leave a symlink at
`<install-dir>/dist`, so that the layout check performed by either update path accepts the installation.

#### Scenario: Fresh installation uses the updater's layout

- **GIVEN** a clean supported host
- **WHEN** `gowave-auto.sh install` completes
- **THEN** `<install-dir>/frontend/dist/index.html` exists, `<install-dir>/dist` does not exist, and neither
  `<install-dir>/frontend` nor `<install-dir>/dist` is a symlink

#### Scenario: Reinstall removes the legacy dashboard symlink

- **GIVEN** a host installed by an earlier version where `<install-dir>/dist` is a symlink to `frontend`
- **WHEN** `gowave-auto.sh install` runs again
- **THEN** the symlink is removed, the dashboard is served from `frontend/dist`, and no file outside
  `frontend/dist` and the legacy `dist` symlink is removed

#### Scenario: An updater's layout check accepts the installation

- **GIVEN** an installed host
- **WHEN** a Panel updater validates the install layout before replacing code, whether that is the upstream
  service policy or `update apply`
- **THEN** the check passes instead of refusing a symlinked install entry

### Requirement: Project-owned in-panel update helper

The installer SHALL provision the Panel's root-side update helper itself at installation time instead of calling
the upstream `gowave-server service install`: the base unit SHALL declare `RuntimeDirectory=gowave` (mode `0700`,
preserved), and the installer SHALL write and own `gowave-update.service` and `gowave-update.path` and enable and
start the path unit.

#### Scenario: Fresh installation enables the Panel update endpoint

- **GIVEN** a clean supported host and a completed `gowave-auto.sh install`
- **WHEN** the Panel calls `POST /api/system/updates/apply`
- **THEN** `gowave.service` carries `RuntimeDirectory=gowave`, `/run/gowave` exists with mode `0700` owned by the
  service account, `/etc/systemd/system/gowave-update.path` and `/etc/systemd/system/gowave-update.service` exist,
  `gowave-update.path` is enabled and active, and the request is accepted instead of answered with the "update
  helper is not installed" refusal

#### Scenario: Helper units are authored by this project, not by the upstream service command

- **GIVEN** a completed installation
- **WHEN** the emitted units and the installer source are inspected
- **THEN** both helper unit files are written from this project's templates, no `gowave-server service install`
  invocation exists in `modules/panel.sh`, and no `gowave.service.d/90-unprivileged.conf` is created by the
  installation

#### Scenario: Uninstallation removes the helper with the other managed units

- **GIVEN** an installed host whose update helper was provisioned by this project
- **WHEN** `gowave-auto.sh uninstall` runs
- **THEN** `gowave-update.path` and `gowave-update.service` are stopped if active, disabled and removed together
  with the managed Panel and recovery units, followed by a single `systemctl daemon-reload`

#### Scenario: Repeated installation is idempotent for the helper

- **GIVEN** a host whose Panel is already running and whose helper units exist
- **WHEN** `gowave-auto.sh install` runs again
- **THEN** both unit files are rewritten to the same content, `gowave-update.path` stays enabled and active, and
  the already-provisioned `/run/gowave` state does not cause a failure

### Requirement: In-panel update is confined to Panel code

The helper SHALL install a checksum-verified release of the requested channel: it replaces the Panel binary and
`frontend/dist`, reapplies the upstream service policy and restarts `gowave.service`. It MUST NOT change
`/opt/gowave/.env` content, NGINX, Certbot material, the Panel database or other managed services. This pins the
vendored upstream `gowave-server update apply`.

#### Scenario: Update request replaces Panel code only

- **GIVEN** the Panel writes `/run/gowave/update-request` naming a channel
- **WHEN** `gowave-update.path` starts `gowave-update.service`
- **THEN** the helper verifies `SHA256SUMS` before installing, replaces the binary and `frontend/dist`, reapplies
  the upstream service policy (`90-unprivileged.conf` and both helper units), restarts only `gowave.service`, and
  leaves the content of `/opt/gowave/.env`, `/etc/nginx`, the managed Certbot deploy hook and the recovery journal
  unchanged; `gowave.service` keeps `RuntimeDirectory=gowave` after the policy is reapplied

#### Scenario: Untrusted install layout is refused

- **GIVEN** the running binary is not `<install-dir>/gowave-server`, or the binary is not root-owned or is
  group/other-writable, or the install directory is not root-owned or is group/other-writable without the sticky
  bit
- **WHEN** the helper starts
- **THEN** it refuses to update and reports the refusal through `/run/gowave/update-status.json` instead of
  replacing code

#### Scenario: Failed download leaves the running Panel untouched

- **GIVEN** the release download fails or the checksums do not match
- **WHEN** the helper runs
- **THEN** the installed binary and frontend remain unchanged, `gowave.service` keeps serving the running code,
  and the failure is reported to the Panel rather than recorded as a successful update

### Requirement: Granular CLI & Interactive Management Interface
The management script (`gowave-auto.sh`) SHALL provide explicit subcommands and an interactive menu for: `install`, `update`, `channel`, `node`, `status`, `health`, `domain-change`, `backup`, `restore`, and `uninstall`.

#### Scenario: Status and diagnostics inspection
- **GIVEN** an active GoWave installation
- **WHEN** `gowave-auto.sh status` is executed
- **THEN** it checks and displays the systemd status and port bindings of GoWave Panel (:3000), GoWave Node (:3002 with UFW firewall loopback isolation), Xray core, NGINX, and Let's Encrypt certificate expiry dates.

### Requirement: Exclusive Process Locking
The management utility SHALL enforce mutually exclusive execution using file locks (`flock`) on `/run/lock/gowave-auto.lock` to prevent race conditions during concurrent modifications.

#### Scenario: Block concurrent manager invocations
- **GIVEN** an active `gowave-auto.sh update` running in the background
- **WHEN** a second instance of `gowave-auto.sh` is started
- **THEN** the second instance detects the active lock, reports that another operation is in progress, and exits with code 1 without modifying system state.

### Requirement: External Proxy Mode and Service Ownership
The installation module SHALL configure `GOWAVE_PROXY=external` in `/opt/gowave/.env`, write the base unit `/etc/systemd/system/gowave.service` itself, and write and enable the in-panel update helper units `gowave-update.service` and `gowave-update.path` from its own templates. It MUST NOT invoke `gowave-server service install`.

#### Scenario: GoWave external proxy mode verification
- **GIVEN** a newly provisioned GoWave Panel
- **WHEN** `/opt/gowave/.env` is generated and the managed units are written and enabled
- **THEN** `GOWAVE_PROXY=external` is present in `/opt/gowave/.env`, the base unit and both helper units are registered with systemd, no `gowave-server service install` invocation exists in the installation path, and no `gowave.service.d/90-unprivileged.conf` is created by the installation; the vendored helper reapplies that drop-in on each in-panel update

### Requirement: Safe Channel Switching Between Stable and Dev Releases
The manager SHALL provide a dedicated command `gowave-auto.sh channel [stable|dev]` supporting transitions between Stable and Dev release channels with automated pre-switch snapshotting, schema migration guardrails, health checks, and rollback on failure. The command SHALL NOT fetch or replace release assets: it records the channel the Panel reads at startup and restarts it, and installing a different release remains the job of `gowave-auto.sh update`.

#### Scenario: Switch from Stable to Dev channel
- **GIVEN** an active GoWave installation currently tracking the `stable` channel
- **WHEN** `gowave-auto.sh channel dev` is executed
- **THEN** the manager captures a recovery snapshot in `/var/lib/gowave-auto-nginx/recovery/update-<timestamp>/` (SQLite Online Backup of the database plus the Panel binary, the frontend tree, `.env`, `state.json`, and the `/etc/nginx` and `/etc/letsencrypt` trees), writes the `APPLYING` journal, updates `GOWAVE_CHANNEL=dev` in `/opt/gowave/.env`, restarts `gowave.service`, confirms health via `GET http://127.0.0.1:3000/api/system/health` within 30 seconds, marks the journal `COMMITTED`, prunes old snapshots, and exits with code 0.

#### Scenario: Repeating the command for the current channel is a no-op
- **GIVEN** an active GoWave installation already tracking the requested channel
- **WHEN** `gowave-auto.sh channel <current channel>` is executed
- **THEN** the manager reports `GoWave is already on channel '<channel>'.` and exits with code 0 without taking a snapshot, rewriting `.env`, or restarting the service.

#### Scenario: Switch from Dev to Stable channel with snapshot and confirmation
- **GIVEN** an active GoWave installation currently tracking the `dev` channel
- **WHEN** `gowave-auto.sh channel stable` is executed without `--force`
- **THEN** the manager displays an explicit warning that Dev database migrations cannot be automatically rolled back to an older Stable release, exits with code 1 without snapshotting, rewriting `.env`, or restarting the service, and only a repeated invocation with `--force` captures the recovery snapshot, applies the stable channel label, restarts the service, and verifies service health.

#### Scenario: Channel switch failure and automatic rollback
- **GIVEN** a channel switch operation where the restarted Panel does not become active or its healthcheck fails
- **WHEN** `systemctl restart gowave.service` fails or the healthcheck times out after 30 seconds
- **THEN** the manager restores the previous binary, SQLite database, frontend tree, `.env`, `state.json`, and the NGINX and ACME state from the pre-switch snapshot, restarts the service, marks the journal `ROLLED_BACK`, and exits with code 1, leaving the journal `ROLLBACK_REQUIRED` when the rollback itself cannot complete so that the boot recovery unit retries it.

### Requirement: Transaction-Safe Updates with Crash Recovery Journal
The update module SHALL execute SQLite Online Backup, capture a persistent snapshot in `/var/lib/gowave-auto-nginx/recovery/update-<timestamp>/`, maintain atomic state in `journal.json`, and roll back automatically upon healthcheck failure or power loss.

#### Scenario: Successful release upgrade
- **GIVEN** a running GoWave Panel
- **WHEN** `gowave-auto.sh update` is executed
- **THEN** preflight checks pass, WAL is truncated, database and binaries are snapshotted to persistent storage, `journal.json` transitions from `PREPARED` to `COMMITTED`, and healthcheck confirms HTTP 200 within 30 seconds.

#### Scenario: Interrupted update recovery after reboot
- **GIVEN** a host that rebooted or lost power while `journal.json` was in `APPLYING` or `VERIFYING` state
- **WHEN** the host boots and systemd executes early oneshot `gowave-recover.service` before `gowave.service`
- **THEN** `gowave-auto.sh recover --boot-files` acquires the exclusive lock `/run/lock/gowave-auto.lock`, detects uncommitted update or restore files, restores the pre-transaction snapshot, transitions state to `ROLLED_BACK`, and unblocks service startup.

#### Scenario: Interrupted provisioning recovery after reboot
- **GIVEN** a host that lost power while `journal.json` was in `PROVISION_*` or `NODE_ADD_*` state
- **WHEN** systemd starts `gowave.service` and executes `gowave-recover-provision.service`
- **THEN** `gowave-auto.sh recover --boot-provision` confirms panel health, executes reverse-order API cleanup of partial entities (`Tokens` -> `Users` -> `Hosts` -> `Squads` -> `Nodes` -> `Profiles`), and transitions journal state to `PROVISION_ROLLED_BACK` (or `NODE_ADD_ROLLED_BACK`).

#### Scenario: Initial provisioning failure rollback
- **GIVEN** an initial installation where provisioning fails midway while creating Host records or binding nodes
- **WHEN** the orchestrator detects an unhandled error or verification failure
- **THEN** it reads the partial entity records from `journal.json`, deletes ONLY resources created in this transaction (`"action": "created"`), restores prior states for updated resources (`"action": "updated"`), preserves existing resources adopted during idempotent reconciliation (`"action": "adopted"`), avoids global name-based deletions, marks `journal.json` state as `PROVISION_ROLLED_BACK`, and leaves the system in a clean, re-runnable state.

#### Scenario: Worker node addition failure rollback
- **GIVEN** an active panel where `gowave-auto.sh node add` fails during edge deployment or verification
- **WHEN** the orchestrator triggers worker rollback
- **THEN** it deletes worker hosts (`DELETE /api/hosts/{uuid}`), disassociates worker inbounds via `PATCH /api/internal-squads` with the remaining inbound union array, deletes worker node and worker config profile by explicit UUID, prunes the worker entry from `state.json`, and strictly preserves central panel users, tokens, and squads.

#### Scenario: Corrupted journal validation before recovery
- **GIVEN** an uncommitted transaction where `journal.json` is truncated, corrupted, or violates schema
- **WHEN** `gowave-auto.sh recover` executes
- **THEN** it validates that `op` is supported, `state` belongs strictly to `OP_ALLOWED_STATES[op]`, and timestamps are valid; if validation fails, it aborts without deleting entities, logs a fatal schema error, and requires manual operator confirmation before modifying state.

### Requirement: Recovery Snapshot Retention Ceiling
The lifecycle manager SHALL enforce a retention policy keeping the last 3 recovery snapshots and capping total snapshot storage at 5 GB, forbidding deletion of snapshots for active in-flight transactions.

#### Scenario: Prune older snapshots after transaction commit
- **GIVEN** 3 existing snapshots in `/var/lib/gowave-auto-nginx/recovery/`
- **WHEN** a new update transaction commits successfully
- **THEN** the oldest snapshot is safely removed, keeping exactly 3 snapshots, and free disk space is verified.

### Requirement: Atomic Domain Reconfiguration with Rollback
The manager SHALL support changing the panel domain or REALITY domain with DNS preflight validation, proper variable scoping (`new_panel_domain` and `new_reality_domain`), recomputing the camouflage apex from the new panel domain, reissuing the REALITY lineage with `--expand` so it also carries the apex and `www.<apex>`, verifying that SAN before deploying production vhosts, and rolling back cleanly if certificate issuance or SAN validation fails.

#### Scenario: Failed domain change rollback
- **GIVEN** an operator requesting a domain change to `new.example.com`
- **WHEN** ACME challenge verification fails due to misconfigured DNS
- **THEN** NGINX configurations and `.env` are restored to the previous domain, NGINX is reloaded, and active traffic to the old domain continues uninterrupted.

#### Scenario: Domain change carries the camouflage apex along
- **GIVEN** an operator changing the panel domain from `dns.old.example` to `panel.new.example`, with the new camouflage apex `new.example` resolving to this host
- **WHEN** the manager provisions certificates for the new names
- **THEN** it derives the new camouflage apex `new.example`, issues the panel lineage for `panel.new.example`, issues the REALITY lineage for the REALITY domain together with `new.example` and `www.new.example` using `--expand`, verifies the REALITY certificate covers that apex SAN, deploys stream, port 80, and decoy vhosts naming the new apex and `www.<apex>`, and rolls the whole change back if issuance or SAN verification fails.

### Requirement: Safe and Targeted Component Uninstallation
The uninstall command SHALL remove only project-managed systemd units, NGINX vhosts, and the managed stream include block, SHALL stop and disable the managed services, and SHALL preserve application data, Worker binaries, certificates, backups, and recovery state without purging system packages or modifying user home directories.

#### Scenario: Clean component removal
- **GIVEN** an installed GoWave Auto NGINX instance
- **WHEN** `gowave-auto.sh uninstall --yes` is executed
- **THEN** `gowave.service` and `gowave-node.service` are stopped and disabled, the managed unit files (`gowave`, `gowave-node`, both recovery units, and `bbr-load.service`) are removed, NGINX project vhosts and `# Managed by GoWave Auto NGINX` stream blocks in `/etc/nginx/nginx.conf` are cleanly removed, and system-wide packages (Python, systemd, SSH, base NGINX, Certbot) remain installed and intact.

#### Scenario: Application data survives uninstallation
- **GIVEN** an installed GoWave Auto NGINX instance with an active database, certificates, and recovery snapshots
- **WHEN** `gowave-auto.sh uninstall --yes` completes
- **THEN** `/opt/gowave`, `/opt/gowave-node`, `/var/lib/gowave-auto-nginx`, `/var/www/gowave-auto-nginx`, and `/var/www/gowave-acme` remain on disk, are reported to the operator for manual review, and are not recursively deleted, because no verified installer ownership marker exists for them.

### Requirement: Local Multi-Distribution Podman Testbed Gate
The verification harness SHALL provide `tests/podman_testbed.sh` executing containerized pre-flight tests with PID 1 systemd across all 4 supported operating systems (Ubuntu 24.04, Ubuntu 26.04, Debian 12, Debian 13), requiring 100% pass rate across the 8-stage verification pipeline prior to VPS deployment.

#### Scenario: Automated local Podman validation across all 4 supported distributions
- **GIVEN** a local development or CI environment with Podman installed
- **WHEN** `./tests/podman_testbed.sh all` is executed
- **THEN** it sequentially launches official container images for Ubuntu 24.04, Ubuntu 26.04, Debian 12, and Debian 13 using `--systemd=always --privileged`, runs the 8-stage verification pipeline inside each container, collects structured logs, and confirms all 4 environments pass with zero errors.

#### Scenario: Runtime distribution adaptation verification in Podman containers
- **GIVEN** container testbeds running Debian 12, Debian 13, Ubuntu 24.04, and Ubuntu 26.04
- **WHEN** the testbed executes stage 1 (prerequisites) and stage 2 (NGINX syntax)
- **THEN** it verifies that `systemd-resolved` is auto-installed on Debian 12, that NGINX legacy syntax (`listen ... ssl http2;`) is configured on Ubuntu 24.04 and Debian 12, and modern syntax (`http2 on;`) is configured on Ubuntu 26.04 and Debian 13.

### Requirement: Node mutations validate access parameters

Every `node` subcommand that opens an SSH session SHALL validate the SSH user, port and address with the same rules as `node add`, including rejecting a value that begins with `-`, before invoking `ssh`.

#### Scenario: An option-shaped user is refused

- **GIVEN** a recorded SSH user or port beginning with `-`
- **WHEN** `node rollback` or `node remove` runs
- **THEN** it refuses before invoking `ssh` and names the invalid value

#### Scenario: Valid parameters proceed

- **GIVEN** a valid user, port and address
- **WHEN** any node mutation subcommand runs
- **THEN** it proceeds exactly as `node add` would

### Requirement: The CLI router fails on an unrecognized subcommand

An unknown subcommand or flag SHALL print usage and exit non-zero. The router SHALL NOT exit 0 without performing the requested action.

#### Scenario: Unknown user subcommand

- **GIVEN** `gowave-auto.sh user foo`
- **WHEN** the router runs
- **THEN** it prints usage for `user` and exits non-zero

#### Scenario: Unknown recover flag

- **GIVEN** `gowave-auto.sh recover --unknown`
- **WHEN** the router runs
- **THEN** it prints usage for `recover` and exits non-zero

### Requirement: An unknown public IP refuses the DNS preflight

When the public address cannot be determined, the manager SHALL refuse the operation that depends on it instead of treating the absence as a reason to skip the check.

#### Scenario: Both echo services unreachable

- **GIVEN** a host where both public-IP echo services fail
- **WHEN** a domain change starts
- **THEN** it refuses before ACME with a message naming the unresolved address and the services tried

#### Scenario: A resolved address still checks DNS

- **GIVEN** a resolved public address
- **WHEN** the preflight runs
- **THEN** it compares the configured names against that address as before

### Requirement: Every shell module enables strict mode

Every sourced shell module SHALL execute under `set -Eeuo pipefail`, and a lint test SHALL fail when a module's strict-mode line is absent or commented out.

#### Scenario: A commented strict-mode line fails lint

- **GIVEN** a module whose `set -Eeuo pipefail` sits inside a comment
- **WHEN** the lint test runs
- **THEN** it fails and names the module

#### Scenario: Every module passes

- **WHEN** the lint test runs on the current modules
- **THEN** every module's first non-comment statement is the strict-mode line

### Requirement: Health verdict reflects every managed listener

The `health` command SHALL derive its verdict and exit status from every managed listener it inspects, including the local GoWave Node and Xray when managed. An unreachable managed listener SHALL NOT yield HEALTHY or exit 0. If the local deployment records Hysteria2 as provisioned, health SHALL require its Node-managed Xray listener on UDP/443 on the recorded address families.

#### Scenario: A dead local Node is not healthy

- **GIVEN** an All-in-One host whose Panel answers but whose local Node listener on port 3002 is down
- **WHEN** `gowave-auto.sh health` runs
- **THEN** the summary names the unreachable listener, does not print `Overall health status: HEALTHY`, and the command exits non-zero

#### Scenario: Healthy host stays healthy

- **GIVEN** an All-in-One host whose Panel, local Node, Xray and NGINX listeners are all up
- **WHEN** `gowave-auto.sh health` runs
- **THEN** it prints HEALTHY and exits 0

#### Scenario: Remote edges are reported separately

- **GIVEN** a host with remote edge nodes
- **WHEN** local health runs
- **THEN** the local verdict covers only listeners on this host and remote edges are reported separately when known, without changing the local exit status

#### Scenario: Missing managed UDP listener is not healthy

- **GIVEN** a provisioned local Hysteria2 endpoint with its expected UDP socket absent on an enabled family or owned by an unrelated process
- **WHEN** local health runs
- **THEN** it identifies the missing managed UDP listener and exits non-zero without reporting HEALTHY, even when TCP/443 is healthy

#### Scenario: Existing deployment without local Hysteria2 does not require UDP

- **WHEN** local health checks Panel-only or an existing node not provisioned with managed Hysteria2
- **THEN** the absence of an Hysteria2 socket does not affect its verdict

### Requirement: Unreadable deployment state is refused instead of inferred

A command that depends on the recorded installation mode SHALL refuse with a named error when `state.json` is missing, unreadable or not valid JSON, and SHALL NOT substitute a default mode.

#### Scenario: Corrupt state blocks a domain change

- **GIVEN** a host whose `state.json` cannot be parsed
- **WHEN** `gowave-auto.sh domain-change` starts
- **THEN** it refuses with an error naming the state file, generates no configuration and exits non-zero

#### Scenario: A host without an installation is a distinct outcome

- **GIVEN** a host that has never been installed and has no state file
- **WHEN** a command that needs the installation mode starts
- **THEN** it reports that no installation was found rather than a corrupt state

### Requirement: Certificate identity drift is reported before a silent success

When the certificate lineage or hostname served by a managed listener differs from the identity recorded in `state.json`, install, resume and domain-change SHALL report the drift and SHALL NOT finish with a success status until the operator chooses to continue.

#### Scenario: A reissued lineage is named

- **GIVEN** a Panel listener that serves `panel.example.com-0001` while state records `panel.example.com`
- **WHEN** the manager inspects state before continuing an install or resume
- **THEN** it prints the drift naming both identities and waits for an explicit operator choice

#### Scenario: An intact ownership record does not hide drift

- **GIVEN** a valid ownership record and a listener serving a different lineage than state records
- **WHEN** the inspection completes
- **THEN** the drift is still reported and the operation does not continue silently with a success status

### Requirement: Destructive cleanup resolves and prints every path it deletes

The cleanup script SHALL resolve every configured path before deletion, SHALL confine each resolved path strictly below an owned root, SHALL print the resolved list before asking for confirmation, and SHALL refuse a path that escapes or resolves to an unowned location.

#### Scenario: An environment override outside the owned roots is refused

- **GIVEN** `GOWAVE_DIR=/srv/data` exported in the operator's shell
- **WHEN** `gowave-cleanup.sh` runs
- **THEN** it prints the resolved path, refuses to delete it because it is outside the owned roots, and deletes nothing

#### Scenario: The confirmation names the real paths

- **GIVEN** cleanup with default or accepted override paths
- **WHEN** the confirmation prompt is shown
- **THEN** it lists the resolved absolute paths, not the defaults, and only a confirmed run deletes them

#### Scenario: An accepted override below an owned root is deleted

- **GIVEN** an override that resolves strictly below an owned root
- **WHEN** the operator confirms
- **THEN** that resolved path is removed and no other path is touched

### Requirement: Panel environment file is replaced atomically

`generate_panel_env` SHALL write `/opt/gowave/.env` through a mode `0600` temporary sibling, `fsync`, `rename` and a directory `fsync`. A failed or interrupted write SHALL leave the previous file intact.

#### Scenario: An interrupted write keeps the previous secrets

- **GIVEN** an existing Panel `.env` holding `APP_SECRET` and `PANEL_BASE_PATH`
- **WHEN** a rewrite is interrupted before the rename
- **THEN** the previous file is unchanged and the Panel still starts with the same `APP_SECRET`

#### Scenario: A successful rewrite replaces the file

- **WHEN** `generate_panel_env` completes
- **THEN** the new content is in place, the file mode is `0600`, and no temporary sibling remains

### Requirement: File rollback removes what the transaction created

A file-level rollback SHALL restore the snapshot and then delete every path recorded as created after that snapshot, and SHALL report what it removed. Pre-existing files SHALL NOT be deleted.

#### Scenario: A failed domain change leaves no bootstrap residue

- **GIVEN** a domain change that created `00-bootstrap-acme.conf` and then failed before committing
- **WHEN** file rollback runs
- **THEN** the bootstrap vhost and the new partial lineage are removed, the rollback report names them, and the previous vhosts are restored

#### Scenario: Pre-existing files survive

- **GIVEN** a snapshot taken after the operator had placed a file in the managed directory
- **WHEN** rollback runs
- **THEN** that file is restored from the snapshot and not deleted as created by the transaction

### Requirement: Mutating subcommands require root before the first mutation

The management script SHALL refuse `install`, `node add`, `node rollback`, `node remove`, `node reapply`, `channel`, `domain-change`, `uninstall` and `recover` when the caller is not root, before the mutation lock, any package installation or any systemd change. The refusal SHALL exit 1 and name root, `sudo` and `su -` on standard error. `status`, `health` and `node list` SHALL stay available to a non-root caller.

#### Scenario: A mutating command names the supported routes

- **GIVEN** the management script runs as a user other than root and the command's inputs are complete
- **WHEN** `install`, `channel`, `domain-change`, `uninstall` or a mutating `node` subcommand runs
- **THEN** it exits 1 and standard error states that the action needs root privileges and names both `sudo` and `su -` as supported routes

#### Scenario: The refusal happens before any host change

- **GIVEN** a non-root caller and a host on which no package installation or service change may occur
- **WHEN** a mutating command is refused
- **THEN** no package manager invocation, mutation-lock acquisition, managed-path write or service action has taken place, and the failure is the privilege refusal rather than a permission error from a later step

#### Scenario: The argument contract still answers first

- **GIVEN** a non-root caller and an `install` invocation with no terminal and without arguments
- **WHEN** the script runs
- **THEN** it exits 2 naming the missing arguments and does not print the privilege refusal

#### Scenario: Read-only commands stay available without root

- **GIVEN** a non-root caller and a deployment whose state the caller may read
- **WHEN** `status`, `health` or `node list` runs
- **THEN** the command runs without a privilege refusal

#### Scenario: Backup and restore keep their own privilege handling

- **GIVEN** a non-root caller
- **WHEN** `backup` or `restore` runs
- **THEN** this guard prints no privilege refusal, and the existing requirements of the backup script decide the outcome

### Requirement: Domain change rewrites every persisted reference before reporting success

A panel or REALITY domain change SHALL rewrite the deployment's persisted identity — `state.json` domains, node entries bound to the renamed REALITY domain, owned Panel Host records and the compiled profile — and SHALL print success only after reading them back. An interrupted rename SHALL be completed or rolled back by recovery, never left silently partial.

#### Scenario: Successful rename updates subscriptions and links

- **GIVEN** an installed All-in-One host whose `state.json` records `panelDomain=old.example.com` and `realityDomain=oldcam.example.com`
- **WHEN** `gowave-auto.sh domain-change new.example.com newcam.example.com` completes
- **THEN** `state.json` records the new panel and REALITY domains, owned Host records and the compiled profile name the new domains, and `gowave-auto.sh user links` prints subscription links for `new.example.com`

#### Scenario: A dependent record that cannot be rewritten aborts the rename

- **GIVEN** a rename whose Panel API accepts certificates and vhosts but cannot update a Host record or the compiled profile
- **WHEN** the command finishes its writes
- **THEN** it exits non-zero without printing `Domain change completed and verified successfully`, and the rollback restores the previous domains in NGINX, `.env`, `state.json`, the Host records and the profile

#### Scenario: An interrupted rename is not silently partial

- **GIVEN** a rename interrupted after certificates were issued but before every persisted reference was written
- **WHEN** recovery or the next manager invocation inspects the transaction journal
- **THEN** it either completes the remaining identity writes idempotently or restores the previous identity, and in both cases reports what it did

#### Scenario: Remote edges keep their own domains

- **GIVEN** a Panel host with a remote edge node whose own REALITY domain differs from the Panel host's
- **WHEN** the Panel host's domains are renamed
- **THEN** that edge node's persisted domain is unchanged and the command output names it as left untouched

### Requirement: Panel service policy established at installation

The installer SHALL establish the Panel sandbox in the project-owned base unit and verify the loaded policy and running Panel after installation. The policy SHALL keep the installation and update runtime directories writable to the service account without making other managed system paths writable. The installer SHALL NOT create a service drop-in.

#### Scenario: A fresh installation serves the Panel under the policy

- **GIVEN** a fresh host with a `root:gowave` Panel directory of mode `1770`
- **WHEN** installation completes
- **THEN** the running Panel is healthy, and systemd reports `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateDevices=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `UMask=0077`, `CapabilityBoundingSet=cap_net_bind_service`, and `ReadWritePaths` includes the managed Panel installation directory with no broader writable exception
- **AND** the service can write its database and update request directory; the live database is `0600 gowave:gowave`

#### Scenario: The policy is read from systemd, not from the unit file

- **GIVEN** an installation whose unit file states the policy
- **WHEN** systemd read-back is unavailable or a required property, writable path or database permission does not match
- **THEN** installation exits non-zero, identifies the missing or mismatched evidence and does not report success

#### Scenario: Resume does not restart an unverified Panel

- **GIVEN** a draft with a verified Panel checkpoint from an interrupted installation
- **WHEN** the operator resumes the draft
- **THEN** the installer rechecks the running service and its database without rewriting the unit or restarting the Panel
- **AND** if evidence is missing or does not match, resume exits non-zero, preserves the checkpoint and directs the operator to an explicit installer rerun to apply the policy

#### Scenario: The first in-panel update leaves the effective policy unchanged

- **GIVEN** a fresh compliant installation with a known eligible update whose policy matches the installer baseline
- **WHEN** the shipped helper completes the update and the Panel serves the target release
- **THEN** the upstream drop-in exists, the effective sandbox values (including writable paths) equal the pre-update values, and the database remains `0600 gowave:gowave`

#### Scenario: The installation creates no service drop-in

- **GIVEN** a fresh installation
- **WHEN** the systemd unit directory is inspected
- **THEN** the declared policy lives in the base unit and no `gowave.service.d/90-unprivileged.conf` exists

#### Scenario: A rerun migrates a legacy Panel

- **GIVEN** a running legacy Panel without the required sandbox or with a database more permissive than `0600`
- **WHEN** the operator reruns the installer
- **THEN** the database and existing SQLite sidecars become `0600 gowave:gowave`; if startup inputs or the running policy must change, installation restarts the Panel once to apply them and verifies the resulting invocation and health
- **AND** a pre-existing upstream drop-in is not deleted or rewritten by the installer; conflicting effective policy prevents a success result

#### Scenario: A rerun keeps the policy and the data mode

- **GIVEN** an already compliant running Panel with unchanged startup inputs
- **WHEN** installation is rerun
- **THEN** the database permissions and effective policy stay unchanged and the Panel keeps its systemd invocation

### Requirement: Binary updates preserve the Hysteria2 inventory
A binary-only Panel or Node update SHALL preserve whether Hysteria2 is provisioned, its associations and its managed firewall policy. It SHALL NOT apply the defaults for newly provisioned nodes to an existing deployment.

#### Scenario: Binary update retains the recorded enablement
- **WHEN** a binary-only update completes on deployments with and without managed Hysteria2
- **THEN** the existing endpoint stays available and keeps its identity where present; where absent, no inbound, Host or new UDP allowance is created.
