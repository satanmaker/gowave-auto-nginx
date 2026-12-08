# backup-recovery Specification

## Purpose

Provides verified, portable Backup and Restore operations for GoWave databases, certificates, configurations, and state with Online Backup API consistency, path-traversal defenses, and persistent recovery storage.

## Requirements

### Requirement: GoWave Auto NGINX Backup Format v1
The backup subsystem SHALL generate a private gzip-compressed tar archive designated as Format Version 1 containing application databases, configurations, certificates, and manifest `meta.json`, protected by root-only permissions (`0600`).

#### Scenario: Unencrypted archive creation with explicit status
- **GIVEN** a running GoWave Panel or Node
- **WHEN** a backup operation is executed
- **THEN** an archive is generated with `meta.json` (format version 1) and `files/` directory, file permissions are set to `0600`, and the CLI explicitly outputs that the archive is unencrypted.

### Requirement: Transactional SQLite Consistency via Online Backup API
The backup subsystem SHALL use the SQLite Online Backup API under the unprivileged service account to capture transactionally consistent snapshots during concurrent writes. The manifest SHALL record the observed mode and ownership of the staged database snapshot, not of the source database.

#### Scenario: Database backup during active write transactions
- **GIVEN** an active GoWave Panel with continuous read and write queries
- **WHEN** backup creation executes
- **THEN** SQLite integrity check and WAL checkpoint run under `gowave` privileges, root pre-creates the temporary SQLite backup file with mode `0640` and ownership `gowave:gowave`, and the service account creates the snapshot through the SQLite Online Backup API
- **AND** the database is moved to the snapshot destination with mode `0600`, passes integrity verification before archive compression, and its manifest entry agrees with the database member's mode and ownership, independent of the source database mode

### Requirement: Independent Panel and Node Backup Scopes
The backup tool SHALL support separate backup scopes for Central Panel servers and Edge Worker nodes.

#### Scenario: Panel backup creation
- **GIVEN** a running Central Panel deployment with active SQLite database and TLS certificates
- **WHEN** `gowave-backup.sh backup --type panel` is executed
- **THEN** the archive captures the SQLite database (including master CA and JWT keys), `.env`, NGINX configurations, and Let's Encrypt certificates.

#### Scenario: Worker node backup creation
- **GIVEN** an active Edge Worker node deployment with local node configuration and environment state
- **WHEN** `gowave-backup.sh backup --type node` is executed on an edge server
- **THEN** the archive captures `/opt/gowave-node/.env` containing its specific assigned `SECRET_KEY`, local service configuration, and node metadata.

### Requirement: 15-Point Archive Preflight Security Validation
The restore subsystem SHALL inspect tarball headers using a dedicated Python preflight validator before extraction, rejecting malicious archives containing traversal attacks, paths outside managed roots, SUID binaries, or resource exhaustion vectors.

#### Scenario: Rejection of path traversal and unmanaged root paths
- **GIVEN** a malformed archive containing path members with `..`, leading `/`, or paths outside the strict file allowlist (or containing `renewal-hooks/`, `modules-enabled/`, `.service.d/`, shell scripts, or binaries)
- **WHEN** restore preflight validation is performed
- **THEN** the archive is rejected before extraction, and no host filesystem state is modified.

#### Scenario: Rejection of symlinks escaping managed roots
- **GIVEN** an archive containing symbolic links
- **WHEN** restore preflight validation is performed
- **THEN** relative symlinks resolving within the archive boundary (such as Certbot relative symlinks `../../archive/domain/fullchain1.pem` matching allowlist) are explicitly permitted, while absolute symlinks or relative symlinks escaping `files/` (e.g. `../../../../etc/shadow`) are strictly rejected before extraction.

#### Scenario: Decompression bomb and device node protection
- **GIVEN** an archive containing character/block devices, FIFOs, more than 5,000 files, or an unpacked size exceeding 1 GB
- **WHEN** restore preflight validation is performed
- **THEN** the validator aborts restore with an informative error.

#### Scenario: SUID and SGID stripping on restoration
- **GIVEN** an archive containing files with SUID or SGID permission bits
- **WHEN** restore extraction proceeds
- **THEN** the validator clears SUID/SGID bits (`04000`, `02000`) and enforces managed permissions on destination paths.

### Requirement: Persistent Pre-Restore Recovery Snapshotting
The restore subsystem SHALL create a persistent recovery snapshot of current host state in `/var/lib/gowave-auto-nginx/recovery/restore-<timestamp>/` before modifying any files, tracking operations in `journal.json` across states `PREPARED`, `APPLYING`, `VERIFYING`, `COMMITTED`, and rolling back upon verification failure.

#### Scenario: Transactional restore lifecycle and automatic rollback
- **GIVEN** an archive passed to `gowave-backup.sh restore <archive>`
- **WHEN** restore execution begins
- **THEN** it validates archive integrity, runs `PRAGMA integrity_check` on the staged database before stopping services or modifying host files, stops `gowave.service` to prevent dirty WAL mutations, captures a pre-restore snapshot via `sqlite_online_backup`, transitions `journal.json` to `APPLYING`, atomically replaces files using temporary `.restoring` siblings and fsync, deletes obsolete WAL/SHM files, restores NGINX configs and Let's Encrypt certificates, publishes the database with permissions `0600 gowave:gowave`, transitions to `VERIFYING`, starts the service, and verifies health via HTTP probe; if health verification fails, it transitions to `ROLLBACK_REQUIRED`, restores files from the pre-restore snapshot, restarts the service, marks journal `ROLLED_BACK`, and exits non-zero.

#### Scenario: Older Format v1 backup restores with owner-only database access
- **GIVEN** an otherwise valid Format v1 Panel archive whose database manifest entry or member uses the old `0640` mode
- **WHEN** the archive is restored successfully
- **THEN** the live database is `0600 gowave:gowave` before Panel startup; neither the archive mode nor the archive owner controls the live permissions

### Requirement: Operator-controlled values reach executed code as arguments

A script SHALL pass values that came from arguments or the environment to an interpreter through positional arguments or the environment, and SHALL NOT interpolate them into the source of a `python3 -c`, `bash -c` or similar program.

#### Scenario: A quote in a path is data, not code

- **GIVEN** a backup target path containing a single quote and a newline
- **WHEN** the backup runs
- **THEN** the path is used as a value, the backup completes or fails on its own terms, and no part of the path is executed

#### Scenario: An injection payload does not run

- **GIVEN** a `GOWAVE_DIR` or `RECOVERY_STORE` value that contains a shell or Python payload
- **WHEN** a backup or prune step runs
- **THEN** the payload is treated as a literal path and the command does not execute it

### Requirement: Backup refuses an archive missing a required member

Backup creation SHALL verify the required-member list for its type before publishing an archive, SHALL exit non-zero and SHALL print no success line when a member is absent.

#### Scenario: Panel backup without its database

- **GIVEN** a panel backup whose `gowave.db` is absent
- **WHEN** `gowave-backup.sh backup --type panel` runs
- **THEN** it fails with a message naming the missing member, publishes no archive and prints no success line

#### Scenario: Node backup without its environment file

- **GIVEN** a node backup whose `/opt/gowave-node/.env` is absent
- **WHEN** a node backup runs
- **THEN** it fails with a message naming the missing member and publishes nothing

#### Scenario: A complete backup still succeeds

- **GIVEN** a panel or node backup whose required member exists
- **WHEN** the backup completes
- **THEN** the archive is published, mode `0600`, and a success line names it

### Requirement: Restore changes only what the archive owns

Restore SHALL replace only allowlisted archive members and SHALL NOT delete a managed file the archive cannot restore. When a file outside the allowlist is preserved or removed, the restore report SHALL name it.

#### Scenario: Bootstrap vhost survives a restore

- **GIVEN** a host carrying `/etc/nginx/conf.d/00-bootstrap-acme.conf` and a panel archive that cannot contain it
- **WHEN** the archive is restored
- **THEN** the bootstrap vhost is still present after the restore, the restore report names it as preserved, and NGINX reloads successfully

#### Scenario: Restore reports the files it changed

- **WHEN** a restore completes
- **THEN** its report lists the members it replaced and every managed file it preserved or removed outside the archive

### Requirement: Restore preserves the archived Hysteria2 state
Format v1 backup and restore SHALL preserve managed Hysteria2 state within each supported scope. Any Hysteria2-specific archive member SHALL be optional for legacy archives. Restore SHALL NOT infer Hysteria2 from the defaults for newly provisioned nodes or accept inconsistent Hysteria2 state as successful recovery.

#### Scenario: An enabled deployment is restored
- **WHEN** the supported Panel and applicable Node restore scopes are restored to their intended deployment
- **THEN** the restored profile, Host, squad and Node associations retain the recorded Hysteria2 identity; the owning node uses its selected primary certificate and owned UDP rule and accepts a validated client connection. No private key is made more broadly readable.

#### Scenario: A legacy archive without Hysteria2 remains valid
- **WHEN** an otherwise valid Format v1 archive has no Hysteria2 state
- **THEN** it passes archive preflight and restores without creating a Hysteria2 endpoint or UDP allowance from the current installer defaults. Restore remains limited to resources owned by its scope.
