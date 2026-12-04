# backup-recovery delta

## MODIFIED Requirements

### Requirement: Transactional SQLite Consistency via Online Backup API
The backup subsystem SHALL use the SQLite Online Backup API under the unprivileged service account to capture transactionally consistent snapshots during concurrent writes. The manifest SHALL record the observed mode and ownership of the staged database snapshot, not of the source database.

#### Scenario: Database backup during active write transactions
- **GIVEN** an active GoWave Panel with continuous read and write queries
- **WHEN** backup creation executes
- **THEN** SQLite integrity check and WAL checkpoint run under `gowave` privileges, root pre-creates the temporary SQLite backup file with mode `0640` and ownership `gowave:gowave`, and the service account creates the snapshot through the SQLite Online Backup API
- **AND** the database is moved to the snapshot destination with mode `0600`, passes integrity verification before archive compression, and its manifest entry agrees with the database member's mode and ownership, independent of the source database mode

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
