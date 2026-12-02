# backup-recovery delta

## MODIFIED Requirements

### Requirement: Transactional SQLite Consistency via Online Backup API
The backup subsystem SHALL capture SQLite database snapshots using staged SQLite Online Backup executing under the unprivileged service user (`runuser -u gowave -- sqlite3 <db> ...`), guaranteeing transactional consistency under concurrent writes, and SHALL record in the manifest the mode and ownership each file actually has rather than a fixed pair.

#### Scenario: Database backup during active write transactions
- **GIVEN** an active GoWave Panel with continuous read and write queries
- **WHEN** backup creation executes
- **THEN** SQLite integrity check and WAL checkpoint are run under `gowave` user privileges, root pre-creates `/opt/gowave/.backup-<ts>.db` with mode `0640` and ownership `gowave:gowave`, the database is staged via `sqlite3 <db> ".backup /opt/gowave/.backup-<ts>.db"`, moved to the recovery snapshot directory with mode `0600`, the manifest records the mode and ownership observed for `opt/gowave/gowave.db` rather than a literal pair, and the destination file passes integrity verification before archive compression.
