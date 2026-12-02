# Lifecycle management delta

## ADDED Requirements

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
