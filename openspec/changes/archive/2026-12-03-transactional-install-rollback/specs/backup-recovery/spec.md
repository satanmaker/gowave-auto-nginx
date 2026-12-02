# Backup and recovery delta

## ADDED Requirements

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
