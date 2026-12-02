# Panel–node integration delta

## ADDED Requirements

### Requirement: Worker transaction ownership is recorded before the first mutation

A Worker install or re-apply SHALL persist the paths it intends to create before creating the first of them, and SHALL refuse to start when that record cannot be persisted. Rollback SHALL delete only recorded intent paths confined below an owned root.

#### Scenario: A failure after creating a vhost still removes it

- **GIVEN** a first Worker install whose ACME issuance fails after the HTTP-01 bootstrap vhost was created
- **WHEN** compensation runs
- **THEN** it deletes the vhost the run created, leaves pre-existing files untouched, and reports the restoration as complete

#### Scenario: Ownership cannot be persisted

- **GIVEN** a Worker install that cannot write its intent record
- **WHEN** the run starts
- **THEN** it refuses before creating anything rather than mutating paths it could not later delete

#### Scenario: Pre-existing paths survive rollback

- **GIVEN** a path that existed before the transaction and a path the transaction created
- **WHEN** compensation runs
- **THEN** only the created path is removed and the pre-existing path is kept with its ownership recorded as prior

### Requirement: Reconcile compensates every stage its journal covers

Reconcile SHALL restore every stage that has a before-image and SHALL either compensate explicitly or refuse to close a journal covering a stage without one, keeping that transaction's evidence for the next attempt.

#### Scenario: A journal covering hardening is not closed silently

- **GIVEN** an aborted Worker transaction whose journal covers the hardening stage and has no image for it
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
