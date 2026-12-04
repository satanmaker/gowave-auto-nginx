# release-artifacts Specification

## Purpose

Defines how this project builds, binds and verifies release artifacts: the archive must be built from a named clean commit, byte-reproducible from that commit, and accompanied by integrity sidecars, so a published artifact can be traced to the reviewed tree and checked independently.

## Requirements

### Requirement: Release archive is built from a named clean commit

The release tool SHALL refuse to build from a dirty working tree, SHALL export the requested commit into an isolated directory, and SHALL record that commit and its tree identity in the artifact name and sidecar.

#### Scenario: A dirty tree is refused

- **GIVEN** a working tree with an uncommitted modification
- **WHEN** the release tool runs
- **THEN** it exits non-zero, names the modified paths, and writes no archive

#### Scenario: The artifact names its commit

- **GIVEN** a clean tree at commit `abc1234`
- **WHEN** the archive is built
- **THEN** the artifact name and its sidecar record `abc1234` and the tree identity, and the archive contents equal `git archive abc1234`

### Requirement: Release archive is byte-reproducible

Two builds of the same commit with the same tool SHALL produce byte-identical archives and identical SHA-256 sidecars, independent of wall-clock time, user and file ownership.

#### Scenario: Two builds compare equal

- **GIVEN** one clean commit
- **WHEN** the release tool runs twice
- **THEN** both archives have the same SHA-256 and the sidecars match

#### Scenario: Metadata is normalised

- **WHEN** the archive is inspected
- **THEN** member mtimes, uid/gid and owner names are normalised, names are sorted, and the gzip header carries no build time

### Requirement: Verification failures fail the release

A signature, digest or prerequisite verification failure SHALL fail the release and name the failing check. It SHALL NOT be swallowed, and it SHALL NOT be recorded as a skipped case.

#### Scenario: A signature failure is loud

- **GIVEN** a sidecar whose signature cannot be verified
- **WHEN** the release verification runs
- **THEN** the release fails, the failing case is named, and no case disappears from the report

#### Scenario: A prerequisite failure reports INCOMPLETE

- **GIVEN** a release check whose prerequisite is absent
- **WHEN** the check ends
- **THEN** both the exit status and the artifact record INCOMPLETE, not FAIL
