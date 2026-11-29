# Podman E2E delta

## MODIFIED Requirements

### Requirement: Live scenario parity

The Podman suite MUST provide a case for every live acceptance scenario whose behavior is reproducible in containers. Partial cases MUST state which part the container proves and which part only the live run proves. The checked-in parity inventory MUST be the only record of classification counts and MUST fail when a live scenario has neither a Podman case nor a justified classification. This requirement MUST NOT restate a count.

#### Scenario: Parity inventory matches both suites

- **WHEN** the audit compares live scenario IDs against catalog entries
- **THEN** every scenario is classified as container, partial, or live-only
- **AND** an unclassified scenario fails the audit

#### Scenario: Partial case splits the proof

- **GIVEN** a partial case such as real Let's Encrypt issuance
- **WHEN** the Podman suite runs it
- **THEN** the container asserts the operator and lineage mechanics against the fixture CA
- **AND** the live run remains the only source of truth for public issuance

#### Scenario: Podman-first case has a promotion target

- **WHEN** a Podman case asserts a contract the live suite does not cover yet
- **THEN** the catalog records its promotion target and owning live requirement
- **AND** the case is still executed in the pre-push gate

#### Scenario: The specification does not restate counts

- **WHEN** the requirement text and the parity inventory are compared
- **THEN** the requirement quotes no classification count
- **AND** the audit compares the inventory with the catalog, and any disagreement fails there rather than being discovered by a reader
