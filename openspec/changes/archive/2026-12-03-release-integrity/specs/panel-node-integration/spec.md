# Panel–node integration delta

## ADDED Requirements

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
