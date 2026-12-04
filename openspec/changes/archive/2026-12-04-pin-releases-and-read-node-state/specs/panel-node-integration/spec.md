## ADDED Requirements

### Requirement: Pinned Panel and Node releases

The product SHALL pin the Panel and the Node to named releases, and the acceptance matrix SHALL name the same two releases. `GOWAVE_PANEL_VERSION=latest` and `GOWAVE_NODE_VERSION=latest` SHALL remain the only way to install an unnamed build, and no other default SHALL resolve to `latest`.

#### Scenario: The product pin and the acceptance matrix name the same release

- **GIVEN** the product defaults and `tests/cases/matrix.yaml`
- **WHEN** both are read for the Panel and the Node
- **THEN** they state the same two versions, and an installed Panel or Node reports that version

#### Scenario: The floating build stays an explicit opt-out

- **GIVEN** an operator who sets `GOWAVE_NODE_VERSION=latest`
- **WHEN** the Node is installed
- **THEN** the installer follows the upstream default instead of the pin, and the documentation states the cost of doing so

#### Scenario: A release moves the pin and the matrix together

- **GIVEN** a script release that moves either pin
- **WHEN** the acceptance suite runs
- **THEN** the configured version, the matrix entry and the installed binary agree, and a case that still expects the previous layout fails

### Requirement: A pinned release is the supported combination

The documentation SHALL name the Panel and Node releases this tree is written against, state that the pins move with a script release, and state that changing a version by hand is unsupported and carries no guarantee. The documented versions SHALL be the versions the product pins.

#### Scenario: The documented release is the pinned release

- **GIVEN** the settings tables in the operator documentation and the product defaults
- **WHEN** both are read
- **THEN** every documented default version equals the pinned one, and a documentation entry that drifts from the pin fails the check that compares them

#### Scenario: Updating is described as a script release

- **GIVEN** an operator who asks how to move to a newer Panel or Node
- **WHEN** the documentation answers
- **THEN** it says the update arrives with a script release and that a manual version change is unsupported and carries no guarantee
