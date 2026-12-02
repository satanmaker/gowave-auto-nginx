# lifecycle-management delta

## MODIFIED Requirements

### Requirement: The unified menu can add nodes to an existing Panel

The interactive entrypoint SHALL offer adding remote nodes to the Panel installed on the host that runs it, and SHALL verify that Panel over the loopback before collecting or applying node changes. It SHALL NOT offer, verify or target a Panel on another host, and SHALL refuse the action when no Panel is installed here or its service is not active.

#### Scenario: A local Panel is detected

- **GIVEN** a local GoWave Panel is installed and its API is available
- **WHEN** the operator chooses to add nodes
- **THEN** the flow names the local Panel, offers `Ctrl+C` as the only way out before any question, and proceeds to node planning

#### Scenario: No local Panel or multiple candidates are found

- **GIVEN** no usable local Panel is detected on this host
- **WHEN** the operator chooses to add nodes
- **THEN** the flow reports that nodes are added only from the Panel host, asks for no address, and changes nothing

#### Scenario: The Panel is installed but its service is not active

- **GIVEN** a GoWave Panel is installed on this host while its service is stopped
- **WHEN** the operator chooses to add nodes
- **THEN** the flow reports the stopped service as the reason and changes nothing

#### Scenario: The selected Panel cannot be verified

- **GIVEN** the Panel on this host does not answer its own health endpoint
- **WHEN** target validation runs
- **THEN** the flow reports the failed verification and does not begin remote node mutations

#### Scenario: An unverified certificate or a plaintext address is refused

- **GIVEN** the operator supplies an address that is not the Panel on this host, whether it presents a certificate the trust store rejects or answers only over plaintext HTTP
- **WHEN** the target is validated
- **THEN** the flow refuses the target before any credential is sent and reports that nodes are added only to the Panel on this host
