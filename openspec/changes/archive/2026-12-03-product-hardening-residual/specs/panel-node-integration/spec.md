# Panel–node integration delta

## ADDED Requirements

### Requirement: Host remark uniqueness holds on update

Host provisioning SHALL verify that no other record claims the target `remark` on both create and update, and SHALL refuse an update that would leave two indistinguishable records.

#### Scenario: A PATCH does not duplicate a remark

- **GIVEN** an installation-owned Host and another record holding the same remark
- **WHEN** the installation updates its Host with that remark
- **THEN** the update is refused and the Panel keeps one record per remark

#### Scenario: A unique remark still updates

- **GIVEN** an installation-owned Host whose remark is unique
- **WHEN** the installation updates it
- **THEN** the update succeeds

### Requirement: Cluster inspection counts Host UUIDs

The cluster inspection report SHALL report the number of Host UUIDs, not the number of nodes that have at least one Host record.

#### Scenario: A node with two Host records counts two

- **GIVEN** a node carrying two Host records
- **WHEN** the inspection report is produced
- **THEN** the Host count is two

#### Scenario: A node with no Host record counts zero

- **GIVEN** a node without a Host record
- **WHEN** the report is produced
- **THEN** the Host count is zero and the node is still reported as connected

### Requirement: The worker mTLS wrapper consumes the verifier's verdict

A wrapper that gates on the node mTLS verifier SHALL consume the verifier's structured verdict and exit status and SHALL NOT match a substring of its output. It SHALL pass only on `authenticated` and SHALL fail with the verifier's reason otherwise.

#### Scenario: A verified authenticated response passes

- **GIVEN** the verifier reports `authenticated`
- **WHEN** the wrapper evaluates the result
- **THEN** it reports success

#### Scenario: A 401 without a verified token fails the wrapper

- **GIVEN** the verifier reports `mtls_only` or `failed`
- **WHEN** the wrapper evaluates the result
- **THEN** it fails and names the verifier's verdict

#### Scenario: The wrapper does not read a status substring

- **GIVEN** verifier output that contains `200 OK` on an unrelated line
- **WHEN** the wrapper evaluates the result
- **THEN** it does not report success unless the verifier's verdict is `authenticated`
