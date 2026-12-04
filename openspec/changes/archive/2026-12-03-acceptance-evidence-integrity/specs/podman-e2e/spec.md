# Podman E2E delta

## ADDED Requirements

### Requirement: Acceptance assertions are falsifiable

Every acceptance assertion SHALL fail when the property it claims is removed, and its evidence SHALL be a measurement of the product rather than a constant, a fixture default or the harness wrapper. A check that cannot go red SHALL be treated as a defect, not as coverage.

#### Scenario: An assertion made of constants is rejected

- **GIVEN** a case whose evidence field is written from the same constant the fixture asserts, or whose guard compares a value with itself
- **WHEN** the case is reviewed under this requirement
- **THEN** the field is replaced by a measured value or removed, and the case is not accepted as evidence of product behaviour

#### Scenario: Removing the property turns the case red

- **GIVEN** a case that claims a product branch, guard or observable outcome
- **WHEN** that branch or guard is removed from the product build used by the case
- **THEN** the case fails, and the recorded evidence names the failure

#### Scenario: A mutation probe is recorded

- **WHEN** a touched or newly added case is accepted
- **THEN** its evidence records the mutation that was applied and the failure it produced, or an explicit inapplicable rationale

### Requirement: Interruption evidence attributes the product process

A case that claims a signal terminated the product SHALL deliver the signal to the product process or its process group and SHALL record the product's own exit status. The exit status of a harness wrapper or shell SHALL NOT satisfy the assertion.

#### Scenario: The product, not the wrapper, is signalled

- **GIVEN** an interrupted retry launched through a shell wrapper
- **WHEN** the case sends SIGTERM
- **THEN** the signal targets the process identifier or group recorded for the product, and the case records the product's exit status

#### Scenario: A wrapper death does not prove a kill

- **GIVEN** a wrapper that exits from SIGTERM while the product keeps running
- **WHEN** the case evaluates its evidence
- **THEN** the assertion fails instead of accepting the wrapper's status as proof

#### Scenario: A trapped signal is not a terminate

- **GIVEN** a product that handles SIGTERM, compensates and exits 0
- **WHEN** the interruption case finishes
- **THEN** it reports that the product was not terminated rather than recording a successful kill

### Requirement: Acceptance probes emit no credential values

An acceptance probe that reads live subscription or provisioning payloads SHALL NOT print or persist credential values, including values it does not recognise in advance. It SHALL report counts, protocol families and non-secret endpoints, and SHALL mask by credential key before a value reaches its output.

#### Scenario: Proxy credentials never reach probe output

- **GIVEN** a Mihomo subscription whose proxies carry `password` and `uuid` values
- **WHEN** the probe reads and prints its facts
- **THEN** no value of those fields appears in stdout or in captured artifacts

#### Scenario: An unknown credential field is masked by key

- **GIVEN** a subscription field whose key names a credential and whose value the redaction registry has never seen
- **WHEN** the probe builds its facts
- **THEN** the value is masked because of its key, not because of a registry match

#### Scenario: Redaction is asserted on probe output

- **WHEN** the probe's test runs
- **THEN** it searches the probe's own output for sentinel and unknown credential values and fails on any occurrence
