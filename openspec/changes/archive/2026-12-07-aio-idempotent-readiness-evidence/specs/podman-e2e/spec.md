# Spec Delta

## MODIFIED Requirements

### Requirement: Independent All-in-One acceptance topology

The test framework MUST provide an isolated All-in-One topology that starts from a clean supported Linux image and invokes the repository's real `gowave-auto.sh install` command in the target host context. It MUST NOT manually perform product provisioning steps that the operator is expected to perform.

#### Scenario: All-in-One clean installation

- **WHEN** the All-in-One acceptance suite is executed against a clean disposable target
- **THEN** it invokes the real operator in the supported full-install mode
- **AND** verifies the installed services — including the in-panel update trigger the installer arms, its
  runtime directory, both `gowave-update.*` units and the enabled path unit — Panel/API readiness, TLS
  endpoint, and configured data-plane endpoint independently
- **AND** records a machine-readable result and sanitized diagnostics

#### Scenario: All-in-One repeated provisioning

- **WHEN** the same provisioning operation is executed again against the installed target
- **THEN** the suite verifies idempotency and absence of duplicate or conflicting resources
- **AND** verifies that previously working API and client traffic remain functional

#### Scenario: Repeated provisioning records bounded data-plane readiness

- **WHEN** `AIO-IDEMPOTENT` reaches data-plane readiness after repeated provisioning
- **THEN** the suite bounds readiness by its declared elapsed-time window and the remaining acceptance budget, bounds each probe and pause by the time left, and starts no probe after the deadline
- **AND** it records elapsed readiness time, attempts, outcome and the last valid observation's unresolved client/transport/security combinations without recording credentials or raw probe output
- **AND** readiness requires receiver-confirmed delivery for all expected combinations and does not replace the independent final transfer check

#### Scenario: Repeated provisioning fails on conclusive non-readiness

- **WHEN** the readiness window expires with a conclusive observation that required traffic has not arrived and no later unresolved measurement failure
- **THEN** `AIO-IDEMPOTENT` reports `FAIL`, retains readiness evidence identifying the unconfirmed combinations, and does not run the final transfer check

#### Scenario: Repeated provisioning is incomplete when readiness cannot be measured

- **WHEN** a probe error, unreadable observation or harness limit leaves readiness inconclusive, including when a valid negative observation is followed by a measurement failure and no later usable observation
- **THEN** `AIO-IDEMPOTENT` reports `INCOMPLETE` with the reason and retains readiness evidence, including any earlier valid observation as diagnostic context only
- **AND** it does not run the final transfer check
