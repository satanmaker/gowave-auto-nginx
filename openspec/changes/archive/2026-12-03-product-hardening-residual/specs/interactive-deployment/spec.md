# Interactive deployment delta

## ADDED Requirements

### Requirement: Long waits keep a visible heartbeat

Progress reporting for a long wait SHALL keep emitting a liveness line for the whole wait, with the counter scoped to the current stage rather than capped across the session.

#### Scenario: A wait longer than the former cap still reports

- **GIVEN** a remote wait that outlasts the previous 59-notice cap
- **WHEN** the wait continues
- **THEN** liveness lines keep appearing and the operator can tell the session is alive

#### Scenario: A new stage starts a fresh counter

- **GIVEN** a stage that has already emitted its liveness lines
- **WHEN** the next stage starts waiting
- **THEN** its counter starts fresh and its notices are not suppressed by the previous stage

### Requirement: Diagnostics verify the host key

A retry or resume diagnostic connection SHALL verify the observed SSH host key against the recorded fingerprint and SHALL refuse on a mismatch, exactly as the onboarding reachability check does.

#### Scenario: A mismatched key is refused

- **GIVEN** a host whose key differs from `GOWAVE_SSH_FINGERPRINT`
- **WHEN** the diagnostic connection is attempted
- **THEN** it refuses before authenticating and reports the mismatch

#### Scenario: A matching key proceeds

- **GIVEN** a host whose key matches the recorded fingerprint
- **WHEN** the diagnostic connects
- **THEN** it proceeds and reports the inspection result
