# VPS security delta

## ADDED Requirements

### Requirement: The state directory override applies to every report writer

A security-report writer and its readers SHALL resolve the report path from the same state directory, honouring `GOWAVE_STATE_DIR` with the documented default.

#### Scenario: An overridden state directory aggregates

- **GIVEN** `GOWAVE_STATE_DIR` set to a non-default directory
- **WHEN** the master report is refreshed and then aggregated
- **THEN** the writer and the aggregate reader use the same directory and the aggregate is produced

#### Scenario: The default still works

- **GIVEN** no override
- **WHEN** the report is written and aggregated
- **THEN** both use `/var/lib/gowave-auto-nginx`

### Requirement: An unsupported report schema is classified incompatible

A security report whose schema is not supported SHALL be classified `INCOMPATIBLE` with that reason before any readiness reduction runs, and SHALL NOT be reported as ambiguous.

#### Scenario: A foreign schema is incompatible

- **GIVEN** a report carrying an unsupported schema version
- **WHEN** resume reconciliation inspects it
- **THEN** it returns `INCOMPATIBLE` naming the schema and advises reading the host and upgrading, not a repeated readback

#### Scenario: A supported schema is unchanged

- **GIVEN** a report with the supported schema
- **WHEN** reconciliation inspects it
- **THEN** the previous classification rules apply

### Requirement: A failed key installation aborts onboarding

Adding a temporary key to the SSH agent SHALL be checked, and a failure SHALL stop onboarding at that stage with a named error.

#### Scenario: ssh-add failure stops onboarding

- **GIVEN** an SSH agent that rejects the temporary key
- **WHEN** onboarding starts the agent step
- **THEN** it aborts there, names the step, and no later stage runs

#### Scenario: A successful add continues

- **GIVEN** an agent that accepts the key
- **WHEN** onboarding continues
- **THEN** the next stage runs as before
