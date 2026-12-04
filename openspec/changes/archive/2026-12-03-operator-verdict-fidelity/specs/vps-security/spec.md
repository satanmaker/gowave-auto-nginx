# VPS security delta

## ADDED Requirements

### Requirement: Disabled controls report their verification outcome honestly

A security control whose policy is disabled but whose verification failed SHALL be recorded as failed, SHALL be accepted by every report consumer, and SHALL NOT be recorded as skipped. Skipped SHALL mean the control was not exercised at all.

#### Scenario: Disabled and failed is a failure

- **GIVEN** `GOWAVE_DOT_POLICY=off` and a DoT verification that fails while it runs
- **WHEN** the host security report is written
- **THEN** the DoT control records `failed` with its reason and recovery outcome, and does not record `skipped`

#### Scenario: Disabled and not exercised is skipped

- **GIVEN** a disabled control that was never exercised
- **WHEN** the report is written
- **THEN** the control records `skipped`

#### Scenario: Every consumer accepts the report

- **WHEN** a report containing a disabled-and-failed control is aggregated, checked for staleness or reconciled after resume
- **THEN** it validates and is classified as failed rather than being refused or looped as an invalid report
