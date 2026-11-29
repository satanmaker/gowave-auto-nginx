# Live VPS E2E delta

## ADDED Requirements

### Requirement: Prerequisite and verification failures report their real status

A live-run failure caused by an absent prerequisite SHALL be recorded and exited as INCOMPLETE, and a verification failure SHALL fail the run naming the case; neither SHALL be swallowed or converted into a skipped case.

#### Scenario: A missing prerequisite is INCOMPLETE

- **GIVEN** a run whose prerequisite (a tool, a host or a credential) is absent
- **WHEN** the run ends
- **THEN** the exit status and the artifact both say INCOMPLETE, not FAIL

#### Scenario: A signature failure is not swallowed

- **GIVEN** a case whose signature or integrity check raises
- **WHEN** the runner records the case
- **THEN** the run fails, the case is named, and no case silently disappears from the report
