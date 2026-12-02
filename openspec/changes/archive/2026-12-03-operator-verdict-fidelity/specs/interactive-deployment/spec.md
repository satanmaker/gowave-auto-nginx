# Interactive deployment delta

## ADDED Requirements

### Requirement: Stage budgets are measured against the stage that spent them

Every stage with a finite budget SHALL record its own start time, keep it until the timeout check, and attribute a timeout to the stage and host that spent it, including when progress is captured without a terminal.

#### Scenario: A shell stage that exceeds its budget is reported

- **GIVEN** a shell stage with a documented budget
- **WHEN** the stage runs longer than that budget
- **THEN** the documented notice names the stage and the host, and it appears in the terminal and in the captured output sink

#### Scenario: Recording the next stage keeps the previous start

- **GIVEN** a stage that has just started
- **WHEN** the flow moves to the next stage and runs its timeout check
- **THEN** the previous stage's start time is still readable and the timeout is measured from it

#### Scenario: Captured mode still measures worker stages

- **GIVEN** a run whose progress is captured and whose notice sink is not a terminal
- **WHEN** a worker stage starts and later times out
- **THEN** the worker stage was recorded and the timeout names it

### Requirement: An incomplete inspection is not an identity mismatch

A resume or retry inspection that could not reach the Panel or read the state SHALL report the result as unverified or unreadable, never as an identity mismatch, and SHALL offer the guidance for an incomplete inspection.

#### Scenario: Unreachable Panel is unreadable

- **GIVEN** a resume whose Panel inventory call times out or whose state file is missing
- **WHEN** the recheck finishes
- **THEN** the reported reason is unreadable and the guidance asks the operator to restore access or state, not to re-register the node

#### Scenario: A different recorded identity is a mismatch

- **GIVEN** a Panel that answers and holds a different node identity than the expected one
- **WHEN** the recheck finishes
- **THEN** the reported reason is identity and the guidance addresses the mismatch
