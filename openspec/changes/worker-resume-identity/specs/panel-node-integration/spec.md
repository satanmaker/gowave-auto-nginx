# Spec Delta

## ADDED Requirements

### Requirement: Worker resume verifies the recorded machine
The installer SHALL record a locally comparable machine binding through trusted SSH before registering a planned Worker in the Panel. Resume and selective retry SHALL confirm that binding before accepting a saved registration, repairing its associations or recreating missing Panel objects. The binding SHALL NOT contain credentials or expose raw machine identifiers in diagnostics.

#### Scenario: Matching Worker keeps its registration
- **WHEN** trusted SSH confirms the recorded machine and readback confirms its existing Panel records and readiness
- **THEN** resume preserves the recorded UUID associations and does not reinstall the Worker.

#### Scenario: Verified Worker has repairable association drift
- **WHEN** trusted SSH confirms the recorded machine and independent Panel readback identifies a repairable association drift without ownership ambiguity
- **THEN** any repair SHALL be limited to that Worker's recorded associations under the existing recovery contract, and resume SHALL verify the resulting state before reporting success.

#### Scenario: Replacement or unreadable Worker is held
- **WHEN** the observed machine differs, trusted SSH fails, or the machine evidence is unavailable or unusable
- **THEN** resume reports the specific reason, leaves that Worker's Panel objects untouched, and neither accepts the saved registration as verified nor schedules it for recreation.

#### Scenario: A legacy registration has no machine binding
- **WHEN** an existing or possibly registered Worker has a readable checkpoint without a machine binding
- **THEN** resume leaves its Panel objects untouched and explains how to reconcile the Worker explicitly outside automatic resume; it does not adopt the first machine that answers.

#### Scenario: Verified machine with ambiguous Panel ownership is held
- **WHEN** trusted SSH confirms the recorded machine but Panel ownership cannot be established unambiguously
- **THEN** resume and selective retry report the ownership uncertainty, leave that Worker's Panel objects untouched, and neither accept the saved registration nor schedule recreation.

#### Scenario: A never-started Worker follows fresh onboarding
- **WHEN** durable operation evidence establishes that registration never started for the reviewed Worker and Panel readback shows no conflicting records
- **THEN** the normal confirmed onboarding can proceed after obtaining and persisting a new trusted machine binding for that plan key.

#### Scenario: Missing operation evidence does not prove first onboarding
- **WHEN** operation evidence is missing or inconclusive and Panel readback finds no registration
- **THEN** resume and selective retry hold that Worker for explicit reconciliation instead of treating it as never started or creating Panel objects.
