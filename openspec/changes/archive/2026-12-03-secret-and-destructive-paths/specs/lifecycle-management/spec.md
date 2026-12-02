# Lifecycle management delta

## ADDED Requirements

### Requirement: Destructive cleanup resolves and prints every path it deletes

The cleanup script SHALL resolve every configured path before deletion, SHALL confine each resolved path strictly below an owned root, SHALL print the resolved list before asking for confirmation, and SHALL refuse a path that escapes or resolves to an unowned location.

#### Scenario: An environment override outside the owned roots is refused

- **GIVEN** `GOWAVE_DIR=/srv/data` exported in the operator's shell
- **WHEN** `gowave-cleanup.sh` runs
- **THEN** it prints the resolved path, refuses to delete it because it is outside the owned roots, and deletes nothing

#### Scenario: The confirmation names the real paths

- **GIVEN** cleanup with default or accepted override paths
- **WHEN** the confirmation prompt is shown
- **THEN** it lists the resolved absolute paths, not the defaults, and only a confirmed run deletes them

#### Scenario: An accepted override below an owned root is deleted

- **GIVEN** an override that resolves strictly below an owned root
- **WHEN** the operator confirms
- **THEN** that resolved path is removed and no other path is touched
