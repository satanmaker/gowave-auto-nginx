# Backup and recovery delta

## ADDED Requirements

### Requirement: Operator-controlled values reach executed code as arguments

A script SHALL pass values that came from arguments or the environment to an interpreter through positional arguments or the environment, and SHALL NOT interpolate them into the source of a `python3 -c`, `bash -c` or similar program.

#### Scenario: A quote in a path is data, not code

- **GIVEN** a backup target path containing a single quote and a newline
- **WHEN** the backup runs
- **THEN** the path is used as a value, the backup completes or fails on its own terms, and no part of the path is executed

#### Scenario: An injection payload does not run

- **GIVEN** a `GOWAVE_DIR` or `RECOVERY_STORE` value that contains a shell or Python payload
- **WHEN** a backup or prune step runs
- **THEN** the payload is treated as a literal path and the command does not execute it
