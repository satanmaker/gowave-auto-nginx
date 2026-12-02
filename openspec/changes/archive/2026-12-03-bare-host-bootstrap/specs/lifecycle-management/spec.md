# Spec Delta

## ADDED Requirements

### Requirement: Mutating subcommands require root before the first mutation

The management script SHALL refuse `install`, `node add`, `node rollback`, `node remove`, `node reapply`, `channel`, `domain-change`, `uninstall` and `recover` when the caller is not root, before the mutation lock, any package installation or any systemd change. The refusal SHALL exit 1 and name root, `sudo` and `su -` on standard error. `status`, `health` and `node list` SHALL stay available to a non-root caller.

#### Scenario: A mutating command names the supported routes

- **GIVEN** the management script runs as a user other than root and the command's inputs are complete
- **WHEN** `install`, `channel`, `domain-change`, `uninstall` or a mutating `node` subcommand runs
- **THEN** it exits 1 and standard error states that the action needs root privileges and names both `sudo` and `su -` as supported routes

#### Scenario: The refusal happens before any host change

- **GIVEN** a non-root caller and a host on which no package installation or service change may occur
- **WHEN** a mutating command is refused
- **THEN** no package manager invocation, mutation-lock acquisition, managed-path write or service action has taken place, and the failure is the privilege refusal rather than a permission error from a later step

#### Scenario: The argument contract still answers first

- **GIVEN** a non-root caller and an `install` invocation with no terminal and without arguments
- **WHEN** the script runs
- **THEN** it exits 2 naming the missing arguments and does not print the privilege refusal

#### Scenario: Read-only commands stay available without root

- **GIVEN** a non-root caller and a deployment whose state the caller may read
- **WHEN** `status`, `health` or `node list` runs
- **THEN** the command runs without a privilege refusal

#### Scenario: Backup and restore keep their own privilege handling

- **GIVEN** a non-root caller
- **WHEN** `backup` or `restore` runs
- **THEN** this guard prints no privilege refusal, and the existing requirements of the backup script decide the outcome
