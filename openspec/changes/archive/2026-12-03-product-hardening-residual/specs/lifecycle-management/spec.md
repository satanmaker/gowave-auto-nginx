# Lifecycle management delta

## ADDED Requirements

### Requirement: Node mutations validate access parameters

Every `node` subcommand that opens an SSH session SHALL validate the SSH user, port and address with the same rules as `node add`, including rejecting a value that begins with `-`, before invoking `ssh`.

#### Scenario: An option-shaped user is refused

- **GIVEN** a recorded SSH user or port beginning with `-`
- **WHEN** `node rollback` or `node remove` runs
- **THEN** it refuses before invoking `ssh` and names the invalid value

#### Scenario: Valid parameters proceed

- **GIVEN** a valid user, port and address
- **WHEN** any node mutation subcommand runs
- **THEN** it proceeds exactly as `node add` would

### Requirement: The CLI router fails on an unrecognized subcommand

An unknown subcommand or flag SHALL print usage and exit non-zero. The router SHALL NOT exit 0 without performing the requested action.

#### Scenario: Unknown user subcommand

- **GIVEN** `gowave-auto.sh user foo`
- **WHEN** the router runs
- **THEN** it prints usage for `user` and exits non-zero

#### Scenario: Unknown recover flag

- **GIVEN** `gowave-auto.sh recover --unknown`
- **WHEN** the router runs
- **THEN** it prints usage for `recover` and exits non-zero

### Requirement: An unknown public IP refuses the DNS preflight

When the public address cannot be determined, the manager SHALL refuse the operation that depends on it instead of treating the absence as a reason to skip the check.

#### Scenario: Both echo services unreachable

- **GIVEN** a host where both public-IP echo services fail
- **WHEN** a domain change starts
- **THEN** it refuses before ACME with a message naming the unresolved address and the services tried

#### Scenario: A resolved address still checks DNS

- **GIVEN** a resolved public address
- **WHEN** the preflight runs
- **THEN** it compares the configured names against that address as before

### Requirement: Every shell module enables strict mode

Every sourced shell module SHALL execute under `set -Eeuo pipefail`, and a lint test SHALL fail when a module's strict-mode line is absent or commented out.

#### Scenario: A commented strict-mode line fails lint

- **GIVEN** a module whose `set -Eeuo pipefail` sits inside a comment
- **WHEN** the lint test runs
- **THEN** it fails and names the module

#### Scenario: Every module passes

- **WHEN** the lint test runs on the current modules
- **THEN** every module's first non-comment statement is the strict-mode line
