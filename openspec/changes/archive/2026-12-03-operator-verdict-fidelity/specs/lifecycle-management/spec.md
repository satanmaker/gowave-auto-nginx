# Lifecycle management delta

## ADDED Requirements

### Requirement: Health verdict reflects every managed listener

The `health` command SHALL derive its verdict and exit status from every managed listener it inspects, including the local GoWave Node and Xray when managed. An unreachable managed listener SHALL NOT yield HEALTHY or exit 0.

#### Scenario: A dead local Node is not healthy

- **GIVEN** an All-in-One host whose Panel answers but whose local Node listener on port 3002 is down
- **WHEN** `gowave-auto.sh health` runs
- **THEN** the summary names the unreachable listener, does not print `Overall health status: HEALTHY`, and the command exits non-zero

#### Scenario: Healthy host stays healthy

- **GIVEN** an All-in-One host whose Panel, local Node, Xray and NGINX listeners are all up
- **WHEN** `gowave-auto.sh health` runs
- **THEN** it prints HEALTHY and exits 0

#### Scenario: Remote edges are reported separately

- **GIVEN** a host with remote edge nodes
- **WHEN** local health runs
- **THEN** the local verdict covers only listeners on this host and remote edges are reported separately when known, without changing the local exit status

### Requirement: Unreadable deployment state is refused instead of inferred

A command that depends on the recorded installation mode SHALL refuse with a named error when `state.json` is missing, unreadable or not valid JSON, and SHALL NOT substitute a default mode.

#### Scenario: Corrupt state blocks a domain change

- **GIVEN** a host whose `state.json` cannot be parsed
- **WHEN** `gowave-auto.sh domain-change` starts
- **THEN** it refuses with an error naming the state file, generates no configuration and exits non-zero

#### Scenario: A host without an installation is a distinct outcome

- **GIVEN** a host that has never been installed and has no state file
- **WHEN** a command that needs the installation mode starts
- **THEN** it reports that no installation was found rather than a corrupt state

### Requirement: Certificate identity drift is reported before a silent success

When the certificate lineage or hostname served by a managed listener differs from the identity recorded in `state.json`, install, resume and domain-change SHALL report the drift and SHALL NOT finish with a success status until the operator chooses to continue.

#### Scenario: A reissued lineage is named

- **GIVEN** a Panel listener that serves `panel.example.com-0001` while state records `panel.example.com`
- **WHEN** the manager inspects state before continuing an install or resume
- **THEN** it prints the drift naming both identities and waits for an explicit operator choice

#### Scenario: An intact ownership record does not hide drift

- **GIVEN** a valid ownership record and a listener serving a different lineage than state records
- **WHEN** the inspection completes
- **THEN** the drift is still reported and the operation does not continue silently with a success status
