# podman-e2e delta

## MODIFIED Requirements

### Requirement: Independent Multi-Node acceptance topology

The test framework MUST provide distinct Control, Master/Panel, and Worker roles. Control is the test orchestrator; the product's real `gowave-auto.sh install` command MUST run in the Master host context and the real `gowave-auto.sh node add` command MUST provision Worker from Master. Worker MUST be registered and reconciled through the real GoWave Panel API.

#### Scenario: Multi-Node clean installation and registration

- **WHEN** the Multi-Node acceptance suite runs against clean disposable nodes
- **THEN** the real operator provisions Master and Worker according to the supported deployment flow
- **AND** the Worker is registered through the real Panel API
- **AND** the suite verifies the Worker's externally observable healthy/online state
- **AND** no test-only API mock substitutes for the Panel or Worker

#### Scenario: Master and Worker optional domain configuration

- **WHEN** the suite runs all supported Multi-Node Vision combinations
- **THEN** it covers neither Vision domain configured, Master only, Worker only, and both configured
- **AND** only the host with a configured Vision domain provisions its Vision certificate, inbound, Panel host, and NGINX route
- **AND** the other host remains installable and its core protocol cases continue to pass

#### Scenario: Worker dispatch is observed without the secret

- **WHEN** the Master runs the real `gowave-auto.sh node add` that provisions the Worker
- **THEN** the Master traces its own descendant exec calls with
  `strace -f -v -s 32*PAGE_SIZE -e trace=execve,execveat`, and before reading that trace the
  observer proves on the same host that a sentinel after byte 32 survives in both an `execve`
  and an `execveat` record and that a 128-element argv arrives in order with its sentinel last
- **AND** only a complete trace passes: every argv vector whole, the SSH client's own exec record
  present, and no `SECRET_KEY` in raw or encoded form in any argv
- **AND** the trace is removed on the Master, so the `envp` strace printed never enters a report or a log
- **AND** the observation covers the Master-side process tree only, not the remote Worker beyond the
  SSH boundary

#### Scenario: Multi-Node deployment with one failed node and partial success

- **GIVEN** a Multi-Node deployment with multiple Workers planned
- **WHEN** one Worker fails onboarding while the Panel installation and another Worker succeed
- **THEN** the Panel deployment and the successful Worker onboarding continue
- **AND** the failed Worker is recorded with its target, phase and diagnostic reason
- **AND** the command exits with the partial-success code distinct from a failed Panel installation
- **AND** the per-node summary distinguishes successful and failed nodes

#### Scenario: The composed wizard corrects a duplicate cover domain and retries one Worker

- **GIVEN** a Multi-Node deployment whose Worker is registered and connected in the Panel
- **WHEN** the interactive wizard reads a plan whose second Worker enters a cover domain the
  plan already holds, onboards a batch in which that Worker fails and the registered one
  succeeds, and offers the selective retry
- **THEN** only the repeated cover-domain prompt is asked again and every earlier answer survives
- **AND** the successful Worker is printed as registered and verified only with the uuid the
  Panel's own node list answered for it
- **AND** the failed Worker is recorded with its phase and diagnostic and the batch exits with
  the partial-success code
- **AND** the retry list names the failed Worker alone, only that node is onboarded again, and
  the operator is returned to the menu
- **AND** the Panel's node list is unchanged, because the plan was entered but never applied

#### Scenario: Add-node refused by Panel API verification failure

- **GIVEN** a host where no GoWave Panel is installed, so the local health endpoint answers nothing
- **WHEN** an add-node attempt is made
- **THEN** the attempt reports the failed verification and that nodes are added only from the Panel host, and asks for no address
- **AND** no Worker-side deployment is attempted, no credentials are transmitted, and no remote node mutation begins

### Requirement: Independent Panel-only acceptance topology

The test framework MUST provide an isolated Panel-only topology that installs the Panel and the static camouflage site on one clean supported image through the repository's real `gowave-auto.sh install --panel-only` command, provisioning no traffic plane — no local node, no backend listener, no Vision inbound — and MUST verify the resulting host and Panel state through the real API.

#### Scenario: Panel-only clean installation

- **WHEN** the Panel-only acceptance suite executes the documented `install --panel-only` command against a clean disposable target
- **THEN** the host runs the Panel, NGINX and the static decoy while declaring no node unit, running no traffic-engine process and listening on neither of the two backend ports
- **AND** the credentials file is root-owned with mode `0600`, exactly the Panel and camouflage lineages are issued, and the camouflage name answers with the static site instead of any product content
- **AND** the Panel API reports the mode's own end state — no host, node, config profile or internal squad — with the default user and a scoped API token present, while `state.json` names the mode, holds an empty node array and carries no local-node fields
- **AND** the run records a machine-readable result and sanitized diagnostics

#### Scenario: Panel-only Worker registration

- **WHEN** the Panel-only Master registers a Worker through the real `gowave-auto.sh node add`
- **THEN** the Panel holds one internal squad that allows an inbound, one host record per matching inbound whose `ALLOW_ONLY` squad list names the identifier `state.json` stored, and the registered Worker as its only node
- **AND** a host record carrying a null squad entry either is refused by the Panel with the host count unchanged, or is stored without naming that identifier, and the probe removes whatever it created

#### Scenario: Add-node refused by Panel API verification failure

- **GIVEN** a host where no GoWave Panel is installed, so the local health endpoint answers nothing
- **WHEN** an add-node attempt is made
- **THEN** the attempt reports the failed verification and that nodes are added only from the Panel host, and asks for no address
- **AND** no Worker-side deployment is attempted, no credentials are transmitted, and no remote node mutation begins
