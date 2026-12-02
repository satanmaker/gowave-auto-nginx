# Panel–node integration delta

## ADDED Requirements

### Requirement: Fail-closed Node API isolation before first start

The installer SHALL establish and verify the role ingress policy before any step that can start `gowave-node`, and SHALL refuse to start it when that policy is not in force. The Node API port SHALL be denied to every non-loopback source on All-in-One, allowed only from configured Master sources on Worker, and absent on Panel-only. A policy that cannot be applied or verified SHALL stop the run before a listener exists.

#### Scenario: The policy is in force before the Node starts

- **GIVEN** a fresh All-in-One host whose UFW is inactive
- **WHEN** the installer reaches the local Node step
- **THEN** the role policy is already applied, enabled and verified, the Node API port is denied to every non-loopback source, and the upstream installer is invoked only after that reading

#### Scenario: A policy that cannot be established stops the run

- **GIVEN** a host where UFW is absent, or the role policy cannot be applied or verified
- **WHEN** the installer reaches the local Node step
- **THEN** it exits non-zero before invoking the installer, no `gowave-node` listener is created, and the captured firewall before-image is restored

#### Scenario: Worker ordering is unchanged and pinned

- **GIVEN** a remote Worker host
- **WHEN** `gowave-node-auto.sh` provisions it
- **THEN** the role policy is applied and enabled before the upstream installer runs, the Node API port is reachable only from the configured Master sources and loopback, and a source-order test fails if the two calls are swapped

#### Scenario: Panel-only starts no Node

- **GIVEN** a Panel-only installation
- **WHEN** the installation completes
- **THEN** no `gowave-node` unit, no Node API listener and no Node API firewall rule exist

#### Scenario: A rerun repairs drift before deciding to keep a serving Node

- **GIVEN** an All-in-One host whose local Node already serves and whose firewall drifted
- **WHEN** the installer is rerun
- **THEN** the role policy is re-applied and verified, the drift is repaired, and the serving Node is not restarted

#### Scenario: The first-start window is observable from outside

- **GIVEN** an installation whose upstream installer is stalled after the service starts and before it returns
- **WHEN** a foreign source probes the Node API port during the stall
- **THEN** the connection is refused by the kernel policy while the loopback health check succeeds
