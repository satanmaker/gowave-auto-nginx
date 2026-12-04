## ADDED Requirements

### Requirement: Worker configuration is read through the Node's own interface

A case that asserts the configuration a Node applied SHALL read it from an interface the installed Node provides, name the interface in its evidence, and fall back to an on-disk layout only when the installed release publishes none. A path the case remembers SHALL NOT be the only place it looks.

#### Scenario: The applied configuration is the one the Node activated

- **WHEN** a case compares the Panel's assignment with the configuration a Worker applied
- **THEN** it reads the configuration the Node holds for its running Xray core, and its evidence names the interface that answered

#### Scenario: A release that keeps no configuration file is still measured

- **GIVEN** a Node release that hands the configuration to Xray without writing it to a file
- **WHEN** the case runs
- **THEN** it reads the same object through the Node's own route and its claims — inbound set, API inbound, stats service, outbounds, private state — are unchanged

#### Scenario: Missing state fails loudly

- **GIVEN** a Node that publishes neither the route nor the file
- **WHEN** the case runs
- **THEN** it fails naming both places it looked rather than skipping the assertion

### Requirement: A failure phase measures from the attempt it blames

A case that reports a failed attempt as having changed nothing SHALL compare the state immediately before that attempt with the state after it, and SHALL report every attempt the phase made. A successful attempt earlier in the same phase SHALL NOT be attributed to the failure.

#### Scenario: A silent success does not become the failure's effect

- **GIVEN** an outage phase whose first attempt was answered with a certificate instead of a challenge
- **WHEN** the retried attempt fails against the installed outage
- **THEN** the lineage comparison uses the reading taken before the failing attempt, the case reports both attempts, and it does not claim the failure replaced the certificate

#### Scenario: A failing attempt that mutates is still caught

- **GIVEN** an attempt that genuinely rewrites the installed lineage and then reports failure
- **WHEN** the case compares the adjacent readings
- **THEN** the difference is reported and the case fails
