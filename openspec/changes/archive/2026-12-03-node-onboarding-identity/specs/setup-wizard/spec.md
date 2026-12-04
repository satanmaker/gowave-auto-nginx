# Spec Delta

## MODIFIED Requirements

### Requirement: Node names are operator-selected and unique
The wizard SHALL ask each node's display name once, during that node's own onboarding after its exit country is confirmed, trim surrounding whitespace and accept any non-blank name. An empty answer SHALL default to `<ISO code> <N>`. A name already held by the Panel or the pending plan SHALL be answered with the next free number as a new suggestion the operator may accept or edit, not by discarding other answers.

#### Scenario: Collision within a new plan
- **WHEN** a remote node is given the local node's name padded with spaces
- **THEN** the wizard proposes the next free number for that name, states which node holds it, and asks the operator to accept or edit it without discarding other answers.

#### Scenario: Adding to an existing Panel
- **WHEN** the requested name already exists or inventory cannot be verified
- **THEN** a collision is answered with a proposed incremented name that the operator may accept or edit; failed verification offers retry or return, without claiming the name is free or changing the remote server.

#### Scenario: Default name for a country's first node
- **WHEN** the operator presses Enter on an empty name for the first node confirmed in NL
- **THEN** the wizard proposes `NL 1`, and the second such node is proposed `NL 2`.

#### Scenario: Operator rewrites the whole name
- **WHEN** the operator erases the suggestion and types an unrelated name
- **THEN** that name is accepted as typed, and no ISO code or flag is added to it.

## ADDED Requirements

### Requirement: One onboarding order serves local and remote nodes
The wizard SHALL take a local node and a remote node through one order: the node's address, the reachability check from the operator's users' country, the node answering, its exit country, its display name, and its registration. No step SHALL be skipped for one node type, and no later step SHALL be asked before an earlier one.

#### Scenario: Local node follows the same order
- **WHEN** an All-in-One installation reaches its local node
- **THEN** the address is the Panel's own address, and the reachability check, the exit country and the display name are asked in that order before registration.

#### Scenario: Unreachable node addresses the operator first
- **WHEN** the reachability check reports that a node's address is unreachable from the chosen country
- **THEN** the wizard offers continuing, skipping that node or stopping, and asks for no name before that answer.

#### Scenario: One consent covers every node
- **WHEN** several nodes are planned and the operator consents once to the external check
- **THEN** each node's address is probed without a further consent question, and a refusal sends no address at all.

#### Scenario: Country cannot be established
- **WHEN** the node's exit country lookup fails or returns no assigned code
- **THEN** the wizard asks the operator for a code, accepts manual input, and proceeds only with a country the operator supplied.
