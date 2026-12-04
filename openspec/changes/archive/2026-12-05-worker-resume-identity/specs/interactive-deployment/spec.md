# Spec Delta

## MODIFIED Requirements

### Requirement: Resume reconciles durable operation checkpoints
The flow SHALL checkpoint each Panel, local-node and remote-node operation and reconcile its actual state before confirmed continuation. A saved success alone SHALL NOT justify skipping verification or replaying mutations. Unreachable, incompatible or ambiguous state SHALL stop that operation with a recovery route while preserving independent completed work. A Worker SHALL retain its original plan checkpoint key through filtering, reporting and selective retry.

#### Scenario: Resume mixed topology
- **GIVEN** Panel and local Node are verified and the remote attempt was interrupted
- **WHEN** a new invocation resumes the reviewed plan
- **THEN** existing successful components are checked without reinstalling them, remote partial state is inspected under the temporary-access contract and only confirmed pending work runs.

#### Scenario: Changed installer or actual state
- **WHEN** a checkpoint schema is incompatible or readback conflicts with saved identity
- **THEN** automatic continuation is refused with the specific mismatch and a safe recovery path, without deleting or adopting unrelated resources.

#### Scenario: The first Worker stops without shifting a sibling
- **GIVEN** a reviewed plan with two Workers and the first is stopped during resume
- **WHEN** the second Worker is verified or retried
- **THEN** the installer uses the second Worker's original checkpoint key and reports the outcome for that Worker without reading or updating the first Worker's checkpoint on its behalf.
