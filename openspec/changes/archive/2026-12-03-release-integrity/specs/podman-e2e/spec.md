# Podman E2E delta

## ADDED Requirements

### Requirement: Pre-push gate refuses a dirty worktree

The pre-push acceptance gate SHALL run against the commit that would be pushed and SHALL refuse a working tree with uncommitted changes, naming them. A local override SHALL be explicit and recorded in the run artifact.

#### Scenario: A modified tracked file stops the gate

- **GIVEN** a tracked file with uncommitted changes
- **WHEN** the pre-push gate runs
- **THEN** it exits non-zero and names the modified paths

#### Scenario: The override is recorded

- **GIVEN** the local override for experiments
- **WHEN** the gate runs on a dirty tree
- **THEN** it proceeds, records that the override was used, and the artifact names the dirty paths
