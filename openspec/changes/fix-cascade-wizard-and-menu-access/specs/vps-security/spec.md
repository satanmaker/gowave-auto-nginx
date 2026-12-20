# VPS security delta

## ADDED Requirements

### Requirement: Security report aggregation uses the onboarding capture when live SSH is unavailable
During Remote node onboarding the Panel server SHALL capture the node's `security-report.json` while its temporary SSH key is still authorized and keep a root-only copy in the state directory. Aggregation SHALL prefer a live SSH readback, fall back to that captured copy when SSH fails, and keep freshness, schema and redaction checks and the named `fetch_failed` gap when neither source exists.

#### Scenario: Fresh volatile-key onboarding aggregates without permanent root SSH
- **WHEN** the Setup Wizard onboards a Remote node over a temporary key that is revoked before aggregation
- **THEN** the aggregate records that node as `ok` with its report and emits no fetch-failure warning.

#### Scenario: Captured report obeys the freshness rule
- **GIVEN** only a captured Node report older than the freshness budget exists and live SSH fails
- **WHEN** aggregation runs
- **THEN** the aggregate is refused naming the Node and its age, not published as fresh.

#### Scenario: A Node without either source remains a named gap
- **WHEN** neither live SSH readback nor a captured report exists for a Node
- **THEN** the entry stays `fetch_failed` with `NODE_READBACK_FAILED` and a warning names the Node.
