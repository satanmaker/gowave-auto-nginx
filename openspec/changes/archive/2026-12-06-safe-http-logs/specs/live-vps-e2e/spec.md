# Spec Delta

## MODIFIED Requirements

### Requirement: Redacted Diagnostic Artifact Collection
The runner SHALL write `result.json`, `junit.xml`, `summary.txt`, and structured diagnostics to `artifacts/live-vps/<TEST_RUN_ID>/`. Artifacts SHALL exclude credentials, `.env` values, private keys, passwords, scoped tokens, private subscription parameters, raw subscription identifiers, dashboard prefixes, raw HTTP requests and sensitive headers. Diagnostic collection SHALL export only explicitly allowed facts, not raw logs or command transcripts followed by redaction.

#### Scenario: Redacted copy of credentials file
- **GIVEN** diagnostics collection runs on Master
- **WHEN** the runner checks `/root/gowave-credentials.txt` for a diagnostic summary
- **THEN** only known field names and presence or absence are recorded; no credential value appears in any artifact.

#### Scenario: Diagnostic files contain required safe fields
- **GIVEN** a completed test run (any outcome)
- **WHEN** the runner writes diagnostic files to the artifacts directory
- **THEN** they record structured OS/kernel and package versions, managed unit state, listener protocols and ports, NGINX validation outcome, firewall facts, public certificate metadata, API object summaries, traffic outcomes and timing metrics.
- **AND** unavailable facts are identified without copying journal messages or command output into the artifacts.

#### Scenario: Collector failure cannot publish request data
- **WHEN** a collected source contains synthetic request markers or a remote diagnostic command fails with arbitrary text
- **THEN** the exported diagnostics and enclosing result files retain only allowed facts or a bounded failure category; no raw output or request marker appears.
