# Spec Delta

## ADDED Requirements

### Requirement: Safe HTTP logging is verified at the emitting host
The harness SHALL verify managed HTTP log confidentiality and positive refusal evidence against records emitted on installed hosts. It SHALL export only explicitly allowed diagnostic fields, not raw journal messages, logs or diagnostic command transcripts.

#### Scenario: Refused subscription targets leave safe evidence
- **WHEN** `SUB-EDGE-BAD` sends each existing invalid subscription target through the public Master edge
- **THEN** each connection closes without a response and a new safe refusal record is found in the corresponding probe window on that Master.
- **AND** neither the rejected targets nor the served subscription identifier appear in the sampled request logs.

#### Scenario: HTTP log confidentiality checks cover success and failure
- **WHEN** disposable Master and Worker listeners process successful, refused and error-producing requests with distinct synthetic request markers
- **THEN** the harness scans new HTTP access and error records at the emitting host, including journal output, for those markers and publishes only safe match counts, observed outcomes and sample boundaries.
- **AND** the coverage includes port 80, primary HTTPS and managed cover listeners, with Vision fallback exercised where enabled; missing or truncated evidence cannot pass.

#### Scenario: Failure diagnostics do not serialize raw output
- **WHEN** a case failure collects diagnostics and input logs or diagnostic command output contain synthetic request markers or unexpected free text
- **THEN** the exported diagnostics and enclosing results contain only explicitly allowed fields and no raw text or markers, including when a diagnostic command fails.
