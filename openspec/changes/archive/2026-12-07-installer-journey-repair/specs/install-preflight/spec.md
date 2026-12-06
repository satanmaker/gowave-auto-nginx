# Spec Delta

## ADDED Requirements

### Requirement: Domain preflight distinguishes resolver and record failures
Preflight SHALL distinguish an unavailable or inconclusive local resolver from a confirmed missing or wrong domain answer. A resolver failure SHALL preserve every domain and offer recheck or exit; a confirmed record failure SHALL identify only the affected field. Neither outcome SHALL weaken direct-address or certificate validation.

#### Scenario: Common resolver failure keeps all answers
- **WHEN** planned lookups fail and a control lookup cannot establish working system DNS
- **THEN** the wizard reports a resolver problem on the installing host, does not open domain editors, and rechecks the same plan on request.

#### Scenario: An incorrect record is tied to its field
- **WHEN** a working resolver supplies evidence that a specific required record is missing or points to a wrong address
- **THEN** the wizard names that domain and the reason and preserves other fields.

### Requirement: ACME rejection identifies the corrective input
An ACME `invalidContact` result SHALL be reported as a contact email rejection, not as DNS failure or certificate budget exhaustion. After safe rollback the interactive wizard SHALL offer correction of only that email and explicit retry or exit. The positional path SHALL fail with the same actionable cause and SHALL NOT prompt.

#### Scenario: Rejected contact does not cause a blind retry
- **WHEN** ACME rejects an otherwise syntactically valid contact
- **THEN** the installation preserves its domain, transport and routing choices and does not retry the same rejected contact automatically.

#### Scenario: A distinct ACME error is not attributed to the contact
- **WHEN** a CA returns a rate limit, challenge failure or connectivity error instead
- **THEN** the installer preserves that category and does not prompt to replace the contact as the remedy.
