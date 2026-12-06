# Spec Delta

## ADDED Requirements

### Requirement: New installations review a required cover apex and a DNS-verified www alias
The new-Panel wizard SHALL require a distinct registered cover apex, and SHALL show the name and destination before deployment. An unambiguous suggestion can be accepted with Enter. The wizard SHALL preselect `www` only when DNS verifies it belongs to the same host and it does not conflict with another role. Review SHALL show the decision and allow exclusion without a separate required prompt.

#### Scenario: An eligible www alias redirects to the apex
- **WHEN** a new Panel plan with the required apex and its verified `www` alias is approved
- **THEN** the apex serves the built-in cover site, the certificate covers both names, and browser HTTPS requests to `www` redirect to the apex while HTTP-01 challenges remain reachable.

#### Scenario: Missing, conflicting or foreign www does not block the apex
- **WHEN** the apex is valid but `www` is absent, unverified, assigned to another role or resolves to another host
- **THEN** the wizard explains the omission and deploys the apex without claiming `www` in routes or certificates.

#### Scenario: No suggestion requires an explicit apex
- **WHEN** no unambiguous apex can be suggested during initial collection
- **THEN** the wizard requires a nonempty explicit answer and rejects a conflicting name or wrong DNS destination before issuance.

#### Scenario: Review can exclude a verified alias
- **WHEN** the operator excludes a preselected `www` alias before approving the plan
- **THEN** the apex is still deployed and `www` is not claimed in routes or certificates.

#### Scenario: Existing cover ownership is preserved
- **WHEN** the operator resumes a reviewed plan, adds a node, or repeats an existing installation without requesting a cover change
- **THEN** the wizard does not recollect reviewed cover ownership or silently adopt `www`.

### Requirement: Both entry points use the same remote-node card
Initial deployment and add-to-existing-Panel SHALL ask for the same remote-node fields in the same order and use the same labels in collection, review and correction. The card SHALL distinguish primary domain, REALITY domain, optional XTLS domain and SSH address. The Panel domain and static cover domain SHALL NOT be described as the REALITY domain.

#### Scenario: An existing Panel supports the same Worker XTLS choice
- **WHEN** a remote-node card is entered by either route
- **THEN** the operator sees the same field names and can select XTLS in both; Panel-specific choices are not requested when adding only a Worker.

### Requirement: Wizard inputs reach registration without changing their meaning
The wizard SHALL normalize a Worker SSH hostname to a validated registration IP before granting temporary access, pin the intended SSH identity, and use that validated IP at registration. Display names SHALL use a shared wizard and registration contract, preserving internal spaces after trimming surrounding whitespace.

#### Scenario: An SSH hostname is not passed as an IP
- **WHEN** the operator enters a resolvable SSH hostname
- **THEN** the wizard displays the selected address before access and supplies the same validated IP to registration; an unavailable or ambiguous address is corrected before issuing a key.

#### Scenario: A display name accepted in the wizard reaches the Panel
- **WHEN** the operator confirms exit country and gives an unused display name such as `NL 2`
- **THEN** the wizard and CLI accept it and the exact display name is read back from the Panel separately from the country code.

### Requirement: Operator-facing XTLS terminology is consistent
Operator-facing prompts, review, retry, and documentation SHALL introduce VLESS + XTLS Vision at first mention and use XTLS as the short label. Existing CLI options, saved-plan fields, and Xray flow values SHALL retain their meanings and compatibility.

#### Scenario: An existing plan keeps its XTLS selection under the new labels
- **WHEN** an existing plan with `--vision-domain`-equivalent settings is restored
- **THEN** the wizard displays the configured XTLS domain under the new label without changing its selection or Xray flow.

### Requirement: Keeping XTLS and disabling XTLS are different actions
In review or preflight correction the wizard SHALL preserve the current XTLS selection on an empty answer. Replacing the domain and disabling XTLS SHALL be explicit actions on either role.

#### Scenario: Retrying a XTLS name keeps XTLS enabled
- **WHEN** the operator presses Enter at a XTLS correction question with a current value
- **THEN** XTLS remains enabled with the same domain and certificate count.

#### Scenario: Explicit disabling updates the plan
- **WHEN** the operator explicitly disables XTLS on a Panel host or Worker
- **THEN** the reviewed plan drops that XTLS name and updates the certificate count before deployment.
