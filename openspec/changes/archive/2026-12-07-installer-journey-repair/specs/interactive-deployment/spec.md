# Spec Delta

## ADDED Requirements

### Requirement: Both installer journeys gate release on observed deployment outcomes
Release acceptance SHALL execute the shipped interactive installer for fresh Panel deployment with a local and remote node and for adding a new Worker to a provisioned Panel. It SHALL use actual input validation, SSH bootstrap, registration and Panel readback. Fixtures replacing those stages, process status and exit from the menu SHALL NOT satisfy this gate.

#### Scenario: Clean installation carries working DNS through prerequisite setup
- **GIVEN** a fresh Debian 13 host with working provider-style system DNS and no `systemd-resolved` package
- **WHEN** the quick-start wizard deploys the Panel, local node and remote node
- **THEN** the resolver package transition leaves DNS working for the next download without manual intervention, certificates are served, the Panel confirms both registrations, and no Worker wizard key or timer remains.

#### Scenario: A new Worker is registered with a hostname and a spaced name
- **GIVEN** a provisioned Panel with no record for the test Worker
- **WHEN** the operator flow enters a DNS name as SSH address and `NL 2` as the display name
- **THEN** the real registration stores that exact name and the validated IP, the wizard reports verified success, and readback on the Worker confirms removal of temporary authorization and timers.

#### Scenario: Missing evidence does not pass
- **WHEN** either required journey is blocked, unrun, or omits registration readback or Worker cleanup evidence
- **THEN** the release gate does not pass, even if diagnostics or a mocked journey report success.

### Requirement: Existing Panel is ready before Worker access
Before the add-node wizard opens access to a Worker, it SHALL verify authenticated access to the local Panel and read the node inventory. A successful health response alone SHALL NOT authorize onboarding. Failure SHALL identify incomplete provisioning, authentication failure, or unreadable inventory without printing credentials.

#### Scenario: Listening but unprovisioned Panel refuses onboarding
- **WHEN** a local Panel responds to health but has no usable admin credentials or cannot return its node list
- **THEN** the wizard points to completing or recovering Panel provisioning and does not request the Worker password or authorize a temporary key.

### Requirement: The Worker SSH fingerprint is independently verifiable and copyable
The wizard SHALL display the scanned `SHA256:` fingerprint alone on a line without trailing punctuation and SHALL require confirmation against a trusted source before granting temporary access. This applies to onboarding and retry.

#### Scenario: Copying the full fingerprint line introduces no punctuation
- **WHEN** an operator copies the displayed fingerprint line after checking it against the provider console
- **THEN** the copied value matches the expected input; a different key or unverified identity still grants no access.

### Requirement: Restored plans retain previously answered options
Resuming a draft SHALL distinguish missing options from recorded defaults, preserve recorded routing and registered-domain answers, and reuse certificate consent only when its reviewed scope is unchanged. The wizard SHALL NOT claim completion from active services without the required registration readback.

#### Scenario: Resuming a complete plan does not recollect options
- **WHEN** a draft already contains its routing and registered-domain answers and the certificate scope has not changed
- **THEN** the review shows the restored answers without recollecting them or repeating valid consent.

#### Scenario: Changed certificate scope requires renewed consent
- **WHEN** a restored plan is edited in a way that changes the certificate scope covered by earlier consent
- **THEN** the wizard requests consent for the new scope without resetting unrelated choices.
