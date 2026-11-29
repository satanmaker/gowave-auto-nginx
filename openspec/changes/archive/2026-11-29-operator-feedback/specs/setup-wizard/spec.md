# Setup wizard delta

## ADDED Requirements

### Requirement: Worker fingerprint prompt explains independent verification

Onboarding SHALL explain in the selected language how to obtain the Ed25519 fingerprint from a trusted source, compare it with the network result, submit the complete trusted value, and cancel when verification is impossible.

#### Scenario: Operator verifies the Worker key

- **GIVEN** onboarding reaches the fingerprint question for a Worker host
- **WHEN** the prompt is shown
- **THEN** it names the host, shows the network fingerprint, and tells the operator to run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` on that Worker through the provider console or an already trusted SSH session
- **AND** it says to compare both values and enter only the complete `SHA256:...` from the trusted source when they match, not the network value copied blindly

#### Scenario: The fingerprint cannot be verified

- **GIVEN** onboarding reaches the fingerprint question and the operator cannot obtain a trusted value
- **WHEN** the operator cancels the prompt or submits a value that does not match
- **THEN** the prompt states how to cancel, and the flow authorises no key and runs no command on that host
