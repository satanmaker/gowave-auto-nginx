# Interactive deployment delta

## ADDED Requirements

### Requirement: Worker fingerprint prompt explains independent verification
The interactive Worker SSH prompt SHALL explain in the selected language how to get the Ed25519 fingerprint from a trusted source, compare it with the network result, and submit the complete trusted value. It SHALL explain how to cancel when verification is not possible.

#### Scenario: Operator verifies the Worker key
- **WHEN** onboarding or retry asks for a Worker fingerprint interactively
- **THEN** the prompt identifies the Worker, shows the network fingerprint, and tells the operator to run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` on that Worker via the provider console or an already trusted SSH session
- **AND** it tells the operator to compare the values and enter only the complete `SHA256:...` from the trusted source if they match, rather than copying the network value blindly

#### Scenario: The fingerprint cannot be verified
- **WHEN** the operator cannot obtain a trusted value, cancels the prompt, or submits a mismatch
- **THEN** the prompt provides a cancellation instruction and the flow does not authenticate to the Worker or authorize a temporary key without a matching value
