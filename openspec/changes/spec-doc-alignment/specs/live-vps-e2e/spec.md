# Live VPS E2E delta

## MODIFIED Requirements

### Requirement: Local interactive operator entrypoint

The system MUST provide a Linux local operator entrypoint that collects both targets' public IPv4 addresses, SSH ports, logins and hidden SSH passwords, the Master Panel and REALITY domains, the Worker NGINX and REALITY domains, and the ACME registration email. Exactly two Master domains and two Worker domains are required; each host's Vision domain is independently optional and adds only its own inbound.

#### Scenario: Five-domain input is validated before network access

- **WHEN** the operator enters the two target addresses and the domain names (five when both Vision domains are enabled, four when neither is)
- **THEN** the controller validates all values with the strict configuration parser before opening either SSH connection
- **AND** invalid IPs, duplicate domains, invalid FQDNs, or unsupported SSH accounts abort without contacting either VPS

#### Scenario: Password is hidden and not persisted

- **WHEN** the operator enters an SSH password
- **THEN** the password is read through a hidden prompt and passed only to the in-memory SSH authentication call
- **AND** the password MUST NOT appear in argv, environment variables, config files, logs, reports, or CI secrets
