# Live VPS E2E delta

## MODIFIED Requirements

### Requirement: Local interactive operator entrypoint

The system MUST provide a Linux local operator entrypoint that collects Master and Worker public IPv4 addresses, SSH ports and logins, hidden SSH passwords, Master Panel and REALITY domains, an optional Master Vision domain, Worker NGINX and REALITY domains, and ACME registration email. It MUST require exactly two Master domains and two Worker domains, and MUST treat Vision as independently optional on each host.

#### Scenario: Five-domain input is validated before network access

- **WHEN** the operator enters the two target addresses and the domain names (five when both Vision domains are enabled, four when neither is)
- **THEN** the controller validates all values with the strict configuration parser before opening either SSH connection
- **AND** invalid IPs, duplicate domains, invalid FQDNs, or unsupported SSH accounts abort without contacting either VPS

#### Scenario: Password is hidden and not persisted

- **WHEN** the operator enters an SSH password
- **THEN** the password is read through a hidden prompt and passed only to the in-memory SSH authentication call
- **AND** the password MUST NOT appear in argv, environment variables, config files, logs, reports, or CI secrets

#### Scenario: A topology without Vision is valid

- **GIVEN** an operator who leaves the Master Vision domain empty
- **WHEN** the plan is validated
- **THEN** the plan is accepted with the four-inbound topology described elsewhere in this specification, without requiring a Worker Vision domain

#### Scenario: Vision adds one domain and one inbound per host where enabled

- **GIVEN** an operator who enters a Master Vision domain
- **WHEN** the plan is validated
- **THEN** the Master plan includes that Vision domain and its inbound, an empty Worker Vision remains valid, and a Worker Vision adds only its own domain and inbound
