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

### Requirement: Panel API Cluster Structure Audit

The runner SHALL verify the complete Panel API object graph against the real GoWave Panel using authenticated
REST API calls. On a clean test environment the runner SHALL confirm node count, inbound count, config profile
correctness, Internal Squad membership by set equality, and all Host record fields — with no duplicates.

#### Scenario: Hosts present with correct node and inbound associations

- **GIVEN** Master installed and Worker deployed on a clean test environment
- **WHEN** runner queries `GET /api/hosts`
- **THEN** exactly eight, nine, or ten according to the number of configured Vision domains Host records exist; four (or five) reference `local-node` UUID and four (or five) reference `worker-1`
  UUID; each Host's `inbound UUID` matches one of the inbounds in the corresponding node's config profile; REALITY hosts carry the configured REALITY fingerprint (`firefox` by
default, overridable via `REALITY_FINGERPRINT`) and every TLS host carries `fingerprint: firefox`

#### Scenario: Internal Squad contains all provisioned inbound UUIDs

- **GIVEN** both nodes are registered with four inbounds each, and five on a host that carries a Vision domain
- **WHEN** runner queries `GET /api/internal-squads` for `Default MVP Squad`
- **THEN** the squad's inbound list contains exactly eight, nine or ten UUIDs — four from each profile plus one
  for every Vision domain the pair enables — with no duplicates, verified by set equality

#### Scenario: Two nodes and two config profiles with correct structure

- **GIVEN** Master installed and Worker deployed on a clean test environment
- **WHEN** runner queries `GET /api/nodes` and `GET /api/config-profiles`
- **THEN** exactly two nodes exist (`local-node` at `127.0.0.1:3002` and `worker-1` at `WORKER_IP:3002`),
  each with four (or five with vision) active inbounds and unique UUIDs; two config profiles each have four (or five) inbounds and valid
  computed JSON config; Node API address for Worker is `WORKER_IP` and VPN client address is `WORKER_DOMAIN`

---
