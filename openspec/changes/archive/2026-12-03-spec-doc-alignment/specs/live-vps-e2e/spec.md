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

### Requirement: Negative Scenario and Fault Injection Tests

The runner SHALL execute fifteen negative scenarios (NEG-01 through NEG-15) and verify each designated failure
boundary. Preflight tests NEG-01..NEG-04 SHALL use isolated local fixtures without mutating live host state,
NEG-05 SHALL use an isolated Certbot failpoint or staging domain, and live VPS tests NEG-06..NEG-15 SHALL
execute guaranteed cleanup and post-case baseline verification.

#### Scenario: Matrix of fifteen fault scenarios verified (NEG-01..NEG-15)

- **GIVEN** a valid E2E config with isolated local preflight fixtures and a confirmed disposable VPS testbed for the live fault-injection cases
- **WHEN** the runner executes the negative test suite
- **THEN** all 15 scenarios terminate at their designated boundaries per the following matrix:

| Scenario ID | Component / Area | Fault Injection Method | Expected Failure Boundary & Outcome |
|-------------|------------------|------------------------|--------------------------------------|
| **NEG-01**  | Preflight SSH    | Host key absent or mutated in `known_hosts` | Terminate before any remote modification |
| **NEG-02**  | Preflight SSH    | Target SSH port closed / unreachable | Terminate with connectivity timeout before execution |
| **NEG-03**  | Preflight DNS    | Domain resolves to wrong IP address | Terminate before remote modification |
| **NEG-04**  | Preflight DNS    | Missing, incorrect or extra AAAA when `ENABLE_IPV6=true`, or any published AAAA when `ENABLE_IPV6=false` | Preflight terminates before remote execution; no remote mutation |
| **NEG-05**  | ACME Install     | Certbot challenge failure (NXDOMAIN / blocked 80) | Installation aborts; services not marked healthy |
| **NEG-06**  | NGINX Config     | Syntax corruption in `/etc/nginx/conf.d/*.conf` | `nginx -t` fails; runner blocks activation |
| **NEG-07**  | Worker Node      | `systemctl stop gowave-node` on Worker | Panel detects offline; `isConnected` becomes `false` |
| **NEG-08**  | Worker Node      | `systemctl start gowave-node` on Worker | Panel recovers; `isConnected` returns `true` |
| **NEG-09**  | Subscription     | Request without User-Agent header | Real Panel rejects with upstream policy code (e.g. 403) |
| **NEG-10**  | mTLS Control     | Forged / self-signed client certificate | Worker TLS 1.3 rejects handshake before HTTP handler |
| **NEG-11**  | Backup Restore   | Corrupted archive header / invalid tar format | Preflight check rejects before mutating live files |
| **NEG-12**  | Backup Restore   | SQLite DB file in archive corrupted | SQLite integrity check fails before replacing live DB |
| **NEG-13**  | Worker Deploy    | SSH pipeline interrupted mid-execution | Master recovery journal does NOT enter `COMMITTED` |
| **NEG-14**  | Worker Deploy    | `node add` claims a name `state.json` already holds for another address | Explicit fail-fast rejection before API mutation; no duplicate DB entities or hosts |
| **NEG-15**  | Panel API Auth   | API request with expired or forged JWT | Panel returns 401 Unauthorized |

#### Scenario: A registered Worker name claimed for another address is rejected without mutation (NEG-14)

- **GIVEN** `worker-1` is registered in Master `state.json` for one address, and all associated API objects exist
- **WHEN** `gowave-auto.sh node add worker-1` is invoked with the same name and a different address
- **THEN** the command exits nonzero with the existing-name rejection naming the address the record holds, before constructing `GoWaveClient` or issuing any Panel API request; `state.json` is unchanged and the existing single node, profile, hosts, and inbounds remain unchanged
- **AND** the same name at the address the record already holds is the same node answering again — the retry the wizard re-enters — so it is accepted and keeps that node's uuid

#### Scenario: Partial SSH deployment leaves no false COMMITTED journal state (NEG-13)

- **GIVEN** SSH connection to Worker is interrupted mid-installation
- **WHEN** the runner inspects the recovery journal on Master
- **THEN** journal state is NOT `COMMITTED`; it is in a failure or recovery-required state requiring operator
  action before the Worker is considered registered
- **AND** the recorded rollback removes the partial Panel entities and the Worker entry from `state.json`, leaving
  its content equal to the pre-dispatch snapshot apart from the update timestamp, and releases the host mutation lock

#### Scenario: Preflight, lifecycle, and protocol scenarios verified (NEG-01..NEG-10)

- **GIVEN** isolated fixtures for NEG-01..NEG-04, an isolated ACME failure setup for NEG-05, and a confirmed disposable VPS for the live scenarios
- **WHEN** runner executes NEG-01 through NEG-10 per the normative matrix
- **THEN** each scenario terminates or fails at the expected boundary; NEG-07 and NEG-08 bound Panel
  detection of Worker unavailability and reconnection within configured timeouts; NEG-10 rejects forged
  client certificate at TLS handshake before HTTP handler executes

#### Scenario: Backup and restore negative scenarios verified (NEG-11, NEG-12)

- **GIVEN** disposable VPS confirmed and negative test suite enabled
- **WHEN** runner executes NEG-11 (corrupted archive) and NEG-12 (corrupted SQLite DB in archive)
- **THEN** NEG-11: restore rejects before modifying live data; NEG-12: restore fails before stopping or
  replacing the live DB

#### Scenario: Forged or expired Panel JWT is rejected (NEG-15)

- **GIVEN** the runner has an otherwise valid authenticated Panel API session
- **WHEN** it sends a protected Panel API request with a forged or expired JWT
- **THEN** the Panel returns HTTP 401 and the request is recorded as an authentication-negative PASS

---

#### Scenario: Negative suite PASS requires all fifteen scenarios to pass

- **GIVEN** `TEST_NEGATIVE_SUITE=true`
- **WHEN** the negative phase completes with any scenario `FAIL`, `SKIP`, `NOT_RUN`, `PARTIAL`, or `INCOMPLETE`
- **THEN** `negative_tests` is not `PASS` and overall status cannot be `PASS`; it is `FAIL` for a failed
  assertion and `INCOMPLETE` when required evidence or execution is missing

#### Scenario: Negative suite cannot be silently skipped for a passing run

- **GIVEN** `TEST_NEGATIVE_SUITE=false`
- **WHEN** the full run reaches the negative-test phase
- **THEN** all 15 negative scenarios are explicitly recorded as `SKIP` and overall status is `INCOMPLETE`;
  the run MUST NOT be reported as `PASS`

---
