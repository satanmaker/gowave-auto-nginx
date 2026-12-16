# Spec Delta

## MODIFIED Requirements

### Requirement: Data Plane E2E Traffic Through All VPN Endpoints

The runner SHALL exercise each provisioned endpoint independently with the real pinned Xray and Mihomo clients and actual subscriptions, verifying client egress and target ingress, including UDP/443 for Hysteria2. A fresh pair has twenty, twenty-two or twenty-four mandatory cases by Vision inbounds. A UDP case whose measured path is not direct SHALL be INCOMPLETE with a path reason and MUST NOT be PASS; packets reaching the other host stay FAIL. Syntax checks do not count.

#### Scenario: All active logical endpoints are exercised by both clients

- **WHEN** the runner executes the traffic phase
- **THEN** Xray and Mihomo independently test the expected endpoint inventory including Hysteria2 and use the configured REALITY fingerprint for REALITY
- **AND** every case is measured, and `PASS` requires the measured path of its target to be direct

#### Scenario: Tunnel setup tolerates one cold resolver stall

- **WHEN** a client resolves a target without a cached answer
- **THEN** its curl connect budget is at least half of `TRAFFIC_TIMEOUT` and never below ten seconds.

#### Scenario: Clients are the cores deployed by Panel and Node

- **WHEN** the traffic phase runs
- **THEN** it exercises exactly the pinned `XRAY_CLIENT_VERSION` and `MIHOMO_CLIENT_VERSION`, without substitute binaries.

#### Scenario: Xray runtime request traverses the selected Panel endpoint

- **WHEN** real Xray sends an HTTPS request through the selected Panel subscription outbound via local SOCKS5
- **THEN** it succeeds, matches expected egress or its documented direct-egress baseline, and increases attributable Panel ingress during the request window.

#### Scenario: Mihomo runtime configuration is isolated on Control Machine

- **WHEN** the runner prepares its Mihomo config
- **THEN** it retains proxy definitions and routing rules, assigns collision-free loopback-only listeners, checks `allow-lan: false` and refuses non-loopback control binding.

#### Scenario: Mihomo runtime request traverses the selected Panel endpoint

- **WHEN** real Mihomo sends the request through the selected Panel subscription proxy
- **THEN** it succeeds with verified egress and attributable Panel ingress.

#### Scenario: Xray runtime request traverses the selected Node endpoint

- **WHEN** real Xray sends the request through the selected Node subscription outbound
- **THEN** it succeeds with expected Node egress or its documented direct-egress baseline, attributable Node ingress and no corresponding Panel ingress.

#### Scenario: Mihomo runtime request traverses the selected Node endpoint

- **WHEN** real Mihomo sends the request through the selected Node subscription proxy
- **THEN** it succeeds with verified egress, attributable Node ingress and no corresponding Panel ingress.

#### Scenario: Staging and public CA chains are both trusted without bypass

- **WHEN** Python, curl, Xray and Mihomo perform TLS requests in staging mode
- **THEN** the scoped trust configuration validates a Let's Encrypt Staging endpoint and ordinary public CA endpoint, rejects an untrusted CA, and does not use `allowInsecure` or `skip-cert-verify`.

#### Scenario: Xray TLS outbounds carry explicit Staging trust anchors

- **WHEN** the runner prepares a TLS Xray outbound in staging mode
- **THEN** it adds a `usage: verify` certificate entry for each pinned Staging root, leaves REALITY untouched, and never injects those anchors in production mode.

#### Scenario: Staging CA material is pinned and reproducible

- **WHEN** staging preflight loads the trust material from `tools/certs/letsencrypt-staging/`
- **THEN** exactly the four official self-signed roots match their individual DER SHA-256 pins, no intermediate is trusted or downloaded, and mismatch or absence fails before remote mutation.

#### Scenario: Production mode does not add Staging roots to trust

- **WHEN** production trust is configured
- **THEN** the bundle includes complete public roots, omits Staging roots and rejects Staging-only chains.

#### Scenario: Ingress evidence is ambiguous

- **WHEN** background traffic makes ingress attribution ambiguous
- **THEN** that case is `INCOMPLETE`, not `PASS`
- **AND** a case whose captured packets came only from an address other than the one the target reports for the runner's SSH session is `INCOMPLETE` with the path reason, and the observed address is recorded

#### Scenario: Data Plane is explicitly disabled

- **WHEN** traffic verification or mandatory Mihomo testing is disabled
- **THEN** skipped cases are recorded as `SKIP` and overall status cannot be `PASS`; with remaining phases passing it is `INCOMPLETE`.

#### Scenario: One or more mandatory runtime cases fail

- **WHEN** any mandatory Xray or Mihomo runtime case fails on a direct path
- **THEN** the corresponding case and overall status are `FAIL`
- **AND** a case recorded `INCOMPLETE` for its path is not a failure of the product and does not by itself make the phase `FAIL`

#### Scenario: A UDP case on a path that is not ours is unmeasured

- **GIVEN** the measured path of the case's target is `blocked`, `relayed`, `undetermined` or `unknown`
- **WHEN** the case's transport is UDP
- **THEN** a `blocked` case is recorded `INCOMPLETE` with `udp_path_blocked` and no client request is issued for it
- **AND** a `relayed`, `undetermined` or `unknown` case is run and recorded `INCOMPLETE` with its own reason whether the request succeeded or failed
- **AND** a case whose packets reached the other host is `FAIL` regardless of the path verdict

#### Scenario: An unmeasured traffic phase is re-measurable

- **GIVEN** a traffic phase recorded `INCOMPLETE` whose non-`PASS` cases carry only path reasons
- **WHEN** the operator re-runs that phase against the same run id, commit and configuration fingerprint
- **THEN** the phase runs again and replaces its record, so a recovered path yields a measured verdict
- **AND** a phase recorded `PASS` or `FAIL`, or a run identity that does not match, is still refused

### Requirement: Per-Case Data-Plane Packet Evidence

Each Xray and Mihomo request SHALL use simultaneous inbound captures on both VPS. PASS requires intended-host ingress, zero matching ingress on the other host, and the expected egress IPv4. Missing evidence SHALL be INCOMPLETE; aggregate counters MUST NOT be a PASS fallback. PCAP files and payloads MUST NOT be persisted. A case recorded `FAIL` or `INCOMPLETE` SHALL carry what each capture produced, per side, and a missing summary SHALL be recorded as missing.

#### Scenario: Selected VPS receives the proxy request

- **GIVEN** a single Xray or Mihomo proxy request is in progress
- **WHEN** both VPS packet captures are active, filtered only by the exact proxy destination port, and their observed source addresses are compared with the control-machine IPv4 each target reports on the runner's SSH session
- **THEN** the intended VPS records at least one matching packet and the other VPS records zero
- **AND** the observed egress IPv4 matches the expected egress of the intended VPS

#### Scenario: Packet evidence is unavailable or ambiguous

- **GIVEN** tcpdump, target-reported source-IP identity, endpoint port, or a valid capture summary is unavailable, or every captured packet came from an address other than the reported control IPv4
- **WHEN** the traffic case is evaluated
- **THEN** the case is INCOMPLETE, the non-matching source addresses are recorded, and aggregate interface counters MUST NOT be used to mark it PASS
- **AND** no PCAP or packet payload is persisted

#### Scenario: Traffic reaches the wrong VPS

- **WHEN** the other VPS captures matching inbound packets during a proxy case
- **THEN** the individual case MUST be FAIL even if the egress IPv4 matches the expected value, and even when the measured path verdict is `relayed`, `undetermined` or `unknown`

#### Scenario: A non-PASS case carries the evidence its captures produced

- **GIVEN** one request fails or is classified unmeasured while both captures were started
- **WHEN** the case record is written
- **THEN** it carries the packet counts, the expected source address and the observed other addresses of each capture side separately
- **AND** a side whose capture returned no summary is recorded as missing, while a completed side keeps its counts

## ADDED Requirements

### Requirement: Startup advisory for a run that cannot measure everything

The runner SHALL state whether its ACME mode makes delivered subscriptions untrusted to ordinary clients, printed before the first host contact, and, as soon as the path is measured and before any installing phase, what the UDP path to each target permits. Both statements SHALL lead `summary.txt` before the phase breakdown and SHALL be recorded in `result.json`. A production run with direct paths SHALL print one neutral line and no warning block.

#### Scenario: A staging run announces untrusted links before any host contact

- **WHEN** the operator starts a run with `ACME_MODE=staging`
- **THEN** the first lines of the run state that links from this run will not be accepted by ordinary clients
- **AND** that statement is printed before the first SSH connection to either target

#### Scenario: The path statement follows the measurement

- **WHEN** the UDP path has been measured in preflight
- **THEN** its verdict is printed for each existing target before the install phase begins
- **AND** a target that does not exist in the selected topology is not named

#### Scenario: A production run with direct paths prints no warning block

- **WHEN** the run's ACME mode is `production` and every target's UDP path measured direct
- **THEN** the run prints one neutral condition line and no warning block

#### Scenario: The advisory survives into the artifact

- **WHEN** the run finishes in any status
- **THEN** `summary.txt` carries both statements above its phase breakdown
- **AND** `result.json` records the measured path verdicts, or states that no measurement was made

### Requirement: Positive-control probe of the Hysteria2 UDP path

The runner SHALL measure, per existing target and per Hysteria2 port, whether datagrams sent from the Control Machine arrive, capturing that port over UDP and a TCP control in one window. It SHALL report `arrived/direct`, `arrived/relayed` with the observed address, `blocked`, or `unknown` with a reason. `blocked` SHALL require a completed UDP summary, zero datagrams from the target-reported control address, and at least one control packet from that address; anything else is `unknown`.

#### Scenario: Datagrams arrive from the control address

- **GIVEN** the target reports the Control Machine's SSH source address
- **WHEN** the UDP capture counts datagrams whose sources include that address
- **THEN** the verdict is `arrived/direct` and the number sent and received is recorded
- **AND** any other source address is recorded without changing the verdict

#### Scenario: Datagrams arrive only through another address

- **WHEN** the UDP capture counts datagrams and none of them came from the target-reported control address
- **THEN** the verdict is `arrived/relayed` and the observed source address is recorded with it

#### Scenario: The target reports no control address

- **WHEN** the target does not report the Control Machine's address for the SSH session
- **THEN** the verdict is `arrived/undetermined` and it is gated like `relayed`, never as direct

#### Scenario: Datagrams are absent while the control arrives

- **WHEN** the UDP capture completes with zero datagrams from the control address and the TCP capture counted at least one packet from that address
- **THEN** the verdict is `blocked`, and both counts are recorded

#### Scenario: The measurement itself cannot be trusted

- **WHEN** the capture produces no summary, the Control Machine cannot send, or the only control packet came from another address
- **THEN** the verdict is `unknown` with its reason and MUST NOT be reported as `blocked`
- **AND** the verdict never changes a case verdict by itself
