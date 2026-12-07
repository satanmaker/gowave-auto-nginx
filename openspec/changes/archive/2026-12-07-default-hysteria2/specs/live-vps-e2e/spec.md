# Spec Delta

## MODIFIED Requirements

### Requirement: Independent Optional Vision Domains
The runner SHALL accept `MASTER_VISION_DOMAIN` and `WORKER_VISION_DOMAIN` independently. It SHALL verify each configured Vision certificate, inbound, Host, route and fallback only on its owning VPS. A Vision failure SHALL fail that host's install. Without Vision, each fresh traffic node SHALL keep all five default inbounds, including Hysteria2 using its own primary certificate.

#### Scenario: Master-only Vision configuration
- **WHEN** only `MASTER_VISION_DOMAIN` is configured
- **THEN** only Master adds Vision, and the fresh pair has eleven endpoints.

#### Scenario: Worker-only Vision configuration
- **WHEN** only `WORKER_VISION_DOMAIN` is configured
- **THEN** only Worker adds Vision, and the fresh pair has eleven endpoints.

#### Scenario: Both Vision domains are configured
- **WHEN** both Vision domains resolve to their respective VPSs and installation completes
- **THEN** each VPS has a valid Vision certificate and six associated inbounds and Hosts, for twelve endpoints total. NGINX routes Vision to 8444; `xver: 1` fallback reaches the loopback cleartext PROXY-protocol vhost on 9444 and serves only cover content.

#### Scenario: Vision domains are unique
- **WHEN** the runner validates configured Vision domains
- **THEN** any duplicate across Vision and the four required Panel/Worker primary and REALITY names fails before SSH or mutation.

#### Scenario: Vision certificate failure aborts the relevant host installation
- **WHEN** Vision issuance, lineage, hostname or key verification fails on either host
- **THEN** that install fails and rolls back its profile/Host changes, transaction-created lineage, bootstrap name, route, fallback and hook changes without deleting pre-existing lineages or unrelated resources.

#### Scenario: Incomplete Vision compensation is reported, not hidden
- **WHEN** Worker or Panel compensation fails after Vision provisioning fails
- **THEN** both results are checked, the journal remains, and the run exits nonzero with incomplete rollback, not cleanup `PASS`.

#### Scenario: Vision disabled preserves the four-inbound topology
- **WHEN** Master and Worker are freshly installed without Vision domains
- **THEN** each node has four TCP inbounds plus Hysteria2 and five Hosts, no Vision certificate or route, and the mandatory traffic matrix contains twenty cases.

#### Scenario: Vision port gate applies only to the Vision-enabled host
- **WHEN** the baseline gate evaluates the pair with Vision configured on one host
- **THEN** only that host needs Vision ports 8444 and 9444 free; both fresh traffic roles require UDP/443 free.

### Requirement: Panel API Cluster Structure Audit
The runner SHALL verify the complete Panel API object graph against the real GoWave Panel using authenticated REST API calls. On a clean test environment it SHALL confirm node count, inbound count, profile correctness, exact Internal Squad membership and all Host fields without duplicates.

#### Scenario: Hosts present with correct node and inbound associations
- **WHEN** the runner reads Hosts on a newly installed clean pair
- **THEN** each node owns five Hosts plus its optional Vision Host, with the correct inbound UUID, public hostname and protocol fields. REALITY retains its configured fingerprint and TLS-over-TCP retains `firefox`; Hysteria2 uses the node's primary hostname, `securityLayer: "TLS"` and no TCP path.

#### Scenario: Internal Squad contains all provisioned inbound UUIDs
- **WHEN** the runner reads `Default MVP Squad` for a new pair
- **THEN** it contains exactly the union of each node's five default inbound UUIDs plus each enabled Vision inbound UUID, without duplicates.

#### Scenario: Two nodes and two config profiles with correct structure
- **WHEN** the runner reads nodes and profiles on a newly installed clean pair
- **THEN** `local-node` at `127.0.0.1:3002` and `worker-1` at `WORKER_IP:3002` have unique UUIDs, distinct profiles with valid computed JSON and five or six inbounds each. Worker client addressing remains `WORKER_DOMAIN` rather than its management tuple.

### Requirement: Real Subscription Delivery and User-Agent Policy
The runner SHALL retrieve the default user's short UUID from the real Panel and fetch its Xray JSON and Mihomo YAML from public HTTPS. The runner SHALL validate both with real clients and check actual User-Agent response codes, not mocked responses.

#### Scenario: Subscription rejected with absent User-Agent
- **WHEN** the runner requests `/api/sub/{shortUuid}/v2ray-json` without a User-Agent
- **THEN** it records the actual upstream response and fails if it violates the installed version's policy, including when a required 403 is absent.

#### Scenario: Proxy-capable outbounds in Xray JSON
- **WHEN** the runner classifies a fresh pair's served Xray JSON
- **THEN** ten, eleven or twelve proxy outbounds match the node and transport inventory, excluding direct, block and routing-only entries. REALITY keeps its configured fingerprint and TLS-over-TCP keeps `firefox`; Hysteria2 is identified as a QUIC/TLS outbound.

#### Scenario: Xray JSON subscription headers and content verified
- **WHEN** the runner validates the Xray response
- **THEN** it is HTTP 200 with correct Content-Type, `Cache-Control: no-store` and mandatory headers. Address and SNI match Host readback, no server-side private secrets appear, and real `xray run -test` accepts it.

#### Scenario: Mihomo YAML subscription verified
- **WHEN** the runner validates the Mihomo response
- **THEN** it is HTTP 200 with correct Content-Type and ten, eleven or twelve distinct proxies, with correct transport parameters, the configured REALITY fingerprint, `firefox` for TLS-over-TCP and `GEOIP,private,DIRECT,no-resolve`. Real `mihomo -t` accepts it.

### Requirement: Data Plane E2E Traffic Through All VPN Endpoints
The runner SHALL exercise each provisioned endpoint independently using the real pinned Xray and Mihomo clients and actual subscriptions. It SHALL verify client egress and target ingress, including UDP/443 for Hysteria2. A fresh pair has twenty, twenty-two or twenty-four mandatory cases according to the independently enabled Vision inbounds. Syntax checks do not count.

#### Scenario: All active logical endpoints are exercised by both clients
- **WHEN** the runner executes the traffic phase
- **THEN** Xray and Mihomo independently test the expected endpoint inventory including Hysteria2 and use the configured REALITY fingerprint for REALITY. Every case must pass for overall `PASS`.

#### Scenario: Tunnel setup tolerates one cold resolver stall
- **WHEN** a client resolves a target without a cached answer
- **THEN** its curl connect budget is at least half of `TRAFFIC_TIMEOUT` and never below ten seconds.

#### Scenario: Clients are the cores deployed by Panel and Node
- **WHEN** the traffic phase runs
- **THEN** it exercises exactly the pinned `XRAY_CLIENT_VERSION` and `MIHOMO_CLIENT_VERSION`, without substitute binaries.

#### Scenario: Xray runtime request traverses the selected Master endpoint
- **WHEN** real Xray sends an HTTPS request through the selected Master subscription outbound via local SOCKS5
- **THEN** it succeeds, matches expected egress or its documented direct-egress baseline, and increases attributable Master ingress during the request window.

#### Scenario: Mihomo runtime configuration is isolated on Control Machine
- **WHEN** the runner prepares its Mihomo config
- **THEN** it retains proxy definitions and routing rules, assigns collision-free loopback-only listeners, checks `allow-lan: false` and refuses non-loopback control binding.

#### Scenario: Mihomo runtime request traverses the selected Master endpoint
- **WHEN** real Mihomo sends the request through the selected Master subscription proxy
- **THEN** it succeeds with verified egress and attributable Master ingress.

#### Scenario: Xray runtime request traverses the selected Worker endpoint
- **WHEN** real Xray sends the request through the selected Worker subscription outbound
- **THEN** it succeeds with expected Worker egress or its documented direct-egress baseline, attributable Worker ingress and no corresponding Master ingress.

#### Scenario: Mihomo runtime request traverses the selected Worker endpoint
- **WHEN** real Mihomo sends the request through the selected Worker subscription proxy
- **THEN** it succeeds with verified egress, attributable Worker ingress and no corresponding Master ingress.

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
- **THEN** that case is `INCOMPLETE`, not `PASS`.

#### Scenario: Data Plane is explicitly disabled
- **WHEN** traffic verification or mandatory Mihomo testing is disabled
- **THEN** skipped cases are recorded as `SKIP` and overall status cannot be `PASS`; with remaining phases passing it is `INCOMPLETE`.

#### Scenario: One or more mandatory runtime cases fail
- **WHEN** any mandatory Xray or Mihomo runtime case fails
- **THEN** the corresponding case and overall status are `FAIL`.

### Requirement: Result Status Semantics
The runner SHALL use only `PASS`, `FAIL`, `SKIP`, `NOT_RUN`, `PARTIAL`, `INCOMPLETE` and `TEARDOWN_FAILED`. `PASS` requires every mandatory phase, all inventory-derived runtime cases, verified temporary SSH-key cleanup and the declared teardown. `SKIP` and `NOT_RUN` are non-passing. CI artifacts SHALL omit raw short UUIDs.

#### Scenario: PASS requires all active Data Plane runtime cases
- **WHEN** a fresh pair without Vision has failing runtime cases but other phases pass
- **THEN** overall status is `FAIL`, and `result.json` identifies the individual failures among twenty required cases.

#### Scenario: Vision-enabled PASS requires all active runtime cases
- **WHEN** one or both Vision domains are configured and any active runtime case fails
- **THEN** overall status is `FAIL`; both `result.json` and JUnit XML identify the failed cases individually.

#### Scenario: result.json schema fields present
- **WHEN** a completed test run writes `result.json`
- **THEN** it contains `test_run_id`, `repository_commit`, `started_at`, `finished_at`, `control_machine`, `master`, `worker`, `trust`, `results`, `traffic` and `overall`. Preserve platform, software version, installed-artifact and Node installer provenance, egress, trust and mandatory phase evidence. Traffic records every provisioned protocol, including Hysteria2, by node and Xray/Mihomo result. No secret, raw short UUID, subscription body or private key is included.
