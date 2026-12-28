# Podman / Live parity inventory

Generated from `tests/cases/catalog.yaml`; do not edit by hand.

Live scenarios: 148 — container 118, partial 12, live-only 18.

| Live requirement group | Scenarios | Container | Partial | Live-only |
|---|---:|---:|---:|---:|
| Disposable Environment Gate | 2 | 2 | 0 | 0 |
| Complete Mutation-Target Baseline and Resource Ownership | 4 | 4 | 0 | 0 |
| Preflight SSH Trust and DNS Verification | 6 | 5 | 1 | 0 |
| Target Address, Domain, and SSH Identity Safety | 3 | 3 | 0 | 0 |
| Independent Optional Vision Domains | 8 | 8 | 0 | 0 |
| Pinned Version Fidelity | 3 | 3 | 0 | 0 |
| All-in-One Panel VPS Installation Verification | 5 | 5 | 0 | 0 |
| Effective Panel service policy on the Panel | 1 | 1 | 0 | 0 |
| Distributed Node VPS Deployment Verification | 5 | 5 | 0 | 0 |
| Public mTLS Control Plane Verification (Panel → Node) | 8 | 8 | 0 | 0 |
| TLS-aware Bounded Panel API Client | 1 | 1 | 0 | 0 |
| Panel API Cluster Structure Audit | 3 | 3 | 0 | 0 |
| Real Subscription Delivery and User-Agent Policy | 4 | 4 | 0 | 0 |
| UFW Firewall Isolation Verification | 4 | 3 | 1 | 0 |
| NGINX SNI Routing and REALITY Cover Verification | 4 | 4 | 0 | 0 |
| Data Plane E2E Traffic Through All VPN Endpoints | 17 | 12 | 3 | 2 |
| Negative Scenario and Fault Injection Tests | 8 | 4 | 4 | 0 |
| Global Certbot Deploy Hook Ownership | 4 | 4 | 0 | 0 |
| Signal-Safe and Verifiable Transaction Compensation | 3 | 3 | 0 | 0 |
| Teardown Policy Enforcement | 8 | 6 | 1 | 1 |
| Pair-Wide Run Locking | 2 | 2 | 0 | 0 |
| Shared Mutation Lock Across All Management Entry Points | 3 | 3 | 0 | 0 |
| Durable Run State for Partial CLI Modes | 2 | 2 | 0 | 0 |
| Redacted Diagnostic Artifact Collection | 3 | 3 | 0 | 0 |
| Result Status Semantics | 3 | 3 | 0 | 0 |
| Local Operator Credential Bootstrap and Cleanup | 2 | 0 | 2 | 0 |
| Per-Case Data-Plane Packet Evidence | 4 | 3 | 0 | 1 |
| Local interactive operator entrypoint | 2 | 2 | 0 | 0 |
| Out-of-band SSH host identity verification | 2 | 2 | 0 | 0 |
| Temporary SSH access with remote expiry | 2 | 2 | 0 | 0 |
| Immediate credential revocation gates overall status | 2 | 2 | 0 | 0 |
| Local-only live VPS credential handling | 3 | 2 | 0 | 1 |
| Базовая пара проверяется дополнительно к полной матрице | 1 | 0 | 0 | 1 |
| Redaction writes never follow symlinks | 2 | 2 | 0 | 0 |
| Prerequisite and verification failures report their real status | 2 | 2 | 0 | 0 |
| Startup advisory for a run that cannot measure everything | 4 | 0 | 0 | 4 |
| Positive-control probe of the Hysteria2 UDP path | 5 | 0 | 0 | 5 |
| Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups | 3 | 0 | 0 | 3 |

## Scenario inventory

One row per live scenario: the catalog case that covers it, the environment
classification `tests/cases/scenarios.yaml` states, and the gate tier that
blocks on the case. A scenario missing from this table has no case, and
`python3 -m tools.podman_e2e.catalog check` refuses that before the table can
be published.

| Case | Environment | Gate | Live scenario | Requirement |
|---|---|---|---|---|
| ENV-01 | container | pre-push | Clean VPS passes baseline gate | Disposable Environment Gate |
| ENV-02 | container | pre-push | Contaminated VPS blocked before modification | Disposable Environment Gate |
| OWN-01 | container | pre-push | Existing Node system configuration is not overwritten | Complete Mutation-Target Baseline and Resource Ownership |
| OWN-02 | container | pre-push | Existing Node service or binary paths are not removed | Complete Mutation-Target Baseline and Resource Ownership |
| OWN-03 | container | pre-push | Existing firewall policy is preserved | Complete Mutation-Target Baseline and Resource Ownership |
| OWN-04 | container | pre-push | Failure restores every transaction-owned resource | Complete Mutation-Target Baseline and Resource Ownership |
| PRE-01 | container | pre-push | SSH host key not pre-pinned | Preflight SSH Trust and DNS Verification |
| PRE-02 | container | pre-push | DNS A-record points to wrong IP | Preflight SSH Trust and DNS Verification |
| PRE-03 | container | pre-push | Published AAAA is rejected when IPv6 testing is disabled | Preflight SSH Trust and DNS Verification |
| PRE-04 | partial | pre-push | Private or reserved IP rejected | Preflight SSH Trust and DNS Verification |
| PRE-05 | container | pre-push | IPv6 AAAA records verified when enabled | Preflight SSH Trust and DNS Verification |
| PRE-06 | container | pre-push | Published AAAA records cannot bypass IPv6 verification | Preflight SSH Trust and DNS Verification |
| ADDR-01 | container | pre-push | Panel and Node target addresses must differ | Target Address, Domain, and SSH Identity Safety |
| ADDR-02 | container | pre-push | Mandatory domains are pairwise unique | Target Address, Domain, and SSH Identity Safety |
| ADDR-03 | container | pre-push | Non-root SSH account is rejected in v1 | Target Address, Domain, and SSH Identity Safety |
| VIS-01 | container | pre-push | Panel-only Vision configuration | Independent Optional Vision Domains |
| VIS-02 | container | pre-push | Node-only Vision configuration | Independent Optional Vision Domains |
| VIS-03 | container | pre-push | Both Vision domains are configured | Independent Optional Vision Domains |
| VIS-04 | container | pre-push | Vision domains are unique | Independent Optional Vision Domains |
| VIS-05 | container | pre-push | Vision certificate failure aborts the relevant host installation | Independent Optional Vision Domains |
| VIS-06 | container | pre-push | Incomplete Vision compensation is reported, not hidden | Independent Optional Vision Domains |
| VIS-07 | container | pre-push | Vision disabled preserves the four-inbound topology | Independent Optional Vision Domains |
| VIS-08 | container | pre-push | Vision port gate applies only to the Vision-enabled host | Independent Optional Vision Domains |
| VER-01 | container | pre-push | Version mismatch detected post-installation | Pinned Version Fidelity |
| VER-02 | container | pre-push | Floating installer branch or installer digest mismatch rejected | Pinned Version Fidelity |
| VER-03 | container | pre-push | Server and client Xray versions are independently pinned | Pinned Version Fidelity |
| AIO-01 | container | pre-push | Panel service active and API ready | All-in-One Panel VPS Installation Verification |
| AIO-02 | container | pre-push | Installer TLS/SNI probe trusts only the per-run CA bundle | All-in-One Panel VPS Installation Verification |
| AIO-03 | container | pre-push | Credentials file has correct permissions and content | All-in-One Panel VPS Installation Verification |
| AIO-04 | container | pre-push | Panel services active and listeners correct | All-in-One Panel VPS Installation Verification |
| AIO-05 | container | pre-push | TLS certificate valid and shortUuid retrievable | All-in-One Panel VPS Installation Verification |
| AIO-06 | container | pre-push | Panel reports the effective service policy | Effective Panel service policy on the Panel |
| NODE-01 | container | pre-push | SECRET_KEY is absent from a complete process argv trace | Distributed Node VPS Deployment Verification |
| NODE-02 | container | pre-push | Long argv string is not truncated | Distributed Node VPS Deployment Verification |
| NODE-03 | container | pre-push | Later argv elements are not abbreviated | Distributed Node VPS Deployment Verification |
| NODE-04 | container | pre-push | Node registered and connected in Panel | Distributed Node VPS Deployment Verification |
| NODE-05 | container | pre-push | Node deployment details verified | Distributed Node VPS Deployment Verification |
| MTLS-01 | container | pre-push | Existing verifier succeeds with valid credentials | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-02 | container | pre-push | HTTP 200 is distinguished from HTTP 401 | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-03 | container | pre-push | Panel-to-Node authenticated connectivity is independently verified | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-04 | container | pre-push | Untrusted client certificate rejected by Node | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-05 | container | pre-push | Absent client certificate rejected by Node | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-06 | container | pre-push | Mismatched client certificate and private key is classified as local failure | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-07 | container | pre-push | Untrusted Node CA is classified as client-side server verification failure | Public mTLS Control Plane Verification (Panel → Node) |
| MTLS-08 | container | pre-push | Wrong SNI routing is measured without assuming a TLS alert | Public mTLS Control Plane Verification (Panel → Node) |
| APIC-01 | container | pre-push | Panel API client uses scoped trust and configured timeout | TLS-aware Bounded Panel API Client |
| CLUS-01 | container | pre-push | Hosts present with correct node and inbound associations | Panel API Cluster Structure Audit |
| CLUS-02 | container | pre-push | Internal Squad contains all provisioned inbound UUIDs | Panel API Cluster Structure Audit |
| CLUS-03 | container | pre-push | Two nodes and two config profiles with correct structure | Panel API Cluster Structure Audit |
| SUB-01 | container | pre-push | Subscription rejected with absent User-Agent | Real Subscription Delivery and User-Agent Policy |
| SUB-02 | container | pre-push | Proxy-capable outbounds in Xray JSON | Real Subscription Delivery and User-Agent Policy |
| SUB-03 | container | pre-push | Xray JSON subscription headers and content verified | Real Subscription Delivery and User-Agent Policy |
| SUB-04 | container | pre-push | Mihomo YAML subscription verified | Real Subscription Delivery and User-Agent Policy |
| FW-01 | container | pre-push | Node allows Panel and blocks Control Machine | UFW Firewall Isolation Verification |
| FW-02 | container | pre-push | Negative probe is not misclassified | UFW Firewall Isolation Verification |
| FW-03 | partial | pre-push | Panel local and external access are distinguished | UFW Firewall Isolation Verification |
| FW-04 | container | pre-push | IPv6 firewall isolation checked when enabled | UFW Firewall Isolation Verification |
| NGX-01 | container | pre-push | Panel HTTPS accessible with correct SNI | NGINX SNI Routing and REALITY Cover Verification |
| NGX-02 | container | pre-push | REALITY cover does not leak GoWave API content | NGINX SNI Routing and REALITY Cover Verification |
| NGX-03 | container | pre-push | REALITY fallback and cover-reality assets present | NGINX SNI Routing and REALITY Cover Verification |
| NGX-04 | container | pre-push | Optional Vision SNI routing and cover fallback | NGINX SNI Routing and REALITY Cover Verification |
| DP-01 | container | pre-push | All active logical endpoints are exercised by both clients | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-02 | container | pre-push | Tunnel setup tolerates one cold resolver stall | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-03 | container | pre-push | Clients are the cores deployed by Panel and Node | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-04 | container | pre-push | Xray runtime request traverses the selected Panel endpoint | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-05 | container | pre-push | Mihomo runtime configuration is isolated on Control Machine | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-06 | container | pre-push | Mihomo runtime request traverses the selected Panel endpoint | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-07 | container | pre-push | Xray runtime request traverses the selected Node endpoint | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-08 | container | pre-push | Mihomo runtime request traverses the selected Node endpoint | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-09 | partial | pre-push | Staging and public CA chains are both trusted without bypass | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-10 | partial | pre-push | Xray TLS outbounds carry explicit Staging trust anchors | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-11 | partial | pre-push | Staging CA material is pinned and reproducible | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-12 | container | pre-push | Production mode does not add Staging roots to trust | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-13 | container | pre-push | Ingress evidence is ambiguous | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-14 | container | pre-push | Data Plane is explicitly disabled | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-15 | container | pre-push | One or more mandatory runtime cases fail | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-16 | live-only | pre-push | A UDP case on a path that is not ours is unmeasured | Data Plane E2E Traffic Through All VPN Endpoints |
| DP-17 | live-only | pre-push | An unmeasured traffic phase is re-measurable | Data Plane E2E Traffic Through All VPN Endpoints |
| NEG-01-15 | partial | pre-push | Matrix of fifteen fault scenarios verified (NEG-01..NEG-15) | Negative Scenario and Fault Injection Tests |
| NEG-14 | container | pre-push | A registered Node name claimed for another address is rejected without mutation (NEG-14) | Negative Scenario and Fault Injection Tests |
| NEG-13 | container | pre-push | Partial SSH deployment leaves no false COMMITTED journal state (NEG-13) | Negative Scenario and Fault Injection Tests |
| NEG-01-10 | partial | pre-push | Preflight, lifecycle, and protocol scenarios verified (NEG-01..NEG-10) | Negative Scenario and Fault Injection Tests |
| NEG-11-12 | container | pre-push | Backup and restore negative scenarios verified (NEG-11, NEG-12) | Negative Scenario and Fault Injection Tests |
| NEG-15 | container | pre-push | Forged or expired Panel JWT is rejected (NEG-15) | Negative Scenario and Fault Injection Tests |
| NEG-ALL-PASS | partial | pre-push | Negative suite PASS requires all fifteen scenarios to pass | Negative Scenario and Fault Injection Tests |
| NEG-NOT-SKIPPED | partial | pre-push | Negative suite cannot be silently skipped for a passing run | Negative Scenario and Fault Injection Tests |
| HOOK-01 | container | pre-push | Pre-existing global deploy hook blocks installation safely | Global Certbot Deploy Hook Ownership |
| HOOK-02 | container | pre-push | Transaction-created hook is cleaned up only while still owned | Global Certbot Deploy Hook Ownership |
| HOOK-03 | container | pre-push | Uncatchable Node termination is recovered before the next mutation | Global Certbot Deploy Hook Ownership |
| HOOK-04 | container | pre-push | PRESERVE reports package-manager residuals without claiming OS baseline restoration | Global Certbot Deploy Hook Ownership |
| TXN-01 | container | pre-push | Node deployment is interrupted by a signal | Signal-Safe and Verifiable Transaction Compensation |
| TXN-02 | container | pre-push | Remote rollback cannot claim success after a failed cleanup step | Signal-Safe and Verifiable Transaction Compensation |
| TXN-03 | container | pre-push | Node and Panel API rollback results are both required | Signal-Safe and Verifiable Transaction Compensation |
| TD-01 | container | pre-push | Destroy policy rejected before the run starts | Teardown Policy Enforcement |
| TD-02 | container | pre-push | Preserve policy after success or failure | Teardown Policy Enforcement |
| TD-03 | container | pre-push | Snapshot restore hook configuration and protocol are validated | Teardown Policy Enforcement |
| TD-04 | container | pre-push | Restore hook receives a versioned request and returns both restored resources | Teardown Policy Enforcement |
| TD-05 | partial | pre-push | Snapshot restore reacquires the remote lock pair before baseline verification | Teardown Policy Enforcement |
| TD-06 | live-only | pre-push | Single-host snapshot reboot does not self-deadlock lock reacquisition | Teardown Policy Enforcement |
| TD-07 | container | pre-push | Snapshot restore hook success requires baseline verification | Teardown Policy Enforcement |
| TD-08 | container | pre-push | Snapshot restore hook does not restore both hosts | Teardown Policy Enforcement |
| LOCK-01 | container | pre-push | A second Control Machine cannot acquire an occupied VPS | Pair-Wide Run Locking |
| LOCK-02 | container | pre-push | Loss of a remote lock-holder session fails closed | Pair-Wide Run Locking |
| MLOCK-01 | container | pre-push | Existing management command is blocked while the E2E run owns the host | Shared Mutation Lock Across All Management Entry Points |
| MLOCK-02 | container | pre-push | Runner-owned nested command does not release exclusivity | Shared Mutation Lock Across All Management Entry Points |
| MLOCK-03 | container | pre-push | Unsafe remote lock path is rejected | Shared Mutation Lock Across All Management Entry Points |
| STATE-01 | container | pre-push | Run ID cannot escape the artifact root | Durable Run State for Partial CLI Modes |
| STATE-02 | container | pre-push | Partial mode cannot resume a different run or repeat completed installation | Durable Run State for Partial CLI Modes |
| RED-01 | container | pre-push | Redacted copy of credentials file | Redacted Diagnostic Artifact Collection |
| RED-02 | container | pre-push | Diagnostic files contain required safe fields | Redacted Diagnostic Artifact Collection |
| RED-03 | container | pre-push | Collector failure cannot publish request data | Redacted Diagnostic Artifact Collection |
| RES-01 | container | pre-push | PASS requires all active Data Plane runtime cases | Result Status Semantics |
| RES-02 | container | pre-push | Vision-enabled PASS requires all active runtime cases | Result Status Semantics |
| RES-03 | container | pre-push | result.json schema fields present | Result Status Semantics |
| BOOT-01 | partial | pre-push | Host identity is verified before password authentication | Local Operator Credential Bootstrap and Cleanup |
| BOOT-02 | partial | pre-push | Temporary access is bounded and revoked | Local Operator Credential Bootstrap and Cleanup |
| PKT-01 | container | pre-push | Selected VPS receives the proxy request | Per-Case Data-Plane Packet Evidence |
| PKT-02 | container | pre-push | Packet evidence is unavailable or ambiguous | Per-Case Data-Plane Packet Evidence |
| PKT-03 | container | pre-push | Traffic reaches the wrong VPS | Per-Case Data-Plane Packet Evidence |
| PKT-04 | live-only | pre-push | A non-PASS case carries the evidence its captures produced | Per-Case Data-Plane Packet Evidence |
| OP-01 | container | pre-push | Five-domain input is validated before network access | Local interactive operator entrypoint |
| OP-02 | container | pre-push | Password is hidden and not persisted | Local interactive operator entrypoint |
| SSHID-01 | container | pre-push | Host key is confirmed | Out-of-band SSH host identity verification |
| SSHID-02 | container | pre-push | Host key is not confirmed | Out-of-band SSH host identity verification |
| TSSH-01 | container | pre-push | Temporary key is installed | Temporary SSH access with remote expiry |
| TSSH-02 | container | pre-push | Bootstrap fails after expiry is armed | Temporary SSH access with remote expiry |
| REV-01 | container | pre-push | Immediate revocation succeeds | Immediate credential revocation gates overall status |
| REV-02 | container | pre-push | Immediate revocation cannot be verified | Immediate credential revocation gates overall status |
| LOCAL-01 | container | pre-push | GitHub CI runs without target credentials | Local-only live VPS credential handling |
| LOCAL-02 | live-only | pre-push | Local operator starts a live run | Local-only live VPS credential handling |
| LOCAL-03 | container | pre-push | Controller access lifecycle is exercised against real sshd | Local-only live VPS credential handling |
| REDWRITE-01 | container | pre-push | A planted symlink is not followed | Redaction writes never follow symlinks |
| REDWRITE-02 | container | pre-push | Captured output is written atomically | Redaction writes never follow symlinks |
| LIVESTATUS-01 | container | pre-push | A missing prerequisite is INCOMPLETE | Prerequisite and verification failures report their real status |
| LIVESTATUS-02 | container | pre-push | A signature failure is not swallowed | Prerequisite and verification failures report their real status |
| ADV-01 | live-only | pre-push | A staging run announces untrusted links before any host contact | Startup advisory for a run that cannot measure everything |
| ADV-02 | live-only | pre-push | The path statement follows the measurement | Startup advisory for a run that cannot measure everything |
| ADV-03 | live-only | pre-push | A production run with direct paths prints no warning block | Startup advisory for a run that cannot measure everything |
| ADV-04 | live-only | pre-push | The advisory survives into the artifact | Startup advisory for a run that cannot measure everything |
| PROBE-01 | live-only | pre-push | Datagrams arrive from the control address | Positive-control probe of the Hysteria2 UDP path |
| PROBE-02 | live-only | pre-push | Datagrams arrive only through another address | Positive-control probe of the Hysteria2 UDP path |
| PROBE-03 | live-only | pre-push | The target reports no control address | Positive-control probe of the Hysteria2 UDP path |
| PROBE-04 | live-only | pre-push | Datagrams are absent while the control arrives | Positive-control probe of the Hysteria2 UDP path |
| PROBE-05 | live-only | pre-push | The measurement itself cannot be trusted | Positive-control probe of the Hysteria2 UDP path |
| CAS-01 | live-only | pre-push | Real clients prove Cascade, Mihomo HY2 UDP/443, bypass, and fail-closed outage on live VPS | Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups |
| CAS-02 | live-only | pre-push | Live quota combines direct and Cascade usage for one identity | Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups |
| CAS-03 | live-only | pre-push | Cascade live run restores or tears down managed state cleanly | Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups |
| BASE-01 | live-only | pre-push | Умолчания новой установки | Базовая пара проверяется дополнительно к полной матрице |

## Partial splits

- **PRE-04** — Container proves the private/reserved rule against Podman addresses with an explicitly scoped, fail-closed exemption; the live run is authoritative for real public addresses.
- **FW-03** — Container proves isolation between distinct source addresses; provider-level external reachability is live-only.
- **DP-09** — Container proves explicit verify anchors and no global trust change; public Let's Encrypt issuance is live-only.
- **DP-10** — Container proves the injected verify anchor is required; real Staging material is live-only.
- **DP-11** — Container proves fixture CA pinning by digest; real Staging CA distribution is live-only.
- **NEG-01-15** — Container witnesses the matrix one case per row, each at its own boundary; 'all 15 scenarios terminate at their designated boundaries' is a property of the suite's case list rather than a verdict one run can produce, and `catalog gaps` with the divergence table is what audits it.
- **NEG-01-10** — Container witnesses the ten rows one case per sentence, including the timeout bounds `MN-OUTAGE` records as offline and control-plane seconds; the conjunction over the ten is a suite property, not a verdict a single case can read.
- **NEG-ALL-PASS** — Container proves the aggregate refuses a run that recorded any non-PASS among its declared cases; the live `negative_tests` field, the `NOT_RUN` and `PARTIAL` states and a skip verdict of INCOMPLETE do not exist in this contour, whose aggregate turns a skipped declared case into FAIL.
- **NEG-NOT-SKIPPED** — Container proves a run cannot report PASS while a declared case is SKIP; the negative phase the sentence names, and its INCOMPLETE verdict, are live-only because this suite has no switch that disables a phase and aggregates a skip to FAIL.
- **TD-05** — Container proves lock ordering and hook protocol; provider snapshots are live-only.
- **BOOT-01** — Container proves host identity precedes the password; the live controller's public-target path is live-only.
- **BOOT-02** — Container proves bounded key lifetime and revocation; live account behaviour is live-only.

## Live-only exclusions

- **DP-16** — Needs a real UDP path that is blocked, relayed or unattributable; a container cannot make the operator network present one.
- **DP-17** — Needs a live traffic phase recorded INCOMPLETE and a second run against the same run id, commit and configuration fingerprint.
- **TD-06** — Requires a provider snapshot and a real reboot; a container cannot reproduce the host lifecycle.
- **PKT-04** — Needs one capture side to fail while the other completes on a real VPS pair; the container contour runs no tcpdump against live targets.
- **LOCAL-02** — Starts the interactive operator against real disposable VPS instances; live infrastructure only.
- **ADV-01** — Reads the startup output of a real run whose ACME mode is staging; the container contour issues no live certificates.
- **ADV-02** — The statement follows a UDP measurement that only a live target can answer.
- **ADV-03** — Needs a production-ACME live run whose measured path is direct; the container contour has neither.
- **ADV-04** — Reads summary.txt and result.json of a real run, whose path verdict only a live measurement produces.
- **PROBE-01** — Requires the operator network path and a live UDP listener; a container cannot reproduce either.
- **PROBE-02** — Requires an in-network relay that rewrites the source address, which only the operator network provides.
- **PROBE-03** — Requires a real SSH session whose source address the target cannot report.
- **PROBE-04** — Requires a real path that drops UDP/443 while carrying TCP; a container cannot reproduce the provider drop.
- **PROBE-05** — Requires a real capture that fails or a send that cannot leave, against a live target.
- **CAS-01** — Requires two or three real VPS hosts with public IPs, live TLS/REALITY/HY2 edges, real TCP/UDP network paths, and Panel-to-Node Cascade provisioning.
- **CAS-02** — Requires live Panel quota accounting across real Xray and Mihomo clients transmitting traffic through direct and Cascade paths on VPS hosts.
- **CAS-03** — Verifies live Panel profile, squad, Host, and state.json rollback/teardown against real VPS hosts after a Cascade run.
- **BASE-01** — Verifies fresh two-node Live VPS defaults through real HTTPS subscriptions and both pinned clients; the Podman contour does not issue real ACME-certified live subscriptions.

## Podman-first cases awaiting live promotion

- **AIO-INSTALL** — promotion target: All-in-One Panel VPS Installation Verification
- **DIST-RUNTIME** — promotion target: Trustworthy result and diagnostics
- **DIST-RUNTIME-REFUSED** — promotion target: Trustworthy result and diagnostics
- **AIO-INSTALL-WIZARD** — promotion target: Independent All-in-One acceptance topology
- **DIST-BOOTSTRAP** — promotion target: Trustworthy result and diagnostics
- **PO-UNREACHABLE** — promotion target: Independent Panel-only acceptance topology
- **AIO-UNREACHABLE** — promotion target: Independent All-in-One acceptance topology
- **MN-NODE-NAME** — promotion target: Distributed Node VPS Deployment Verification
- **MN-INSTALL** — promotion target: Distributed Node VPS Deployment Verification
- **AIO-PACKAGES** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-AUTH** — promotion target: All-in-One Panel VPS Installation Verification
- **PANEL-ACCESS-LIFECYCLE** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-SERVICE-ACCESS** — promotion target: All-in-One Panel VPS Installation Verification
- **PANEL-LOGIN-GUIDE** — promotion target: All-in-One Panel VPS Installation Verification
- **PANEL-LOGIN-GUIDE-NEG** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-CLIENT** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-SERVED** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-COMPAT** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-B64** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-UA-ABSENT** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-UA-BLANK** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-EDGE** — promotion target: Real Subscription Delivery and User-Agent Policy
- **SUB-EDGE-BAD** — promotion target: Real Subscription Delivery and User-Agent Policy
- **NGX-HYGIENE** — promotion target: All-in-One Panel VPS Installation Verification
- **NGX-SCANNER** — promotion target: All-in-One Panel VPS Installation Verification
- **MN-LOG-SAFE** — promotion target: All-in-One Panel VPS Installation Verification
- **NGX-LOG-SAFE** — promotion target: All-in-One Panel VPS Installation Verification
- **PRE-INPUTS** — promotion target: All-in-One Panel VPS Installation Verification
- **PRE-INPUTS-BAD** — promotion target: All-in-One Panel VPS Installation Verification
- **SUB-JSON-SHAPES** — promotion target: Real Subscription Delivery and User-Agent Policy
- **AIO-REVOKE** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-RESTART** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-IDEMPOTENT** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-NEG-DEST** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-NEG-PORT** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-NEG-ACME** — promotion target: Independent All-in-One acceptance topology
- **AIO-NEG-DEP** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-NEG-PIN** — promotion target: Pinned Version Fidelity
- **AIO-PRESTART-WINDOW** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-CHANNEL-NOOP** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-CHANNEL-ROLLBACK** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **AIO-INTERRUPT** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **AIO-CHANNEL-DEV** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-DOMAIN-CHANGE** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-DOMAIN-CHANGE-NEG** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **AIO-FAULT-DISK** — promotion target: Lifecycle recovery acceptance
- **AIO-FAULT-PANEL** — promotion target: All-in-One Panel VPS Installation Verification
- **AIO-FAULT-XRAY** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-FAULT-LATENCY** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **NGX-05** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **TLS-01** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **COVER-01** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **ACME-01** — promotion target: Global Certbot Deploy Hook Ownership
- **ACME-02** — promotion target: Global Certbot Deploy Hook Ownership
- **DNS-01** — promotion target: Preflight SSH Trust and DNS Verification
- **NGX-COVER-DERIVE** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **NGX-COVER-SITE** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **NGX-COVER-ROUTE** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **MN-NODE-EDGE** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **NGX-COVER-UNRESOLVED** — promotion target: NGINX SNI Routing and REALITY Cover Verification
- **NGX-NODE-ACME80** — promotion target: Distributed Node VPS Deployment Verification
- **TLS-VERIFY-ANCHORS** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-BACKUP** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **MN-BACKUP-VOL** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **MN-BACKUP-BAD** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **MN-RESTORE** — promotion target: Signal-Safe and Verifiable Transaction Compensation
- **MN-LOCK** — promotion target: Pair-Wide Run Locking
- **MN-LOCK-LOSS** — promotion target: Pair-Wide Run Locking
- **MN-LOCK-PATH** — promotion target: Shared Mutation Lock Across All Management Entry Points
- **MN-LOCK-CLI** — promotion target: Shared Mutation Lock Across All Management Entry Points
- **MN-LOCK-NESTED** — promotion target: Shared Mutation Lock Across All Management Entry Points
- **RUNID-01** — promotion target: Durable Run State for Partial CLI Modes
- **RESUME-01** — promotion target: Durable Run State for Partial CLI Modes
- **PODNET-PANEL-ADDR** — promotion target: Distributed Node VPS Deployment Verification
- **NODE-06** — promotion target: Distributed Node VPS Deployment Verification
- **ACME-REJECT-ARB** — promotion target: Global Certbot Deploy Hook Ownership
- **GATE-BUDGET** — promotion target: Result Status Semantics
- **GATE-STATUS** — promotion target: Result Status Semantics
- **GATE-TEARDOWN** — promotion target: Teardown Policy Enforcement
- **GATE-COVERAGE** — promotion target: Result Status Semantics
- **GATE-PREPUSH** — promotion target: Result Status Semantics
- **GATE-DIVERGENCE** — promotion target: Result Status Semantics
- **MN-REVOKE** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-OUTAGE** — promotion target: Negative Scenario and Fault Injection Tests
- **MN-RESTART** — promotion target: Negative Scenario and Fault Injection Tests
- **MN-SSHKEY** — promotion target: Preflight SSH Trust and DNS Verification
- **MN-SSH-DOWN** — promotion target: Negative Scenario and Fault Injection Tests
- **MN-VISION** — promotion target: Independent Optional Vision Domains
- **VIS-CONFIG** — promotion target: Independent Optional Vision Domains
- **VIS-GATE** — promotion target: Independent Optional Vision Domains
- **MN-ARGV-OBSERVER** — promotion target: Distributed Node VPS Deployment Verification
- **AIO-AUTH-NEG** — promotion target: Negative Scenario and Fault Injection Tests
- **MN-DUP-ADD** — promotion target: Negative Scenario and Fault Injection Tests
- **MN-ENV-CONTRACT** — promotion target: Distributed Node VPS Deployment Verification
- **PO-INSTALL** — promotion target: Independent Panel-only acceptance topology
- **PO-INSTALL-WIZARD** — promotion target: Independent Panel-only acceptance topology
- **PO-HOST** — promotion target: Independent Panel-only acceptance topology
- **PO-API** — promotion target: Independent Panel-only acceptance topology
- **PO-SQUAD** — promotion target: Independent Panel-only acceptance topology
- **PO-SQUAD-REFUSED** — promotion target: Independent Panel-only acceptance topology
- **PO-FIREWALL** — promotion target: Independent Panel-only acceptance topology
- **FW-05** — promotion target: Security and network isolation verification
- **FW-06** — promotion target: Security and network isolation verification
- **PRE-PROXY-CIDR** — promotion target: All-in-One Panel VPS Installation Verification
- **PRE-PROXY-CIDR-OVERRIDE** — promotion target: All-in-One Panel VPS Installation Verification
- **TLS-LINEAGE** — promotion target: All-in-One Panel VPS Installation Verification
- **TLS-LINEAGE-BAD** — promotion target: All-in-One Panel VPS Installation Verification
- **FAIL-STEP** — promotion target: All-in-One Panel VPS Installation Verification
- **PANEL-ASSET-VERIFICATION** — promotion target: All-in-One Panel VPS Installation Verification
- **PINNED-INSTALLER-HOSTS** — promotion target: All-in-One Panel VPS Installation Verification
- **CLEANUP-RUN-LABEL** — promotion target: All-in-One Panel VPS Installation Verification
- **CLEANUP-FOREIGN** — promotion target: All-in-One Panel VPS Installation Verification
- **NONROOT-REFUSAL** — promotion target: All-in-One Panel VPS Installation Verification
- **REACH-OPT-IN** — promotion target: All-in-One Panel VPS Installation Verification
- **REACH-PROVIDER** — promotion target: All-in-One Panel VPS Installation Verification
- **PROBE-CAPTURE** — promotion target: All-in-One Panel VPS Installation Verification
- **PROBE-DEGRADED** — promotion target: All-in-One Panel VPS Installation Verification
- **CLEANUP-GUARD** — promotion target: All-in-One Panel VPS Installation Verification
- **PANEL-ENV-ATOMIC** — promotion target: All-in-One Panel VPS Installation Verification
- **HOSTS-BLOCK-QUOTE** — promotion target: All-in-One Panel VPS Installation Verification
- **HOSTS-BLOCK-ROUNDTRIP** — promotion target: All-in-One Panel VPS Installation Verification
- **VERIFIED-ARTIFACT-FETCH** — promotion target: All-in-One Panel VPS Installation Verification
- **MN-PARTIAL-SUCCESS** — promotion target: Distributed Node VPS Deployment Verification
- **MN-ADD-NODE-REFUSED** — promotion target: Distributed Node VPS Deployment Verification
- **MN-WIZARD-FLOW** — promotion target: Distributed Node VPS Deployment Verification
- **MN-MIGRATE** — promotion target: Distributed Node VPS Deployment Verification
- **FW-08** — promotion target: Security and network isolation verification
- **FW-07** — promotion target: Security and network isolation verification
- **DOT-853** — promotion target: Security and network isolation verification
- **DOT-RESTORE** — promotion target: Security and network isolation verification
- **DOT-TRANSITION** — promotion target: Security and network isolation verification
- **MN-DOT-TRANSITION** — promotion target: Security and network isolation verification
- **NGX-PIN** — promotion target: Independent Multi-Node acceptance topology
- **MN-NODE-RESUME** — promotion target: Distributed Node VPS Deployment Verification
- **MN-RESUME-IDENTITY** — promotion target: Distributed Node VPS Deployment Verification
- **MN-COMPOSED-MIXED** — promotion target: Distributed Node VPS Deployment Verification
- **AIO-SERVER-ROUTING** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-SERVER-ROUTING-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-SERVER-ROUTING** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-SERVER-ROUTING-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-SERVER-DNS** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-SERVER-DNS-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-SERVER-DNS** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-SERVER-DNS-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-PAIR** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-PAIR-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-DIRECT** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-AUTO** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-SHARED** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-UPGRADE** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-FANOUT** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **PO-CASCADE-FANOUT-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-CASCADE-INITIAL** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-CASCADE-2SERVER** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-CASCADE-2SERVER-NEG** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-REALITY-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-REALITY-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-XHTTP-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-XHTTP-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-WS-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-WS-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-TROJAN-GRPC-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-TROJAN-GRPC-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-HYSTERIA2-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-HYSTERIA2-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-VISION-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-DP-VISION-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-MATRIX** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-REALITY-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-REALITY-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-XHTTP-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-XHTTP-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-WS-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-WS-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-TROJAN-GRPC-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-TROJAN-GRPC-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-HYSTERIA2-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-HYSTERIA2-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-VISION-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-panel-VISION-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-REALITY-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-REALITY-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-XHTTP-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-XHTTP-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-WS-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-WS-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-TROJAN-GRPC-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-TROJAN-GRPC-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-HYSTERIA2-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-HYSTERIA2-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-VISION-xray** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-DP-node-VISION-mihomo** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-MATRIX** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **MN-EGRESS** — promotion target: Data Plane E2E Traffic Through All VPN Endpoints
- **AIO-PKT-02** — promotion target: Per-Case Data-Plane Packet Evidence
- **MN-PKT-03** — promotion target: Per-Case Data-Plane Packet Evidence
