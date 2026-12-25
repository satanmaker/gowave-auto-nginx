# vps-security Specification

## Purpose

Enforces non-destructive host security hardening, firewall controls, automated security updates without auto-reboot, DNS-over-TLS hardening (`best-effort` by default, strict under an explicit required mode), and conditional kernel optimizations.

## Requirements

### Requirement: Security report aggregation uses the onboarding capture when live SSH is unavailable
During Remote node onboarding the Panel server SHALL capture the node's `security-report.json` while its temporary SSH key is still authorized and keep a root-only copy in the state directory. Aggregation SHALL prefer a live SSH readback, fall back to that captured copy when SSH fails, and keep freshness, schema and redaction checks and the named `fetch_failed` gap when neither source exists.

#### Scenario: Fresh volatile-key onboarding aggregates without permanent root SSH
- **WHEN** the Setup Wizard onboards a Remote node over a temporary key that is revoked before aggregation
- **THEN** the aggregate records that node as `ok` with its report and emits no fetch-failure warning.

#### Scenario: Captured report obeys the freshness rule
- **GIVEN** only a captured Node report older than the freshness budget exists and live SSH fails
- **WHEN** aggregation runs
- **THEN** the aggregate is refused naming the Node and its age, not published as fresh.

#### Scenario: A Node without either source remains a named gap
- **WHEN** neither live SSH readback nor a captured report exists for a Node
- **THEN** the entry stays `fetch_failed` with `NODE_READBACK_FAILED` and a warning names the Node.

### Requirement: Non-Destructive SSH Port and Socket Inspection
The security subsystem SHALL discover active SSH ports and socket bindings using `sshd -T` and `systemctl show ssh.socket -p Listen` without modifying existing `sshd_config` or truncating root authorized keys.

#### Scenario: SSH port detection and firewall safeguard
- **GIVEN** a host with SSH running on a custom port or managed via `ssh.socket`
- **WHEN** security configuration evaluates SSH settings
- **THEN** effective listening ports are extracted from both daemon configuration and socket units, and whitelisted in UFW before the firewall is activated.

### Requirement: Fail2ban Intrusion Prevention
The security subsystem SHALL install `python3-systemd`, configure `/etc/fail2ban/jail.d/90-gowave-auto-nginx.local` using `backend = systemd` matching `ssh.service` and `ssh@*.service` (`ssh.socket`), and verify active jail status via `fail2ban-client status`.

#### Scenario: Fail2ban jail activation and verification
- **GIVEN** a host with `fail2ban` and `python3-systemd` installed
- **WHEN** the security module is applied
- **THEN** the drop-in configuration is installed with `backend = systemd` and `journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session`, `fail2ban` is reloaded, and `fail2ban-client status` confirms the jails are active and monitoring both standalone services and socket-activated SSH sessions.

### Requirement: Strict DNS-over-TLS with Rollback
The security subsystem SHALL apply the same optional strict DoT control on Panel server and Remote node, with best-effort as the default and an explicit required mode. It SHALL verify effective resolver settings and queries, restore prior DNS state on failure, and report the control and recovery outcomes separately. Required-mode failure or unverified DNS recovery SHALL prevent successful deployment completion.

#### Scenario: Successful DoT deployment on Debian 12
- **GIVEN** a clean Debian 12 server lacking `systemd-resolved`
- **WHEN** DNS-over-TLS is selected
- **THEN** the package is installed, the managed drop-in and resolver integration are applied, the effective DoT policy (`opportunistic` for best-effort, `yes` for required) and uncached system and resolver queries are verified, and the result is reported as verified.

#### Scenario: Atomic rollback on DoT network failure
- **GIVEN** upstream port 853 is blocked and best-effort DoT is selected
- **WHEN** strict DoT verification fails
- **THEN** original DNS settings and service state are restored and resolution is verified; deployment can continue with a visible failed-control warning only when recovery is verified, never reporting DoT enabled.

#### Scenario: Edge Node applies the same strict DoT policy
- **GIVEN** a Remote node server being hardened
- **WHEN** selected DoT preparation runs
- **THEN** it uses the same verification and policy as the Panel server; compensation and standalone rollback remove only project-owned configuration and preserve unrelated resolver settings.

#### Scenario: Required DoT or failed recovery blocks success
- **WHEN** required DoT fails or restoration of working DNS cannot be verified in either mode
- **THEN** the server is not reported ready, control failure and recovery failure are distinguished, and the operator receives a recovery route.

#### Scenario: Existing prerequisites do not bypass selected DoT
- **GIVEN** all installation prerequisites are already present on any supported distribution
- **WHEN** selected DoT preparation runs
- **THEN** verification is still performed and its result is included in the security report.

### Requirement: UFW Firewall Port Lockdown
The security subsystem SHALL apply a role-specific deny-by-default inbound policy transactionally, preserve discovered SSH access, restrict Remote node control access to Panel server sources and isolate internal listeners on IPv4 and IPv6. It SHALL detect conflicting existing rules without silently deleting administrator policy and verify restoration on failure. Unverified enforcement or recovery SHALL block successful completion.

#### Scenario: Atomic UFW activation
- **GIVEN** a server with SSH access
- **WHEN** firewall policy is applied
- **THEN** a restorable baseline is captured before mutation, all discovered SSH ports are preserved before activation, public TCP 80/443 are allowed, effective incoming default is deny and outgoing default is allow, and external access to internal ports 3000, 3001, 7443, 8443, 8444, 9443, 9444 and 10001-10003 is denied for existing listeners. The configured Node API port (default 3002, including a non-default value) is explicitly denied externally on All-in-One, allowed only from configured Panel server sources on Remote node, and has no listener or managed allow exception on Panel-only; these role-specific rules apply across enabled IPv4 and IPv6 families.

#### Scenario: Node control port whitelisting
- **GIVEN** a Remote node with defined Panel server IPv4 and optional IPv6 control addresses
- **WHEN** firewall policy is applied
- **THEN** its configured Node API port is reachable only from those sources and loopback; other sources are denied across enabled families.

#### Scenario: Firewall persistence and dual-stack isolation across reboots
- **GIVEN** an All-in-One server whose Node binds wildcard port 3002
- **WHEN** UFW is reloaded or the server reboots
- **THEN** external IPv4 and IPv6 connections remain denied and local loopback connectivity is unaffected.

#### Scenario: Conditional UFW IPv6 handling when IPv6 is disabled in kernel
- **GIVEN** IPv6 is disabled or lacks a default route and no public IPv6 listeners are generated
- **WHEN** firewall policy is applied
- **THEN** the UFW family declaration follows the listener decision without claiming verified IPv6 protection for an untested family.

#### Scenario: Administrator allow conflicts with required isolation
- **GIVEN** existing single-port, port-range or general allow policy exposes an internal or source-restricted listener
- **WHEN** preflight evaluates effective ingress
- **THEN** it names the conflicting policy and refuses mutation until explicitly resolved, without resetting UFW or deleting unrelated rules.

#### Scenario: Snapshot or enforcement fails
- **WHEN** the baseline cannot be captured or a required firewall change fails
- **THEN** no mutation occurs without a baseline; after mutation the prior configuration and active state are restored and verified, with failed restoration reported separately and no success banner.

#### Scenario: Panel-only role
- **WHEN** a Panel-only server is configured
- **THEN** only discovered SSH and TCP 80/443 are publicly allowed by the managed policy; no local Node API exception is created and absent Node listeners are reported as not applicable.

### Requirement: Optional Swap Space Management

The security subsystem SHALL provide filesystem-aware swap allocation (1 GiB): `dd if=/dev/zero` on XFS, `btrfs filesystem mkswapfile` on Btrfs, and `fallocate` with a `dd` fallback on other filesystems, safely detecting existing swap and container virtualization limitations.

#### Scenario: Swap creation on low-memory VPS

- **GIVEN** a KVM VPS with <= 1GB RAM and no active swap
- **WHEN** swap configuration is evaluated
- **THEN** it verifies that unmanaged `/swapfile` does not exist (refusing to overwrite), creates a 1GB swap file using the filesystem-appropriate tool (Btrfs via `btrfs filesystem mkswapfile`, XFS via `dd`, others via `fallocate` with a `dd` fallback), sets mode 0600, activates via `swapon`, and persists to `/etc/fstab` atomically only after successful activation.

#### Scenario: Skip swap on containerized environments

- **GIVEN** an LXC or OpenVZ container where `swapon` is restricted
- **WHEN** swap configuration is evaluated
- **THEN** swap creation is skipped gracefully without raising a fatal error.

### Requirement: Automated Security Updates Without Auto-Reboot
The security subsystem SHALL apply and verify unattended security updates during normal Panel server and Remote node installation on supported Debian and Ubuntu releases. It SHALL ensure the required package, effective security origins, periodic execution and active persistent timers, with automatic reboot disabled. Existing administrator origins SHALL NOT be silently removed or reported as security-only.

#### Scenario: Distro-specific security updates configuration
- **GIVEN** a target server running Ubuntu or Debian
- **WHEN** automated updates are configured
- **THEN** the managed policy contains the correct distro security origin, effective automatic reboot is false, unattended-upgrades is installed and periodic policy and enabled active timers are verified.

#### Scenario: Existing wider update policy
- **GIVEN** administrator policy already permits non-security origins
- **WHEN** security updates are configured
- **THEN** existing origins are preserved and disclosed in the effective report; the installer does not claim that only security updates are enabled.

#### Scenario: Ineffective APT control
- **WHEN** required package, policy or timer verification fails
- **THEN** the server is not reported fully hardened, prior managed changes are restored where possible and the failure and recovery outcome remain visible.

### Requirement: Conditional Kernel BBR Congestion Control and MTU Probing
The security subsystem SHALL enable BBR congestion control and path MTU discovery (`net.ipv4.tcp_mtu_probing = 1`), persisting module loading via dedicated oneshot service `bbr-load.service` ordered before `systemd-sysctl` with graceful fallback on kernels lacking `tcp_bbr`.

#### Scenario: BBR and MTU probing activation when module is available
- **GIVEN** a Linux kernel supporting `tcp_bbr`
- **WHEN** kernel performance tuning is requested
- **THEN** `/etc/systemd/system/bbr-load.service` is deployed with `Before=systemd-sysctl.service` executing `modprobe tcp_bbr` and `sysctl -w net.ipv4.tcp_congestion_control=bbr` (with `-` non-fatal prefix), and `/etc/sysctl.d/99-gowave.conf` configures `net.core.default_qdisc = fq`, `net.ipv4.tcp_congestion_control = bbr`, and `net.ipv4.tcp_mtu_probing = 1`.

### Requirement: NGINX and Journald Log Rotation Policy
The security subsystem SHALL enforce log rotation policies via `/etc/logrotate.d/gowave-nginx` (daily, 7 days retention, compressed) and cap systemd journal size to 100MB to prevent disk exhaustion.

#### Scenario: Logrotate and journald configuration verification
- **GIVEN** an active GoWave installation producing access and system logs
- **WHEN** log retention policies are configured
- **THEN** `/etc/logrotate.d/gowave-nginx` is deployed with daily rotation and reload hooks, and `/etc/systemd/journald.conf.d/99-gowave.conf` caps journal storage at `SystemMaxUse=100M`.

### Requirement: Equivalent effective SSH protection on all roles
Panel server and Remote node SHALL apply the managed Fail2ban SSH jail using discovered standalone and socket-activated SSH ports, a systemd journal backend and verified active jail settings. Package or service presence alone SHALL NOT count as verified SSH protection. Existing SSH configuration and administrator keys SHALL remain unchanged.

#### Scenario: Node SSH jail is applied during normal install
- **WHEN** a Remote node is installed with a custom SSH port or socket-activated SSH
- **THEN** the effective jail monitors the corresponding journal events and discovered ports, and its active status and settings are verified as on the Panel server.

#### Scenario: Jail fails to activate
- **WHEN** the service is active but the required SSH jail or matching settings cannot be verified
- **THEN** the control is failed, not verified, and required baseline completion is blocked with a safe diagnostic.

### Requirement: Per-host effective security report
Each server SHALL produce an atomic machine-readable security report and a readable summary identifying role, control policy, evidence time, verified/failed/skipped/unsupported status, safe reason and recovery outcome using `panel`/`node` identifiers. Required firewall, SSH protection or security-update failures SHALL block readiness. Optional failure SHALL remain explicit; no credentials SHALL enter either report.

#### Scenario: Machine-readable security reports use panel and node schema
- **WHEN** a Remote node or Panel server writes `security-report.json` or aggregates `security-report-aggregate.json`
- **THEN** per-server reports use `role` in `{"aio", "panel-only", "node"}`, `panel_sources`, and `--node-security-readback`, while the aggregate uses `"panel"`/`"nodes"` keys, `decided_by: "panel"`, stdin request `{"nodes"}`, `--panel`/`--nodes` flags, and `NODE_READBACK_FAILED` on readback failure.

#### Scenario: Best-effort degradation is visible
- **WHEN** optional DoT fails with verified DNS recovery while other required controls pass
- **THEN** deployment reports the server ready with warnings, identifies DoT as failed and recovery as verified, and does not call the server fully hardened.

#### Scenario: Readback after rerun
- **GIVEN** a prior report says controls passed
- **WHEN** installation is resumed or rerun
- **THEN** effective state is verified again before a fresh report is issued; stale success is not treated as current evidence.

#### Scenario: Scope of DNS protection
- **WHEN** the report explains verified system-resolver DoT
- **THEN** it states that bypassing applications are not covered, DNSSEC is separate, and neither DoT nor the firewall is a guarantee of DPI invisibility or upstream DDoS protection.

### Requirement: Pinned NGINX package provenance and security level
The installer SHALL enforce one NGINX package policy for Panel-only, All-in-One and Remote node provisioning. The primary source SHALL be the official signed NGINX stable APT repository and its approved exact package revisions for upstream `1.30.8`. Trust SHALL be scoped to that repository, and package versions, provenance and Stream capability SHALL be verified before NGINX is used. The installer SHALL NOT select a floating latest version or downgrade a newer existing installation.

#### Scenario: Approved official package is available
- **WHEN** the signed official repository offers the approved revision for the target OS and architecture
- **THEN** provisioning selects that exact revision and a compatible Stream-capable package set, and verifies the actual installation before using NGINX.

#### Scenario: Official package is unavailable
- **WHEN** the required official revision is unavailable without a repository authentication error
- **THEN** provisioning may use a package from the signed distribution archive only if an explicitly approved revision covers all required applicable fixes, including CVE-2026-132779 where affected, and its installed revision and Stream capability are verified.

#### Scenario: The vendor repository is briefly unreachable
- **GIVEN** a Remote node that is already serving and is being re-applied
- **WHEN** a connection to the signed official repository drops during the index refresh, the package download or the install
- **THEN** that authenticated fetch is retried within a bounded budget before the repository is called unavailable, and exhausting the budget is still a refusal with the same diagnostic and no distribution fallback.

#### Scenario: Neither source can establish a verified install
- **WHEN** neither source qualifies, a repository authentication check fails, a downgrade would be required, or the installed package cannot be verified
- **THEN** provisioning fails with a safe diagnostic identifying the source and version check, does not activate the managed NGINX configuration, and does not stop or replace a pre-existing service merely to work around the refusal.

### Requirement: The state directory override applies to every report writer
A security-report writer and its readers SHALL resolve the report path from the same state directory, honouring `GOWAVE_STATE_DIR` with the documented default.

#### Scenario: An overridden state directory aggregates
- **GIVEN** `GOWAVE_STATE_DIR` set to a non-default directory
- **WHEN** the Panel server report is refreshed and then aggregated
- **THEN** the writer and the aggregate reader use the same directory and the aggregate is produced.

#### Scenario: The default still works
- **GIVEN** no override
- **WHEN** the report is written and aggregated
- **THEN** both use `/var/lib/gowave-auto-nginx`.

### Requirement: An unsupported report schema is classified incompatible

A security report whose schema is not supported SHALL be classified `INCOMPATIBLE` with that reason before any readiness reduction runs, and SHALL NOT be reported as ambiguous.

#### Scenario: A foreign schema is incompatible

- **GIVEN** a report carrying an unsupported schema version
- **WHEN** resume reconciliation inspects it
- **THEN** it returns `INCOMPATIBLE` naming the schema and advises reading the host and upgrading, not a repeated readback

#### Scenario: A supported schema is unchanged

- **GIVEN** a report with the supported schema
- **WHEN** reconciliation inspects it
- **THEN** the previous classification rules apply

### Requirement: A failed key installation aborts onboarding

Adding a temporary key to the SSH agent SHALL be checked, and a failure SHALL stop onboarding at that stage with a named error.

#### Scenario: ssh-add failure stops onboarding

- **GIVEN** an SSH agent that rejects the temporary key
- **WHEN** onboarding starts the agent step
- **THEN** it aborts there, names the step, and no later stage runs

#### Scenario: A successful add continues

- **GIVEN** an agent that accepts the key
- **WHEN** onboarding continues
- **THEN** the next stage runs as before

### Requirement: Disabled controls report their verification outcome honestly

A security control whose policy is disabled but whose verification failed SHALL be recorded as failed, SHALL be accepted by every report consumer, and SHALL NOT be recorded as skipped. Skipped SHALL mean the control was not exercised at all.

#### Scenario: Disabled and failed is a failure

- **GIVEN** `GOWAVE_DOT_POLICY=off` and a DoT verification that fails while it runs
- **WHEN** the host security report is written
- **THEN** the DoT control records `failed` with its reason and recovery outcome, and does not record `skipped`

#### Scenario: Disabled and not exercised is skipped

- **GIVEN** a disabled control that was never exercised
- **WHEN** the report is written
- **THEN** the control records `skipped`

#### Scenario: Every consumer accepts the report

- **WHEN** a report containing a disabled-and-failed control is aggregated, checked for staleness or reconciled after resume
- **THEN** it validates and is classified as failed rather than being refused or looped as an invalid report

### Requirement: Resolver package preparation preserves working DNS
Panel server and Remote node SHALL preserve recoverable DNS state before a prerequisite can change it. After the package transition, each server SHALL verify working system resolution or restore and verify the prior resolver path before attempting any subsequent DNS-dependent install step. Unverified recovery SHALL stop the install with a resolver-specific diagnostic.

#### Scenario: Clean Debian resolver transition
- **GIVEN** working DNS through a provider-supplied resolver file and no `systemd-resolved` package
- **WHEN** package setup redirects system resolution to a nonfunctional stub
- **THEN** the installer verifies a working replacement or restores the previous resolver path before it fetches the NGINX signing key or repository metadata.

#### Scenario: Resolver policy remains authoritative
- **WHEN** strict DoT is disabled, best-effort, or required on either role
- **THEN** resolver package setup does not bypass that policy, and the installer reports restoration separately from enabling strict DoT.

### Requirement: UDP ingress belongs only to provisioned Hysteria2 nodes
Managed firewall policy SHALL admit UDP/443 on each enabled address family for a node whose installation provisions Hysteria2. It SHALL NOT create this allowance on Panel-only or during binary-only updates. The allowance SHALL use the existing transactional role policy without widening Node API or SSH access.

#### Scenario: Role policy applies before the new listener starts
- **WHEN** a new All-in-One or Remote node provisions Hysteria2
- **THEN** the role policy is applied and verified before Node startup; UDP/443 is admitted on the intended families, and the previous TCP and Node API isolation rules are unchanged.

#### Scenario: Firewall failure leaves no new endpoint
- **WHEN** policy or effective enforcement cannot be verified
- **THEN** installation fails without publishing Hysteria2, and any changed firewall configuration and activation state are restored and verified.

