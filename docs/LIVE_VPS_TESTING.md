# Local Live VPS E2E Controller

The live two-VPS acceptance run is launched from the operator's Linux workstation. GitHub Actions runs repository CI and automated tests only; it does not receive target VPS passwords, temporary private keys, or known-hosts secrets.

## Prerequisites

- Linux control machine and a clean checkout of the tested repository commit.
- Python 3.10+ and a virtual environment.
- OpenSSH client tools (ssh, ssh-keygen), curl, dig, openssl, and timeout.
- Xray and Mihomo client binaries on the Control Machine. The example config pins `XRAY_CLIENT_VERSION=26.12.22` and `MIHOMO_CLIENT_VERSION=1.19.36`, so preflight requires exactly those builds; set a different tag (or `latest`) there to accept another one.
- Both freshly provisioned disposable VPS instances must be reachable over SSH and have tcpdump and coreutils timeout installed and executable by root. The controller does not install these target-side tools; preflight rejects a target that lacks either one instead of failing later in the traffic phase.
- DNS records for the four required domains must resolve to the corresponding target IPv4 addresses. Optional Panel server and Node Vision domains are independent.

## Install and launch

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r tools/requirements-live-vps.txt
python3 tools/run_live_vps.py
```

The interactive entrypoint collects Panel server and Node server public IPv4 addresses, SSH ports and root logins, the required Panel/REALITY and Node NGINX/REALITY domains, and independent optional Panel/Node Vision domains. The controller defaults to Let's Encrypt staging. Production requires an explicit mode selection and a second typed confirmation.

Run a non-deploying eligibility check first with `python3 tools/run_live_vps.py --mode preflight`. This performs local tool/DNS checks, bootstraps temporary SSH access only after out-of-band host-key confirmation, executes the runner's read-only remote baseline checks, then revokes the temporary keys. It does not install GoWave or modify GoWave services. Use `--mode full` (the default) only after preflight passes and both targets are confirmed disposable.

## Authentication and cleanup contract

- Existing deployment and rollback commands require root. The controller accepts only the root SSH account; it does not silently elevate through sudo.
- Root password authentication must already be enabled on both SSH servers for initial bootstrap. The controller does not edit sshd configuration or enable password authentication.
- For each VPS, the controller obtains the SSH host key before authentication, displays its SHA-256 fingerprint, and requires the operator to type the exact fingerprint independently obtained from the VPS provider's trusted console. A mismatch aborts before the password is requested.
- Passwords are read using a hidden prompt and passed only to the in-memory Paramiko authentication call. They are never written to argv, environment variables, config files, logs, reports, or GitHub Secrets.
- After host-key verification and password authentication, the controller creates a per-run Ed25519 keypair locally and installs only its public key in root's authorized_keys, using a unique run-specific marker.
- Before appending that key, it installs and enables a persistent two-hour systemd expiry timer on the VPS. The timer removes only the exact run-specific authorized_keys entry and survives reboot (Persistent=true).
- Normal exit attempts immediate remote revocation and verifies that the marker is absent and the timer inactive. If cleanup cannot be verified, the report is downgraded to INCOMPLETE; the remote expiry timer remains the bounded fallback.
- The local private keys, known_hosts files, and generated config live in a mode-0700 temporary directory and are removed when the controller exits.
- Root password authentication remains enabled after the run. If it was enabled solely for bootstrap, disable it through the provider console or the normal secure administration process.

## Component versions and REALITY fingerprint

Panel and Node are pinned like the core: an unset `GOWAVE_PANEL_VERSION` installs 1.5.1 and an unset `GOWAVE_NODE_VERSION` installs 1.1.7, the releases this tree is written against, and `latest` is the explicit opt-out on both. The Xray core does not float either: an unset `XRAY_SERVER_VERSION` installs the pinned 26.12.22 from a digest-verified release before the upstream installer runs, and `latest` is the explicit opt-out that lets the installer fetch its own core. The client binaries are pinned in the example config (`XRAY_CLIENT_VERSION=26.12.22`, `MIHOMO_CLIENT_VERSION=1.19.36`), so preflight requires exactly those builds on the control machine; set an explicit tag to reproduce another release. With a pinned channel the deployment step compares the component against the configured version and records what it reported; a host whose operator moves a pin by hand is outside what this tree was written for, and no case claims to have measured it. Keep `tools/live_vps_config.env` in sync with `tools/live_vps_config.env.example` so the run does not start from a stale pin.

| Key | Default | Purpose |
|---|---|---|
| `REALITY_FINGERPRINT` | `firefox` | uTLS preset written to REALITY Host records and asserted by subscription validation |
| `PANEL_PROTOCOL_PACK`, `NODE_PROTOCOL_PACK`, `EXIT_PROTOCOL_PACK` | pack 3 | Protocol pack installed on each traffic server: 1 is the basic set (REALITY, XHTTP, Hysteria2; 6, 7 or 8 outbounds on a pair), 2 adds Vision, 3 adds WebSocket and Trojan gRPC (10, 11 or 12 outbounds), 4 adds both. Unset selects the full matrix (pack 4 with a Vision domain, pack 3 without); the expected outbound count is derived from the selected packs, and a pack whose Vision requirement disagrees with its domain is refused |

`firefox` is the default: `metacubex/utls` maps `HelloFirefox_Auto` to Firefox 148, whose ClientHello carries the X25519MLKEM768 key share required by Xray REALITY servers. Xray and mihomo both authenticate against REALITY hosts with this preset, and Vision/XHTTP/WS/Trojan-gRPC hosts use `firefox` as well. `REALITY_FINGERPRINT` remains overridable for client fleets that need a different uTLS preset; when it is overridden, the Mihomo subscription validator rejects any REALITY proxy whose `client-fingerprint` does not match the configured preset.

### Observed client compatibility on the pinned pair

On 2026-12-29, the pinned clients were checked against subscriptions issued by the Panel on two live VPS. The hosts had two ordinary users, direct Panel and Node routes, one shared Cascade and the new pinned geodata pair. To measure each Mihomo exit separately, the probe copied each proxy unchanged from the issued YAML into a local configuration with a single `MATCH` rule. This measured the proxy's egress, not the routing rules of the full YAML.

| Client | Issued input | Observed result |
| --- | --- | --- |
| Xray `26.12.22` | `/v2ray-json`, standard template | 34/34 egress choices matched their assigned role across two users (direct Panel, direct Node, Cascade) |
| Xray `26.11.9` | `/v2ray-json`, standard template | 34/34 egress choices matched across two users |
| Xray `26.12.22` | base64 share-link subscription | 17/17 imported links delivered traffic to the assigned role |
| Mihomo `1.19.36` | `/mihomo` YAML | 17/17 proxies delivered traffic to the assigned role |
| sing-box `1.14.11` | `/singbox` JSON, standard and RU-split templates | `sing-box check` exited 0 on both unchanged payloads |

These are point-in-time measurements of the pinned clients; comparison with older client releases is tracked separately in the compatibility backlog (RC-3).

## Test safety and traffic evidence

- Use freshly provisioned disposable VPS instances only. Preflight rejects occupied GoWave directories, conflicting services, and required listeners before deployment.
- DNS validation checks all configured domains and rejects unexpected A/AAAA answers or resolver disagreement.
- The runner requires pinned software versions, TLS trust, and a clean repository worktree. The local Xray and Mihomo binaries must match their configured versions.
- Every Xray and Mihomo proxy request is bracketed by simultaneous inbound tcpdump captures on Panel server and Node. The capture filter names only the exact destination port of the tested proxy service (excluding each host's SSH destination port); it deliberately contains no source address. Attribution is decided after the capture from the source addresses tcpdump actually saw, compared against the control machine's IPv4 as each target reports it on its own SSH session (`SSH_CONNECTION`). This is what makes the check independent of VPN split tunnelling and carrier-grade NAT, where different destinations — and sometimes different flows — leave through different public addresses. Before the request both captures stay open for a 2.5-second background sample, and source endpoints (IPv4 and source port) already active in that sample are excluded from the per-case count. Another device behind the same NAT, such as a router's always-on proxy, will not be mistaken for traffic leaked by the request. A public echo service such as api.ipify.org is never consulted: it answers from an address that does not reach the VPS.
- A traffic case is PASS only when the intended VPS receives at least one matching inbound packet, the other VPS receives zero matching packets, and the observed egress IPv4 matches the expected VPS egress. Traffic observed on the wrong VPS is FAIL; an empty capture, or a capture whose packets all came from an address other than the reported control IPv4, is INCOMPLETE. Non-matching source addresses are recorded as `observed_other_sources`, and the subset counted on the intended host as `target_other_sources`: only that subset makes a UDP path `relayed`, because background traffic on the neighbouring host says nothing about the path to this target. A rotated VPN exit therefore shows up as an explicit address mismatch instead of a silent zero. The pre-request sample cannot identify a brand-new flow from another shared-NAT device that starts only inside the request window; for complete isolation without that residual ambiguity, run the controller from an egress with its own public IPv4.
- Captures have a 45-second hard lifetime as a crash-safety bound. Only packet counts and evidence metadata are persisted; packet payloads and PCAP files are not.
- `TRAFFIC_TIMEOUT` bounds each Xray and Mihomo egress request and also derives the curl connect budget (half the timeout, never below 10 seconds). Xray and Go cache no resolver answers, so a single dropped UDP/53 query costs a full 5-second stall; both VPS receive the same DNS-over-TLS hardening as a normal install — `best-effort` by default, strict only when `GOWAVE_DOT_POLICY=required` — so tunnel setup does not race the resolver.
- Attribution is per side: each host is compared against the control-machine IPv4 it reports for its own SSH session, so the two may legitimately differ. A target that reports no address leaves only its own side unmeasured — a packet counted on the neighbouring host from the address that host reports is still proof of a leak, and still fails the case. A TCP case is INCOMPLETE without a request unless **both** hosts report an address, because a TCP verdict rests on both: the target's packets show the request arrived, the neighbour's show it did not leak. UDP still runs with one address missing, because its own capture says what happened to the datagrams.
- The default teardown policy is PRESERVE: temporary SSH access is revoked, but VPS instances are not destroyed and provider snapshots are not restored automatically. Review the report and remove disposable instances through the provider when appropriate.

## When Hysteria2 is not measured

Hysteria2 is UDP-only, and the Control Machine's path to the pair is not always
the operator's own. The runner measures it before it classifies a Hysteria2 case:
five QUIC-shaped datagrams and one TCP control are captured on the target in the
same window, so an empty UDP capture is never read as a provider drop on its own.

The verdict for each existing target and port is one of:

- `arrived/direct` — the target saw datagrams from the address it reports for the
  runner's SSH session. Foreign datagrams beside ours are recorded and do not
  change the verdict.
- `arrived/relayed` — datagrams arrived, none from that address; the observed
  address is recorded. Something in between carried them.
- `arrived/undetermined` — the target does not report the runner's address at
  all, so the path cannot be attributed. It is gated like `relayed`, never as
  direct.
- `blocked` — no datagram from that address arrived, while the TCP control from
  the same address did. The client is not started.
- `unknown` — no capture summary, a failed send, or a control packet from another
  address. The reason is recorded and it is never reported as `blocked`.

A UDP case on a path that is not direct is recorded `INCOMPLETE` with its reason
(`udp_path_blocked`, `udp_path_relayed`, `udp_path_undetermined`,
`udp_path_unknown`), never `PASS` and never `FAIL`. A blocked case is not started
and stays in the case matrix, so the expected case count does not move. A case
whose packets reached the other host is `FAIL` on any path: that is a topology
defect, not an unmeasured one. A case whose own capture returned no summary, on
either transport, is `INCOMPLETE` with `capture_missing`: an absent count is not
a zero, so it can neither pass nor be read as "nothing arrived". When a host
does not report the control address, `attribution_missing` distinguishes a
completed but unattributable capture or a TCP request skipped for that reason.
A successful TCP request with completed captures but no matching packets on the
target is `INCOMPLETE` with `target_ingress_unobserved`. `summary.txt` lists the
unmeasured cases by reason above the phase breakdown, and `result.json` carries
the verdicts or states that no measurement was made.

Exit code 2 means the run did not produce a complete measurement: a phase is
`INCOMPLETE`, a prerequisite never reached a verdict, the pair-wide lock was
lost, temporary SSH access could not be revoked, or a path was not direct. Exit
code 1 is a failing run; 0 is a complete `PASS`.

Staging ACME is the acceptance norm: it consumes no production rate limit, and
its links are not meant to open in an ordinary client, which the run states
before its first host contact. A production pair is needed only to prove that a
real client imports the delivered subscription. A run on a relayed or blocked
path does not satisfy the acceptance gate (`python3 -m tools.podman_e2e.gate --artifacts`
requires `overall == "PASS"`); that is the gate refusing a dirty path, not a
product defect. The traffic phase only reads the hosts, so a phase recorded
`INCOMPLETE` may be run again with the same run id, commit and configuration
fingerprint once the path recovers.

Nothing here asks for a change on the router, the VPN or xkeen: the measurement
reports what the network does and keeps the product's verdict honest about it.

## Local Multi-Node Podman transport acceptance

Run `sudo python3 -m tools.run_podman_e2e --topology multi-node --distribution debian-13` on a Linux host with rootful Podman. The Multi-Node topology creates an isolated network and verifies the mTLS Panel-to-Node path, rejection of absent and untrusted client certificates and Node API source filtering; the cases are listed in `tests/cases/catalog.yaml` and `docs/TEST_MAP.md`. The controller-path cases are recorded in the same catalog and evidence files.

This is a transport/firewall integration test, not a substitute for live GoWave acceptance: it does not install the GoWave Panel/Node binaries, register a Node through the Panel API, validate subscription payloads, or exercise Xray/Mihomo client proxy traffic. Those assertions remain in the two-disposable-VPS Live E2E.

## Results and acceptance boundary

The runner writes artifacts/live-vps/<run-id>/ with JSON, JUnit, summary, and sanitized diagnostics. The controller adds an operator_access_cleanup phase; unverified revocation makes the overall result INCOMPLETE, even if deployment and traffic tests passed.

A green repository CI run validates code and automated tests only. It does not constitute live acceptance. An earlier six-phase matrix run (preflight, install, verify, traffic, negative, teardown) was reported as overall PASS in ACME staging on two freshly provisioned disposable VPS instances, including 20 traffic cases with packet evidence, 15 negative scenarios and verified teardown. `artifacts/live-vps/` is gitignored and carries no run on this tree, so treat that sentence as a historical report rather than an artifact you can re-read; a claim about this tree needs a run directory under `artifacts/live-vps/`. The interactive `python3 tools/run_live_vps.py` bootstrap path — host-key fingerprint confirmation, per-run temporary key installation, immediate revocation, and the two-hour remote expiry fallback — still requires its own acceptance run before that path is considered proven.

## Limitations

The controller targets Linux and root SSH password bootstrap. It does not provision or destroy VPS instances, change SSH daemon policy, support non-root sudo accounts, or install local Xray/Mihomo binaries or target-side tcpdump automatically. Do not bypass host-key fingerprint confirmation or use production ACME for routine acceptance.
