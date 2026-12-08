# NetBird WireGuard Overlay Evaluation for GoWave Auto NGINX

**Status**: Design Evaluation (Not Implemented)  
**Date**: 2026-12-03  
**Context**: Improvement #5 — Optional NetBird overlay for private Panel↔Node communication

---

## Executive Summary

Adding NetBird as an optional WireGuard overlay for Panel↔Node control plane traffic is **technically feasible but introduces significant operational complexity**. The current mTLS + UFW architecture already provides strong security with simpler operations. NetBird would be valuable only for specific multi-cloud/hybrid deployments where public Panel↔Node exposure is unacceptable.

**Verdict**: **Defer — Not Recommended for General Release**. Implement only if a concrete operator requirement emerges for air-gapped or multi-cloud Panel↔Node with no public endpoints.

---

## Current Architecture Recap

| Layer | Current Implementation | Exposure |
|-------|------------------------|----------|
| **Control Plane** | Panel API :3000 (internal), Node API :3002 (mTLS HKDF-SNI) | Node :3002 restricted by UFW to Panel IP only |
| **Data Plane** | NGINX Stream :443 → Xray :8443/:8444 (SNI routing) | Public on :443 (REALITY/TLS) |
| **Provisioning** | SSH stdin pipeline (ephemeral Ed25519, 2h TTL) | SSH :22 (password→key, host-key pinning) |
| **Authentication** | `SECRET_KEY` from Panel, passed via env to Node | Never in argv, stdin-only, 0600 files |

**Key Security Properties Already Achieved**:
- ✅ No public Node API port (UFW DENY except Panel IP)
- ✅ mTLS with SNI verification on control plane
- ✅ Ephemeral SSH keys, no long-lived credentials
- ✅ Secrets never in argv or logs

---

## NetBird Capability Assessment

### What NetBird Provides

| Capability | Details | Relevance to GoWave |
|------------|---------|---------------------|
| **WireGuard Mesh** | P2P overlay, automatic NAT traversal, relay fallback | Replaces UFW allowlist with overlay CIDR |
| **Self-Hosted Control Plane** | Docker (netbird-server: mgmt + signal + relay + STUN) | Adds ~2GB RAM, 1 vCPU, 2 public ports (443/TCP, 3478/UDP) |
| **Setup Keys** | One-off/reusable, TTL, auto-group assignment, usage limits | Replaces SSH password phase; `NB_SETUP_KEY` env var |
| **REST API** | Peer CRUD, group management, network resources, setup keys | Automation via PAT token; `curl -H "Authorization: Token <PAT>"` |
| **CLI Automation** | `netbird up --setup-key $NB_SETUP_KEY`, env var precedence | Non-interactive provisioning; systemd service lock-down |
| **Embedded IdP (Dex)** | OIDC for dashboard, device auth flow for CLI | Admin auth; not needed for machine-to-machine |

### NetBird Deployment Requirements

| Resource | Minimum | Notes |
|----------|---------|-------|
| **Management Server** | 1 vCPU, 2 GB RAM, Docker + compose | Combined container (mgmt + signal + relay + STUN) |
| **Public Ports** | 443/TCP (HTTPS, Traefik), 3478/UDP (STUN/TURN/Relay) | 80/TCP locally for Traefik HTTP→HTTPS redirect |
| **Domain** | Required (A record) for TLS-ALPN-01 | Let's Encrypt via Traefik or external proxy |
| **Client (Panel + each Node)** | `netbird` binary, systemd service | Auto-connect on boot; locked config via `service reconfigure` |

---

## Pros/Cons Analysis

### ✅ Pros (Benefits of NetBird Overlay)

| # | Benefit | Impact |
|---|---------|--------|
| **P1** | **Zero Public Control Plane Ports** | Node :3002 never exposed; UFW rule eliminated entirely |
| **P2** | **Automatic NAT Traversal** | Nodes behind CGNAT/firewalls connect without port forwarding |
| **P3** | **Multi-Cloud/Hybrid Friendly** | Panel in Cloud A, Nodes in Cloud B/C/On-prem — single overlay |
| **P4** | **Cryptographic Identity** | WireGuard keys replace mTLS cert management for control plane |
| **P5** | **Centralized Policy** | NetBird ACLs (network rules) enforce Panel↔Node segmentation |
| **P6** | **DNS Integration** | `host.netbird.cloud` names resolve to overlay IPs; simplifies config |
| **P7** | **Audit Trail** | Peer connection logs, IP assignments, group membership in API |
| **P8** | **Relay Fallback** | Direct P2P fails → relayed via management server (UDP 3478) |

### ❌ Cons (Costs & Risks)

| # | Cost/Risk | Impact |
|---|-----------|--------|
| **C1** | **Additional Infrastructure** | +1 management VPS (2GB RAM), domain, DNS, TLS certs |
| **C2** | **Operational Complexity** | New service to monitor, backup, upgrade, troubleshoot |
| **C3** | **Single Point of Failure** | Management server down = new nodes can't join; existing mesh persists |
| **C4** | **Resource Overhead** | ~50-100MB RAM per client, WireGuard kernel/userspace CPU |
| **C5** | **Bootstrap Chicken-Egg** | Need management server *before* deploying first Panel/Node |
| **C6** | **Credential Management** | PAT token for API, setup keys (rotation, revocation, TTL) |
| **C7** | **Network Debugging** | Overlay adds hop; `tcpdump` on physical vs `wt0` interface |
| **C8** | **Version Skew Risk** | NetBird client/server protocol changes; upgrade coordination |
| **C9** | **No Upstream GoWave Integration** | GoWave Panel/Node unaware of overlay; config push still via REST |
| **C10** | **Licensing/Supply Chain** | NetBird = Apache-2.0 + BUSL-1.1 (management server); extra dependency |

### ⚖️ Neutral / Context-Dependent

| Factor | Assessment |
|--------|------------|
| **Latency** | +1-2ms RTT for control plane (negligible for config push) |
| **Data Plane** | Unaffected — Xray traffic stays on public :443 (REALITY) |
| **SSH Provisioning** | Can be simplified (pre-shared setup key vs ephemeral SSH key) |
| **Failover** | Mesh persists if management down; only *new* joins blocked |
| **IPAM** | NetBird assigns 100.64.0.0/10 (CGNAT) or custom CIDR |

---

## Implementation Sketch

### New Module: `modules/netbird.sh`

```bash
#!/usr/bin/env bash
# NetBird overlay integration for GoWave Auto NGINX
# Sourced by gowave-auto.sh and gowave-node-auto.sh

set -Eeuo pipefail

# === Configuration (from /opt/gowave/.env or wizard) ===
# NETBIRD_ENABLED=true|false
# NETBIRD_MGMT_URL=https://netbird.example.com:443
# NETBIRD_SETUP_KEY=        # For Panel (reusable, long TTL)
# NETBIRD_NODE_SETUP_KEY=   # For Nodes (one-off or reusable)
# NETBIRD_PAT_TOKEN=        # For API automation (admin)
# NETBIRD_NETWORK_NAME=gowave-mesh
# NETBIRD_PANEL_GROUP=gowave-panel
# NETBIRD_NODE_GROUP=gowave-nodes

# === Constants ===
readonly NETBIRD_CLI="/usr/local/bin/netbird"
readonly NETBIRD_STATE_DIR="/var/lib/netbird"
readonly NETBIRD_SERVICE_JSON="${NETBIRD_STATE_DIR}/service.json"

# --- Helper: Check if NetBird is enabled ---
netbird_enabled() {
    [[ "${NETBIRD_ENABLED:-false}" == "true" ]]
}

# --- Helper: Install NetBird CLI (pinned version) ---
netbird_install_cli() {
    local version="0.81.2"  # Pin to tested version
    local arch="$(uname -m)"
    case "${arch}" in
        x86_64) arch="amd64" ;;
        aarch64) arch="arm64" ;;
        *) die "Unsupported arch: ${arch}" ;;
    esac
    local url="https://github.com/netbirdio/netbird/releases/download/v${version}/netbird_${version}_linux_${arch}.tar.gz"
    local tmpdir
    tmpdir=$(mktemp -d)
    trap 'rm -rf "${tmpdir}"' EXIT
    curl -fsSL "${url}" | tar -xz -C "${tmpdir}" netbird
    install -m 0755 "${tmpdir}/netbird" "${NETBIRD_CLI}"
    "${NETBIRD_CLI}" version
}

# --- Helper: Configure and start NetBird systemd service ---
netbird_configure_service() {
    local hostname="${1:-$(hostname)}"
    local setup_key="${2:-}"
    local mgmt_url="${3:-${NETBIRD_MGMT_URL}}"

    # Install service (creates /var/lib/netbird/service.json)
    "${NETBIRD_CLI}" service install \
        --management-url "${mgmt_url}" \
        --config "${NETBIRD_STATE_DIR}/default.json" \
        --log-level info

    # Register with setup key (non-interactive)
    if [[ -n "${setup_key}" ]]; then
        NB_SETUP_KEY="${setup_key}" NB_MANAGEMENT_URL="${mgmt_url}" \
        NB_HOSTNAME="${hostname}" \
        "${NETBIRD_CLI}" up
    fi

    # Lock configuration (no profile switching, no settings changes)
    "${NETBIRD_CLI}" service reconfigure \
        --disable-profiles \
        --disable-update-settings \
        --disable-networks

    # Start and enable
    systemctl enable --now netbird
}

# --- Helper: Wait for overlay IP assignment ---
netbird_wait_for_ip() {
    local timeout="${1:-60}"
    local ip=""
    local end=$((SECONDS + timeout))
    while (( SECONDS < end )); do
        ip=$("${NETBIRD_CLI}" status --json 2>/dev/null | jq -r '.wireguardIp // empty')
        [[ -n "${ip}" ]] && { echo "${ip}"; return 0; }
        sleep 2
    done
    die "NetBird overlay IP not assigned within ${timeout}s"
}

# --- Helper: Create setup key via Management API ---
netbird_api_create_setup_key() {
    local pat_token="${1}"
    local name="${2}"
    local type="${3:-reusable}"        # reusable | one-off
    local expires_in="${4:-2592000}"    # 30 days default
    local auto_groups="${5:-[]}"        # JSON array of group IDs
    local usage_limit="${6:-0}"         # 0 = unlimited

    curl -fsS -X POST "${NETBIRD_MGMT_URL}/api/setup-keys" \
        -H "Authorization: Token ${pat_token}" \
        -H "Content-Type: application/json" \
        -d @- <<EOF
{
  "name": "${name}",
  "type": "${type}",
  "expires_in": ${expires_in},
  "auto_groups": ${auto_groups},
  "usage_limit": ${usage_limit},
  "ephemeral": false,
  "allow_extra_dns_labels": false
}
EOF
}

# --- Helper: Get group ID by name ---
netbird_api_get_group_id() {
    local pat_token="${1}"
    local group_name="${2}"
    curl -fsS -X GET "${NETBIRD_MGMT_URL}/api/groups" \
        -H "Authorization: Token ${pat_token}" |
    jq -r --arg name "${group_name}" '.[] | select(.name == $name) | .id'
}

# --- Helper: Ensure groups exist ---
netbird_ensure_groups() {
    local pat_token="${1}"
    local panel_group="${NETBIRD_PANEL_GROUP:-gowave-panel}"
    local node_group="${NETBIRD_NODE_GROUP:-gowave-nodes}"

    for group in "${panel_group}" "${node_group}"; do
        if ! netbird_api_get_group_id "${pat_token}" "${group}" >/dev/null; then
            curl -fsS -X POST "${NETBIRD_MGMT_URL}/api/groups" \
                -H "Authorization: Token ${pat_token}" \
                -H "Content-Type: application/json" \
                -d "{\"name\": \"${group}\"}"
        fi
    done
}

# --- Integration Point: Panel Deployment ---
netbird_onboard_panel() {
    netbird_enabled || return 0

    local panel_hostname="gowave-panel-$(hostname -s)"
    netbird_install_cli
    netbird_ensure_groups "${NETBIRD_PAT_TOKEN}"
    local panel_group_id
    panel_group_id=$(netbird_api_get_group_id "${NETBIRD_PAT_TOKEN}" "${NETBIRD_PANEL_GROUP}")
    local setup_key_json
    setup_key_json=$(netbird_api_create_setup_key \
        "${NETBIRD_PAT_TOKEN}" \
        "${panel_hostname}-setup" \
        "reusable" \
        "31536000" \
        "[\"${panel_group_id}\"]")
    local setup_key
    setup_key=$(echo "${setup_key_json}" | jq -r '.key')
    netbird_configure_service "${panel_hostname}" "${setup_key}"
    local overlay_ip
    overlay_ip=$(netbird_wait_for_ip)
    echo "NETBIRD_OVERLAY_IP=${overlay_ip}" >> /opt/gowave/.env
}

# --- Integration Point: Node Deployment (Local) ---
netbird_onboard_local_node() {
    netbird_enabled || return 0

    local node_hostname="gowave-node-$(hostname -s)"
    netbird_install_cli
    local node_group_id
    node_group_id=$(netbird_api_get_group_id "${NETBIRD_PAT_TOKEN}" "${NETBIRD_NODE_GROUP}")
    local setup_key_json
    setup_key_json=$(netbird_api_create_setup_key \
        "${NETBIRD_PAT_TOKEN}" \
        "${node_hostname}-setup" \
        "one-off" \
        "86400" \
        "[\"${node_group_id}\"]")
    local setup_key
    setup_key=$(echo "${setup_key_json}" | jq -r '.key')
    netbird_configure_service "${node_hostname}" "${setup_key}"
    local overlay_ip
    overlay_ip=$(netbird_wait_for_ip)
    echo "NETBIRD_OVERLAY_IP=${overlay_ip}" >> /opt/gowave/.env
}

# --- Integration Point: Edge Worker (SSH Bootstrap) ---
# Replaces ssh_bootstrap_onboard_one() NETBIRD-specific path
netbird_ssh_bootstrap_onboard() {
    netbird_enabled || return 1  # Signal: not using NetBird path

    # Stream payload with NETBIRD_SETUP_KEY via stdin
    # Worker runs netbird_onboard_local_node() internally
    # No password phase, no host-key pinning (overlay auth replaces it)
}
```

### Integration Points in Existing Modules

| Module | Function | Change |
|--------|----------|--------|
| `gowave-auto.sh` | `cmd_install()` / `modules/panel.sh` `configure_panel_systemd()` | Call `netbird_onboard_panel()` after Panel systemd start |
| `modules/node.sh` | `install_local_node()` | Call `netbird_onboard_local_node()` before Node registration |
| `modules/ssh_bootstrap.sh` | `ssh_bootstrap_onboard_one()` | Add `netbird_ssh_bootstrap_onboard()` fast path |
| `modules/firewall.sh` | `firewall_prepare()` | If NetBird: allow overlay CIDR (100.64.0.0/10) instead of Panel IP |
| `modules/node.sh` | `configure_node_env()` | If NetBird: set `NODE_API_LISTEN=wt0:3002` (overlay interface) |
| `modules/nginx.sh` | `generate_stream_config()` | If NetBird: add `wt0:443` upstream for internal SNI routing |

### Firewall Policy Change (Conceptual)

```bash
# Current (modules/firewall.sh)
firewall_policy_json() {
    local role="${1}"
    case "${role}" in
        aio)
            # Panel IP allowlist for Node port 3002
            cat <<EOF
{"policy": [{"port": "3002/tcp", "action": "allow", "from": "${PANEL_IP}"}]}
EOF
            ;;
    esac
}

# With NetBird
firewall_policy_json() {
    local role="${1}"
    if netbird_enabled; then
        # Overlay CIDR allowlist (NetBird default: 100.64.0.0/10)
        cat <<EOF
{"policy": [{"port": "3002/tcp", "action": "allow", "from": "100.64.0.0/10"}]}
EOF
    else
        # ... existing logic
    fi
}
```

### Node Configuration Change (Conceptual)

```bash
# Current (modules/node.sh:configure_node_env)
configure_node_env() {
    cat > /opt/gowave-node/.env <<EOF
NODE_PORT=3002
SECRET_KEY=${SECRET_KEY}
SNI_VERIFICATION=true
GOWAVE_PROXY=external
EOF
}

# With NetBird
configure_node_env() {
    local listen_addr="0.0.0.0:3002"
    if netbird_enabled; then
        local overlay_ip
        overlay_ip=$("${NETBIRD_CLI}" status --json | jq -r '.wireguardIp')
        listen_addr="${overlay_ip}:3002"  # Bind only on overlay interface
    fi
    cat > /opt/gowave-node/.env <<EOF
NODE_PORT=3002
NODE_API_LISTEN=${listen_addr}
SECRET_KEY=${SECRET_KEY}
SNI_VERIFICATION=true
GOWAVE_PROXY=external
EOF
}
```

---

## Deployment Flow Comparison

### Current Flow (No Overlay)

```
1. Operator runs gowave-auto.sh on Panel host
   ├─ Deploys Panel (port 3000 internal, 7443 via NGINX)
   ├─ Extracts SECRET_KEY from Panel
   ├─ Deploys local Node (port 3002, UFW allow Panel IP)
   └─ For each Edge Worker:
       ├─ SSH password auth (ephemeral key)
       ├─ Host key pinning (operator confirms)
       ├─ Streams installer + SECRET_KEY via stdin
       └─ Node registers to Panel via public mTLS :3002
```

### NetBird Flow (Overlay Enabled)

```
Prereq: NetBird Management Server deployed (separate VPS)
        PAT token created, groups created (gowave-panel, gowave-nodes)

1. Operator runs gowave-auto.sh on Panel host
   ├─ Deploys Panel
   ├─ netbird_onboard_panel():
   │   ├─ Installs netbird CLI
   │   ├─ Creates reusable setup key via API (auto-group: gowave-panel)
   │   ├─ Starts netbird service, registers with setup key
   │   └─ Gets overlay IP (e.g., 100.64.1.5)
   ├─ Deploys local Node:
   │   ├─ netbird_onboard_local_node() → overlay IP (100.64.1.6)
   │   └─ Node binds API to overlay IP only
   └─ For each Edge Worker:
       ├─ SSH: netbird_ssh_bootstrap_onboard() fast path
       │   ├─ Streams installer + NODE_SETUP_KEY via stdin
       │   └─ Worker self-registers to overlay (no password, no pinning)
       └─ Node registers to Panel via overlay mTLS :3002
```

---

## Risk Assessment Matrix

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| Management server outage blocks new nodes | Medium | High | Deploy HA management (2+ nodes, external PostgreSQL) |
| NetBird version upgrade breaks mesh | Low | Medium | Pin client version; test upgrades in staging |
| Overlay IP collision with local networks | Low | High | Use non-overlapping CIDR (NetBird default 100.64.0.0/10 is CGNAT-safe) |
| PAT token compromise | Low | Critical | Rotate regularly; scope to minimal permissions; store in 0600 file |
| Setup key leakage (reusable) | Medium | High | Prefer one-off keys for nodes; short TTL; audit `used_times` |
| Kernel WireGuard unavailable | Low | Medium | NetBird falls back to userspace (govisor); set `NB_WG_KERNEL_DISABLED=true` |
| DNS resolution of `.netbird.cloud` fails | Low | Low | Use overlay IPs directly in config; DNS is convenience only |

---

## Cost Comparison (Monthly Estimates)

| Component | Current | With NetBird | Delta |
|-----------|---------|--------------|-------|
| Panel VPS | 1x (included) | 1x (included) | — |
| Node VPS(es) | N x (included) | N x (included) | — |
| **Management VPS** | — | **1x (2GB RAM, ~$4-8/mo)** | **+$4-8/mo** |
| Domain + TLS | Panel domain | Panel + NetBird domain | +$1-2/mo |
| Operational Time | Baseline | +15-30 min/deployment | +Ongoing |
| **Total Incremental** | **$0** | **~$5-10/mo + ops time** | **Not zero** |

---

## Decision Framework

### ✅ Implement NetBird Overlay IF:

- [ ] Operator manages **multi-cloud/hybrid** deployment (Panel in AWS, Nodes in GCP/Azure/On-prem)
- [ ] **Regulatory requirement** forbids any public control plane port (even UFW-restricted)
- [ ] **CGNAT/NAT-heavy environments** where Node public IP is unavailable or unstable
- [ ] Operator **already runs NetBird** for other infrastructure (shared management plane)
- [ ] Concrete **threat model** demands WireGuard crypto identity over mTLS

### ❌ Do NOT Implement IF:

- [ ] Standard single-cloud or single-provider deployment (current UFW+mTLS sufficient)
- [ ] Operator wants **simplicity** (NetBird adds 5+ moving parts)
- [ ] No dedicated VPS budget for management server
- [ ] Team lacks **WireGuard/NetBird operational experience**
- [ ] Deployment count < 5 nodes (complexity/benefit ratio unfavorable)

---

## Alternative: Lightweight Overlay (If NetBird Too Heavy)

If the requirement is **only** "no public Node port" without full mesh:

| Option | Complexity | Port Exposure | Notes |
|--------|------------|---------------|-------|
| **WireGuard Static Config** | Low | None | Pre-shared keys, static peers; no control plane |
| **Tailscale (TSNET)** | Medium | None | Embedded in Go binary; requires tailnet |
| **ZeroTier** | Medium | None | Central controller; similar to NetBird |
| **SSH Reverse Tunnel** | Low | SSH only | `ssh -R 3002:localhost:3002 panel`; brittle |
| **Cloudflare Tunnel** | Low | None | `cloudflared` daemon; free tier; Panel as origin |

**Recommendation**: If "no public port" is the only driver, **WireGuard static config** (5 lines per node, distributed via existing SSH bootstrap) achieves 90% of the benefit with 10% of the complexity.

---

## Conclusion & Verdict

### NetBird Overlay: **Deferred (Not Recommended for General Release)**

**Rationale**:
1. **Current architecture already satisfies security requirements** — mTLS + UFW allowlist + ephemeral SSH provides defense-in-depth without additional infrastructure.
2. **NetBird adds significant operational surface** — management server, PAT tokens, setup keys, version coordination, DNS, relay dependency.
3. **Benefit/cost ratio unfavorable for typical deployments** — Single-cloud, public-IP scenarios (majority) gain minimal value.
4. **No upstream GoWave integration** — Panel/Node remain unaware; config push still uses REST over mTLS; overlay only transports bytes.
5. **Simpler alternatives exist** for the "no public port" requirement (static WireGuard, Cloudflare Tunnel).

### Path Forward

| Trigger | Action |
|---------|--------|
| Operator requests multi-cloud/hybrid with no public Node ports | Prototype NetBird integration in `feature/netbird-overlay` branch |
| Regulatory audit demands zero public control plane | Evaluate static WireGuard config as lighter alternative |
| NetBird adds native "device enrollment API" matching our SSH bootstrap | Re-evaluate (reduces bootstrap complexity) |
| Community PR with complete implementation + tests | Review on merits; maintainability bar is high |

### Documentation Note

If implemented later, the feature **must**:
- Be **opt-in only** (`NETBIRD_ENABLED=true` in `.env`, never default)
- Have **complete acceptance tests** (Podman E2E: Panel + 2 Nodes over overlay)
- Include **disaster recovery** (management server restore, setup key rotation)
- Document **upgrade procedure** (client/server version matrix)

---

## References

- [NetBird CLI Documentation](https://docs.netbird.io/get-started/cli)
- [NetBird Self-Hosted Quickstart](https://docs.netbird.io/selfhosted/selfhosted-quickstart)
- [NetBird Configuration Files](https://docs.netbird.io/selfhosted/maintenance/configuration-files)
- [NetBird Setup Keys API](https://docs.netbird.io/api/resources/setup-keys)
- [NetBird Peers API](https://docs.netbird.io/api/resources/peers)
- [NetBird Groups API](https://docs.netbird.io/api/resources/groups)
- [NetBird Networks API](https://docs.netbird.io/api/resources/networks)
- GoWave Auto NGINX: `modules/ssh_bootstrap.sh`, `modules/firewall.sh`, `modules/node.sh`, `modules/nginx.sh`