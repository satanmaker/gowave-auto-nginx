# NetBird WireGuard Overlay — Deep Code Study for GoWave Auto NGINX

**Status**: Analysis Complete — Implementation Deferred per Evaluation
**Date**: 2026-12-03
**Scope**: Deployment script integration points only (not Panel/Node upstream changes)

---

## 1. Current Panel↔Node Communication Flow

### 1.1 Control Plane Architecture

| Component | Binding | Exposure | Security Mechanism |
|-----------|---------|----------|-------------------|
| **Panel API** | `127.0.0.1:3000` | Internal only (no public port) | NGINX proxy at `127.0.0.1:7443` with PROXY protocol |
| **Node API** | `0.0.0.0:3002` (default) | UFW DENY except Panel IP | mTLS with HKDF-derived SNI verification |
| **Data Plane** | NGINX `:443` → Xray `:8443/:8444` | Public (REALITY/TLS) | SNI demultiplexing, REALITY fallback |

### 1.2 Node API Binding (Current)

**File**: `modules/node.sh` → `configure_node_env()` and `deploy_node_systemd_dropins()`

```bash
# /opt/gowave-node/.env (mode 0600)
NODE_PORT=3002
SECRET_KEY=<from-panel>
SNI_VERIFICATION=true
GOWAVE_PROXY=external
```

**Systemd drop-in** (`/etc/systemd/system/gowave-node.service.d/10-port.conf`):
```ini
[Service]
Environment="NODE_PORT=3002"
ExecStartPost=... waits for port 3002 on 127.0.0.1 ...
```

**Key finding**: Node binds to `0.0.0.0:3002` (all interfaces). The UFW rule created by `firewall_prepare()` for role `aio` allows **only the Panel's public IPv4/IPv6** to reach this port.

### 1.3 Panel → Node Communication Path

1. Panel provisions Host records via REST API (`POST /api/hosts`)
2. Panel pushes Xray config to Node via REST API (`POST /api/nodes/{uuid}/config`)
3. Node registers with Panel at `http://127.0.0.1:3000` (internal) on startup
4. All control traffic: **mTLS with SNI verification** (`SNI_VERIFICATION=true`)

**Verification**: `modules/node.sh` → `verify_node_mtls_health()` uses `verify_node_mtls.py` with HKDF-derived SNI.

### 1.4 SSH Bootstrap for Edge Workers

**File**: `modules/ssh_bootstrap.sh` → `ssh_bootstrap_onboard_one()`

```
Phase: prepare_key → resolve_ip → reachability → scan → fingerprint
→ confirm_fingerprint → pin_host_key → prepare_password → authorise
→ start_agent → country → registration → deployment → hardening → acme
→ verification → revoke → stop_agent
```

- Ephemeral Ed25519 key (2h TTL via systemd timer)
- Password auth only for initial key authorization
- `SECRET_KEY` streamed via stdin to worker payload
- Worker runs `gowave-node-auto.sh` installer with `SECRET_KEY` + `NODE_PORT=3002` in env

---

## 2. NetBird Integration Points

### 2.1 Required New Components

| Component | Purpose | New/Modified |
|-----------|---------|--------------|
| `modules/netbird.sh` | Core NetBird CLI install, service config, API helpers | **New module** |
| `modules/firewall.sh` | Overlay CIDR allowlist instead of Panel IP | **Modified** |
| `modules/node.sh` | Bind Node API to `wt0` overlay interface | **Modified** |
| `modules/nginx.sh` | Internal SNI routing via overlay | **Modified** |
| `modules/ssh_bootstrap.sh` | Fast path: setup key via stdin, no password/pinning | **Modified** |
| `modules/deployment_state.py` | Track NetBird config in state | **Modified** |
| `assets/security/managed.py` | Firewall policy generator for overlay CIDR | **Modified** |

### 2.2 Management Server Deployment

**Option A: Separate VPS (Recommended)**
- Docker Compose: `netbirdio/netbird:latest` (mgmt + signal + relay + STUN)
- Resources: 1 vCPU, 2 GB RAM, 20 GB disk
- Public ports: 443/TCP (HTTPS), 3478/UDP (STUN/TURN/Relay)
- Domain required for TLS (Let's Encrypt via Traefik)

**Option B: Container on Panel Host**
- Only viable for single-host All-in-One
- Defeats multi-cloud/hybrid benefit

**Prerequisites before first Panel/Node deploy**:
1. Management server running and healthy
2. PAT (Personal Access Token) created with minimal scope
3. Groups created: `gowave-panel`, `gowave-nodes`
4. Setup keys generated (reusable for Panel, one-off for Nodes)

### 2.3 Setup Key Generation via NetBird API

```bash
# PAT token stored in 0600 file, never in argv
NETBIRD_PAT_TOKEN=$(cat /path/to/pat-token)

# Reusable setup key for Panel (365d TTL, auto-group: gowave-panel)
curl -X POST "$NETBIRD_MGMT_URL/api/setup-keys" \
  -H "Authorization: Token $NETBIRD_PAT_TOKEN" \
  -d '{"name": "gowave-panel-setup", "type": "reusable", "expires_in": 31536000, "auto_groups": ["<panel-group-id>"]}'

# One-off setup key per Node (24h TTL, auto-group: gowave-nodes)
curl -X POST "$NETBIRD_MGMT_URL/api/setup-keys" \
  -H "Authorization: Token $NETBIRD_PAT_TOKEN" \
  -d '{"name": "node-<name>-setup", "type": "one-off", "expires_in": 86400, "auto_groups": ["<node-group-id>"]}'
```

### 2.4 Panel Onboarding (Local)

```bash
# After Panel systemd service is active
netbird_install_cli                    # Pin version (e.g., 0.81.2)
netbird_ensure_groups                  # Create groups via API
panel_setup_key=$(create_setup_key reusable panel-group)
netbird_configure_service "gowave-panel-$(hostname -s)" "$panel_setup_key"
overlay_ip=$(netbird_wait_for_ip)      # Polls `netbird status --json` for wireguardIp
echo "NETBIRD_OVERLAY_IP=$overlay_ip" >> /opt/gowave/.env
```

### 2.5 Local Node Onboarding

```bash
# Before Node registers to Panel
netbird_install_cli
node_setup_key=$(create_setup_key one-off node-group)
netbird_configure_service "gowave-node-$(hostname -s)" "$node_setup_key"
overlay_ip=$(netbird_wait_for_ip)
echo "NETBIRD_OVERLAY_IP=$overlay_ip" >> /opt/gowave-node/.env
```

### 2.6 Worker Onboarding (SSH Bootstrap Fast Path)

**Current**: `ssh_bootstrap_onboard_one()` — phases announced through `ssh_bootstrap_phase_notice()`, password auth, host-key pinning

**NetBird path** (new function `netbird_ssh_bootstrap_onboard()`):
```bash
netbird_ssh_bootstrap_onboard() {
    netbird_enabled || return 1
    # Stream payload with NODE_SETUP_KEY via stdin
    # Worker runs netbird_onboard_local_node() internally
    # No password phase, no host-key pinning (overlay auth replaces it)
}
```

Worker payload receives `NODE_SETUP_KEY` via stdin, runs:
```bash
netbird_install_cli
netbird_configure_service "worker-<name>" "$NODE_SETUP_KEY"
# Self-registers to overlay, gets overlay IP
# Registers to Panel via overlay mTLS :3002
```

---

## 3. Firewall Changes

### 3.1 Current Policy Generation

**File**: `modules/firewall.sh` → `firewall_policy_json()` → Python helper → `assets/security/managed.py`

```python
# Current (simplified)
def generate_policy(role, node_port, master_sources, ipv6):
    if role == "aio":
        return {
            "policy": [
                {"port": "3002/tcp", "action": "allow", "from": master_sources[0]},
                # ... other rules
            ]
        }
```

### 3.2 NetBird Policy (Overlay CIDR)

```python
# With NetBird enabled
if netbird_enabled():
    return {
        "policy": [
            {"port": "3002/tcp", "action": "allow", "from": "100.64.0.0/10"},  # NetBird default CGNAT
            # ... other rules unchanged
        ]
    }
```

**CIDR**: NetBird defaults to `100.64.0.0/10` (CGNAT range, RFC 6598). Custom CIDR configurable via NetBird network settings.

**Impact**: Single allow rule replaces per-Panel-IP allowlist. Works for multi-cloud/hybrid automatically.

---

## 4. Credential Management (Per AGENTS.md §4)

### 4.1 NetBird Credentials Required

| Credential | Storage | Rotation | Scope |
|------------|---------|----------|-------|
| **PAT Token** | `/opt/gowave/netbird-pat.token` (0600) | 90d recommended | API automation (groups, setup keys) |
| **Panel Setup Key** | Transient (stdin to `netbird up`) | 365d TTL | Panel registration (reusable) |
| **Node Setup Keys** | Transient (stdin per node) | 24h TTL (one-off) | Per-node registration |
| **Worker Setup Keys** | Transient (SSH stdin payload) | 24h TTL (one-off) | Per-worker registration |

### 4.2 Zero-Leak Compliance

- **Never in argv**: All keys passed via stdin or 0600 files
- **PAT token**: Read from file at runtime, unset after use:
  ```bash
  NETBIRD_PAT_TOKEN=$(cat /opt/gowave/netbird-pat.token)
  trap 'unset NETBIRD_PAT_TOKEN' EXIT HUP INT TERM
  ```
- **Setup keys**: Generated via API, streamed to target via stdin, never logged
- **Logs**: Sanitized — no keys in stdout/stderr/journal

---

## 5. State Tracking: `state.json` Fields

### 5.1 Current State Schema (Runtime)

**File**: `modules/api_client.py` → `atomic_write_state()` and `_read_state_document()`

Current fields:
```json
{
  "schema_version": 2,
  "installer_revision": "d-<12hex>",
  "operation_id": "<16hex>",
  "kind": "install|node_add",
  "topology": "aio|multi-node|panel-only",
  "language": "ru|en",
  "answers": { ... },
  "nodes": { "<node-identity>": { ... } },
  "reviewed_digest": "<sha256>|null",
  "checkpoints": { ... },
  "certificate_lineages": { ... },
  "domain_ownership": { ... },
  "routingPreset": "...",
  "routingTemplates": [ ... ],
  "congestionControl": "bbr|cubic"
}
```

### 5.2 Required NetBird Fields

```json
{
  "netbird": {
    "enabled": true,
    "management_url": "https://netbird.example.com:443",
    "network_id": "<uuid>",
    "network_name": "gowave-mesh",
    "panel_group": "gowave-panel",
    "node_group": "gowave-nodes",
    "panel_setup_key_id": "<uuid>",
    "panel_setup_key_expires": "2027-12-03T00:00:00Z",
    "overlay_cidr": "100.64.0.0/10",
    "nodes": {
      "<node-identity>": {
        "overlay_ip": "100.64.1.5",
        "setup_key_id": "<uuid>",
        "setup_key_expires": "2026-12-04T00:00:00Z",
        "peer_id": "<uuid>"
      }
    }
  }
}
```

### 5.3 Migration Strategy

- Add `netbird` object only when `NETBIRD_ENABLED=true`
- Backward compatible: absent = disabled
- Backup/restore includes new fields only on the host whose archive carries the file: Format v1 stores `var/lib/gowave-auto-nginx/state.json` in the Panel archive and only `opt/gowave-node/.env` in the Worker archive (`assets/backup/gowave-backup.sh:48-66`), so a `netbird` block written to Worker state would not be backed up.

---

## 6. Failure Modes

| Failure | Impact | Detection | Recovery |
|---------|--------|-----------|----------|
| **Mgmt server down** | New nodes cannot join; existing mesh persists | `netbird status` shows disconnected; API calls timeout | Deploy HA mgmt (2+ nodes, external PostgreSQL) |
| **Version skew** | Client/server protocol mismatch breaks mesh | `netbird version` vs server version | Pin client version; test upgrades in staging |
| **NAT traversal fails** | Direct P2P fails, relay via mgmt (UDP 3478) | `netbird status --json` shows `relayed: true` | Ensure UDP 3478 open on mgmt; check relay health |
| **PAT token compromised** | Full mgmt API access | Audit logs, unexpected setup keys | Rotate immediately; scope to minimal perms |
| **Setup key leaked** | Unauthorized node join | `netbird peers` shows unknown peer | Revoke key via API; audit peer list |
| **Overlay IP collision** | Routing conflicts with local networks | Rare (100.64.0.0/10 is CGNAT-safe) | Use custom non-overlapping CIDR |
| **Kernel WireGuard missing** | Falls back to userspace (govisor) | `modprobe wireguard` fails | Set `NB_WG_KERNEL_DISABLED=true` |
| **DNS `.netbird.cloud` fails** | Hostnames don't resolve to overlay IPs | `dig host.netbird.cloud` fails | Use overlay IPs directly in config |

---

## 7. Lite Alternative: Static WireGuard Config

If "no public Node port" is the only driver, static WireGuard achieves 90% benefit with 10% complexity.

### 7.1 Per-Node Config (5 lines)

```ini
# /etc/wireguard/wg0.conf (Panel)
[Interface]
PrivateKey = <panel-priv>
Address = 10.200.0.1/24
ListenPort = 51820

[Peer]
PublicKey = <node-pub>
AllowedIPs = 10.200.0.2/32
Endpoint = <node-public-ip>:51820
PersistentKeepalive = 25
```

```ini
# /etc/wireguard/wg0.conf (Node)
[Interface]
PrivateKey = <node-priv>
Address = 10.200.0.2/24
ListenPort = 51820

[Peer]
PublicKey = <panel-pub>
AllowedIPs = 10.200.0.1/32
Endpoint = <panel-public-ip>:51820
PersistentKeepalive = 25
```

### 7.2 Distribution via Existing SSH Bootstrap

```bash
# In ssh_bootstrap_onboard_one() payload for worker:
cat > /etc/wireguard/wg0.conf <<'WG'
<generated config with node-specific keys>
WG
systemctl enable --now wg-quick@wg0
```

### 7.3 Panel Binding Change

```bash
# modules/node.sh configure_node_env()
if [[ -n "${WIREGUARD_OVERLAY_IP:-}" ]]; then
    echo "NODE_API_LISTEN=${WIREGUARD_OVERLAY_IP}:3002" >> /opt/gowave-node/.env
fi
```

### 7.4 Firewall

```bash
# Allow only WireGuard subnet
ufw allow from 10.200.0.0/24 to any port 3002 proto tcp
```

---

## 8. Acceptance Test Cases

| Test Case | Description | Current Suite | NetBird Variant |
|-----------|-------------|---------------|-----------------|
| **AIO-NETBIRD** | All-in-One with NetBird overlay | AIO-INSTALL | New |
| **MN-NETBIRD** | Panel + 2 Workers over overlay | MN-INSTALL | New |
| **PO-NETBIRD** | Panel-only with NetBird mgmt | PO-INSTALL | New |
| **NETBIRD-MGMT-DOWN** | Mgmt server down during node add | N/A | New |
| **NETBIRD-RELAY** | NAT traversal forces relay path | N/A | New |
| **NETBIRD-KEY-ROTATE** | Setup key rotation mid-deployment | N/A | New |
| **NETBIRD-UPGRADE** | Client version upgrade | N/A | New |
| **WIREGUARD-STATIC** | Static WireGuard overlay | N/A | New |

**Podman E2E Requirements**:
- 3 containers: Panel, NetBird Mgmt, Node
- Simulated NAT for relay test
- Mgmt server restart during node add
- Version skew test (pinned client vs newer server)

---

## 9. Effort Estimate

| Phase | Tasks | Estimate (person-days) |
|-------|-------|------------------------|
| **Core Module** | `modules/netbird.sh` (CLI install, service, API helpers) | 5 |
| **Firewall Integration** | `managed.py` policy for overlay CIDR | 2 |
| **Node Binding** | `configure_node_env()` + systemd drop-in for `wt0` | 2 |
| **NGINX Internal Routing** | Stream config for overlay SNI | 1 |
| **SSH Bootstrap Fast Path** | `netbird_ssh_bootstrap_onboard()` | 3 |
| **State Tracking** | `state.json` fields, backup/restore | 2 |
| **Credential Management** | PAT token file, setup key generation, rotation | 3 |
| **Panel Onboarding** | `netbird_onboard_panel()` integration | 2 |
| **Local Node Onboarding** | `netbird_onboard_local_node()` integration | 2 |
| **Worker Onboarding** | Fast path + payload generation | 3 |
| **Acceptance Tests** | 8 new Podman E2E cases | 10 |
| **Documentation** | Operator guide, troubleshooting, upgrade | 3 |
| **Total** | | **~38 person-days** |

---

## 10. Decision Matrix: When Does This Make Sense?

### ✅ Implement If (All Must Be True)

| Criterion | Threshold |
|-----------|-----------|
| **Deployment topology** | Multi-cloud/hybrid (Panel in Cloud A, Nodes in Cloud B/C/On-prem) |
| **Public Node IP** | Unavailable, unstable, or forbidden by policy |
| **Existing NetBird** | Operator already runs NetBird for other infrastructure |
| **Threat model** | Requires WireGuard crypto identity over mTLS |
| **Team expertise** | Has WireGuard/NetBird operational experience |
| **Node count** | ≥ 5 nodes (complexity/benefit ratio favorable) |
| **Budget** | +$5-10/mo for mgmt VPS + ops time acceptable |

### ❌ Do Not Implement If (Any True)

| Criterion | Reason |
|-----------|--------|
| Single-cloud, public IPs available | Current UFW+mTLS sufficient |
| Team lacks NetBird experience | Operational risk too high |
| < 5 nodes | Complexity/benefit unfavorable |
| No dedicated mgmt VPS budget | Infra cost not justified |
| "No public port" is only driver | Static WireGuard is 10x simpler |
| Regulatory audit only | Static WireGuard satisfies zero-public-port |

---

## 11. Conclusion

**Current Architecture Already Achieves**:
- ✅ No public Node API port (UFW DENY except Panel IP)
- ✅ mTLS with SNI verification on control plane
- ✅ Ephemeral SSH keys, no long-lived credentials
- ✅ Secrets never in argv or logs

**NetBird Adds**:
- Automatic NAT traversal for CGNAT/NAT-heavy environments
- Multi-cloud/hybrid single overlay
- Centralized ACL policy via NetBird dashboard
- Audit trail of peer connections

**NetBird Costs**:
- +1 management VPS ($4-8/mo), domain, TLS
- +5 moving parts (mgmt, signal, relay, STUN, CLI)
- PAT token + setup key lifecycle management
- Version coordination (client/server matrix)
- No upstream GoWave integration (overlay only transports bytes)

**Verdict**: **Deferred — Not Recommended for General Release**

**Path Forward**:
1. If operator requests multi-cloud/hybrid → Prototype in `feature/netbird-overlay`
2. If regulatory audit demands zero public control plane → Evaluate static WireGuard
3. If NetBird adds "device enrollment API" matching SSH bootstrap → Re-evaluate
4. Community PR with complete implementation + tests → Review on merits

**Recommendation**: Invest in **static WireGuard config** (distributed via existing SSH bootstrap) as the lightweight alternative for "no public port" requirement. NetBird remains a niche solution for operators who already run it.