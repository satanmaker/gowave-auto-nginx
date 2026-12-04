# Design

## Context

The manual All-in-One check used a Vision certificate and an amended active profile. The operator reported working subscription traffic before and after updating the Panel and Node. This confirms feasibility on that host, not the default certificate selection, Worker provisioning, or exact post-update versions. The installer already records selected ACME lineages; its renewal hook currently reloads NGINX.

## Goals / Non-Goals

**Goals:** One default Hysteria2 inbound per newly installed traffic node, backed by authenticated client transfer and verified rollback; no dependency on Vision.

**Non-Goals:** A separate daemon, HTTP/3 website or cover, new DNS names, automatic migration on binary update, or changes to Node API exposure.

## Decisions

- **Adapt the reference inbound, not its installer.** Use the [3x-ui reference profile](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/assets/inbounds/managed.py#L46) for native Hysteria2 version 2, TLS ALPN `h3`, `rejectUnknownSni: true`, `oneTimeLoading: false` and initial `udpIdleTimeout: 60`. Replace the reference's REALITY identity with the primary identity below and let GoWave populate individual credentials. Do not copy its SQLite adapter, Unix socket or HTTP/3 cover routing. Retain required attribution if any source text is reused.

- **Use the primary identity.** Local uses the existing Panel hostname and its selected primary certificate; Worker uses its public transport hostname and its own selected primary certificate. Share the existing lineage on that host, not the key across hosts. Verify SAN, key access and selected lineage before enabling; never fall back to Vision or issue it as a side effect. Do not add a hostname prompt.
- **Expose only the new transport.** The Node-supervised Xray terminates QUIC/TLS on UDP/443 on enabled address families. NGINX retains TCP/443 and the existing routing. Preflight detects an occupied UDP endpoint before mutation. Keep the existing rules for management and SSH; no managed UDP rule on Panel-only.
- **Publish only an owned endpoint.** Use the node's active profile, existing squad membership flow and one Host per inbound. Use per-user credentials already delivered by the Panel, never a shared password. Preserve existing UUIDs and journal profile, associations, Host, firewall and renewal-related changes. Do not report readiness on a computed config alone.
- **Renew through the established certificate lifecycle.** Keep HTTP-01 and the selected primary lineage. The [pinned Xray TLS loader](https://github.com/XTLS/Xray-core/blob/v26.11.9/transport/internet/tls/config.go#L97) periodically rereads file-backed certificates with `oneTimeLoading: false`; with `ocspStapling: 0` its interval is 3600 seconds, not one read per handshake. Keep the existing NGINX hook and do not add a restart. Verify access to the renewed files and that a fresh external QUIC connection sees the new certificate within one reread interval plus probe allowance. Treat a failed reread as a failed acceptance check, not as evidence for an unspecified refresh mechanism.
- **Scope the default to new nodes.** Preserve the inventory of existing nodes during ordinary update, resume and edge repair. A supported backup/restore preserves an already-provisioned Hysteria2 configuration; do not make a new member mandatory in old archives. Existing deployments without Hysteria2 need a separately designed explicit migration.

## Risks / Trade-offs

- UDP can be blocked outside the server even when the local rule is correct. Verify a client from outside and do not claim CDN support.
- A valid subscription can still point to an inactive listener or carry unusable credentials. Verify the applied profile, the client transfer and rejection after revocation.
- Tooling assumes TCP or four base transports in several places. Key counts and evidence to the selected node inventory and protocol; keep Vision combinations and no-bypass controls intact.

## Migration Plan

Land as the default for new node installation only. On failure restore prior owned configuration, certificate references, Panel graph and firewall, preserving unrelated resources. Binary-only updates keep the existing enabled or absent state.
