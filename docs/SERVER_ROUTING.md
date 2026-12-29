# Server Routing Policy Guide

**English** | Canonical component, server and domain names follow the [bilingual glossary](GLOSSARY.md).

Server routing controls outbound destination decisions inside Xray-core on each GoWave Node independently of NGINX SNI routing and client subscription templates. It supports an explicit geographic whitelist (`off`, `RU`, `CN`, `IR`) plus custom domain and IP allow/block rules, and works both on standalone Nodes and as the single per-node policy across Cascade routes.

Apply and rollback use the Panel server's local management token, not the administrator's password
or subscription token. Keep `/var/lib/gowave-auto-nginx/credentials.env` on the Panel server only.
If management access fails, restore it before retrying. Do not copy the file to a Node.

## 1. Geographic Whitelist Catalogue

Geographic presets mirror the destination conditions of the v2rayNG whitelist templates without copying client-side LAN, DNS, BitTorrent, or UDP/443 actions. On an ordinary standalone Node with only `DIRECT` and `BLOCK` outbounds, matched and unmatched allowed destinations both egress from that Node; the setting is still persisted so future Cascade links share the same node policy.

| Preset | Domain conditions (`DIRECT`) | IP condition (`DIRECT`) | Notes |
| --- | --- | --- | --- |
| `off` | — | — | No geographic local exceptions; mandatory SSRF/BitTorrent blocks remain active. |
| `RU` | `domain:ru`, `domain:su`, `domain:xn--p1ai`, `domain:xn--p1acf`, `domain:xn--80asehdb`, `domain:xn--c1avg`, `domain:xn--80aswg`, `domain:xn--80adxhks`, `domain:moscow`, `domain:xn--d1acj3b`, `geosite:category-ru` | `geoip:ru` | Domain suffixes match label boundaries (for example `example.ru` and `a.example.ru`, not `example.ru.test`). Added for domain coverage, not as a CPU optimization promise. |
| `CN` | `geosite:cn` | `geoip:cn` | No extra domain suffixes or client `proxy` exceptions are added. |
| `IR` | `domain:ir`, `geosite:category-ir` | `geoip:ir` | Preserves `domain:ir` (label-boundary suffix, not bare substring `ir`); no extra suffixes. |

Domain and IP rules are emitted as **separate** rules (logical OR, never combined with logical AND in one rule). Standard managed profiles also block `geosite:category-ads-all` ahead of any user `DIRECT` or Trunk allowance, regardless of whether the geographic preset is `RU`, `CN`, `IR`, or `off`.

## 2. Custom Rule Grammar & `--rules-file` JSON Schema

Custom rules supplement the selected preset in first-match-wins order:

1. Preserved internal Node API rule (`GOWAVE_NODE_API_INBOUND -> GOWAVE_NODE_API`).
2. Mandatory `geoip:private` SSRF block (covers local, link-local, CGNAT and NAT64 ranges in the pinned GeoIP Lite dataset) and `bittorrent` protocol block (`BLOCK`).
3. Standard `geosite:category-ads-all`, `blockDomains`, and `blockIps` across managed client inbounds and Trunk payload inbounds (`BLOCK`).
4. Local `DIRECT` domain rule (preset domains + `directDomains`).
5. Local `DIRECT` IP rule (preset IPs + `directIps`).
6. Default route (`DIRECT` on ordinary Nodes; explicit Cascade Trunk / direct permissions on Cascade entry Nodes with `BLOCK` as default outbound).

When any policy or Cascade protected mode is active, the compiler sets `routing.domainStrategy` to `"AsIs"` (otherwise `"IPIfNonMatch"`). All managed non-API inbounds always use `sniffing.routeOnly: true` with `destOverride: [http, tls, quic]` (no server-side `fakedns`), regardless of whether the policy is `off`. `DIRECT.settings.finalRules` contains only the operator's custom `blockIps` (and is omitted entirely when there are none); the built-in Freedom protection of private ranges applies after DNS without any `dialerProxy`.

### Accepted Rule Syntax

- **Domains (`directDomains`, `blockDomains`)**:
  - Allowed prefixes only: `domain:<name>` (suffix match at label boundary) and `full:<name>` (exact domain match).
  - Names are normalized to lowercase, at most one trailing dot is stripped, and IDN labels are converted to ASCII punycode (for example `domain:рф` -> `domain:xn--p1ai`). Single-label TLDs such as `domain:ru` are valid.
  - Rejected: bare substrings (`ir`), regular expressions (`regexp:`), arbitrary `geosite:`/`ext:`/`keyword:` tokens, URLs, ports, wildcards (`*`), empty labels (`..`), and IP literals.
- **IPs and CIDRs (`directIps`, `blockIps`)**:
  - Literal IPv4/IPv6 addresses and strict CIDR prefixes (`strict=True`; non-zero host bits such as `198.51.100.5/24` are rejected).
  - Single IP addresses are canonicalized to `/32` or `/128` and deduplicated against equivalent CIDR entries.

### `--rules-file` Format

The file passed to `--rules-file` must be a regular UTF-8 JSON file at most **1 MiB** in size, with no duplicate JSON keys and at most **10,000** rule entries total:

```json
{
  "directDomains": ["domain:example.ru", "full:api.example.test"],
  "directIps": ["198.51.100.10/32"],
  "blockDomains": ["domain:ads.example.test"],
  "blockIps": ["203.0.113.0/24"]
}
```

- Only the four camelCase keys `directDomains`, `directIps`, `blockDomains`, and `blockIps` are accepted; unknown keys or `null` values are rejected.
- An omitted key preserves that list from the node's existing policy; an explicit empty array `[]` clears that list.

## 3. Security & DNS Boundaries

- **Name recognition boundaries**: A domain rule can match a name the client supplied as its destination or one recognized by Xray sniffing on a managed non-API inbound (`routeOnly: true`, `destOverride: [http, tls, quic]`, `metadataOnly: false`, no server `fakedns`). Sniffing reads the HTTP/1.x `Host` header, the TLS ClientHello SNI, and the SNI carried in a decryptable QUIC Initial packet; encrypted application data, HTTP/2 cleartext without a readable header, unknown protocols, and requests without a recognized name have no sniffed domain and match only IP/port conditions of the original destination. The compiler never performs DNS resolution merely to evaluate a domain rule, does not touch the service API inbound or its rules/outbounds, and refuses a managed inbound that uses non-standard server FakeDNS instead of silently removing it; client DNS/FakeDNS templates are not modified. Whether a name matches a preset or custom list does not prove that the destination IP belongs to that domain.
- **Forged SNI / Host header risk**: Domain-based local `DIRECT` exceptions match the hostname presented by the client or recognized by sniffing (`routeOnly: true` preserves the original target address without replacing it). A client can present an allowed domain name (such as a `RU` domain) while connecting to an unrelated public IP and trigger local `DIRECT`. Server routing is a convenience policy, not isolation against untrusted clients.
- **Remote DNS resolution limitation**: When a domain request is forwarded over a VLESS Trunk without local resolution, DNS resolution happens on the Exit Node. A `blockIps` rule configured only on an entry Node cannot block the IP resolved remotely at Exit; enforce IP blocks on the Exit Node as well.
- **Independent Server DNS (`serverDns`)**: Built-in Xray DoH resolution for user traffic (`gowave-auto.sh dns`, menu option `d`) reuses the exact domain lists from `SERVER_ROUTING_PRESETS` (`domains` only, never `ips`) while remaining completely independent of whether the server-routing geo whitelist is enabled or which preset it uses. Managed DoH sets `DIRECT.streamSettings.sockopt.domainStrategy = "ForceIP"` so Freedom resolves strictly through Xray's isolated DoH groups without falling back to OS DNS, while VLESS Trunks keep `targetStrategy: "AsIs"` and resolve their own `exit_dial_address` independently. When a client already resolved a domain locally and sent a literal IP address, server DNS cannot replace that earlier client-side DNS lookup.

### Checking where a request was resolved

Compare the DNS receiver's source and the destination's observed egress for the **same fresh name**. A cached answer can otherwise make a successful transfer look like a missing DNS request.

| Request | Expected observation |
| --- | --- |
| Standalone Node or an allowed local exception on the Entry | Only that Node resolves the destination and connects to it. |
| Allowed Cascade path, including a shared Entry | Only the selected Exit resolves the destination. A lookup of the Exit's own address by the Entry is not a lookup of the user's destination. |
| Unknown or retired route mark on a protected Entry | No request reaches the destination or either resolver for that name. Check a permitted route separately to rule out an outage. |
| Domain on a block list | No resolution or delivery. For a blocked IP returned by DNS, resolution may succeed but delivery must not. Removing custom entries does not remove built-in protections. |

In `system` mode, the managed DNS block and `ForceIP` are absent; do not expect an isolated DoH group. Regional DNS can use the secondary server in its own group but must not fall through to another group or plaintext DNS. An empty required group is a configuration error, not a request for system DNS. A failed Trunk must not turn a remote route into a local connection.

## 4. `state.json.serverRouting` Schema & Examples

Node policies are stored additively in `/var/lib/gowave-auto-nginx/state.json` under the top-level `serverRouting` object keyed by **Node UUID** (including `localNodeUuid` for All-in-One deployments). Secrets, private keys, and SSH credentials are never stored in `serverRouting`.

### Entry Fields (`version: 1`)

| Field | Type | Description |
| --- | --- | --- |
| `version` | `integer` (`1`) | Schema version of the `serverRouting` entry. |
| `preset` | `string` | `"off"`, `"RU"`, `"CN"`, or `"IR"`. |
| `directDomains` | `string[]` | Canonical custom `domain:` / `full:` local `DIRECT` rules. |
| `directIps` | `string[]` | Canonical custom CIDR `DIRECT` rules (`/32`, `/128`, or prefix). |
| `blockDomains` | `string[]` | Canonical custom `domain:` / `full:` `BLOCK` rules. |
| `blockIps` | `string[]` | Canonical custom CIDR `BLOCK` rules (also enforced in `DIRECT.settings.finalRules`). |
| `profileUuid` | `string` | Active Config Profile UUID bound to this Node. |
| `geodataSource` | `string` | Aggregate record of active geodata sources (for example `"XTLS/Xray-rules-dat + Loyalsoldier/v2ray-rules-dat"`); live status derives per-provider details from the v2 manifest. |
| `geodataRelease` | `string` | Recorded provider releases (for example `"20261227220010/202612290344"` or `unknown` parts). |
| `geodataPublishedAt` | `string` | Legacy release timestamp when recorded, or `""`. |
| `geositeSha256` | `string` | 64-char lowercase hex SHA-256 of active `geosite.dat`, or `""`. |
| `geoipSha256` | `string` | 64-char lowercase hex SHA-256 of active `geoip.dat`, or `""`. |

### Example (`state.json` excerpt)

```json
{
  "schemaVersion": 2,
  "localNodeUuid": "7ab001f2-5a5d-4801-8733-ba35843f4d0b",
  "profileUuid": "d394482f-0d76-44cc-b84e-feb6b8d26775",
  "nodes": [
    {
      "uuid": "4e12f1a0-1111-4222-8333-444455556666",
      "name": "edge-de-01",
      "address": "198.51.100.20",
      "port": 3002,
      "profileUuid": "8c2d9a10-2222-4333-8444-555566667777"
    }
  ],
  "serverRouting": {
    "7ab001f2-5a5d-4801-8733-ba35843f4d0b": {
      "version": 1,
      "preset": "RU",
      "directDomains": ["full:api.example.test"],
      "directIps": [],
      "blockDomains": [],
      "blockIps": ["203.0.113.50/32"],
      "profileUuid": "d394482f-0d76-44cc-b84e-feb6b8d26775",
      "geodataSource": "Loyalsoldier/v2ray-rules-dat",
      "geodataRelease": "202612142204",
      "geodataPublishedAt": "2026-12-14T22:04:00Z",
      "geositeSha256": "338ee3a952623c7e8d62e59ee1076bb43f645a124fac749a8e0e66d8687ba196",
      "geoipSha256": "51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013"
    },
    "4e12f1a0-1111-4222-8333-444455556666": {
      "version": 1,
      "preset": "off",
      "directDomains": [],
      "directIps": [],
      "blockDomains": ["domain:ads.example.test"],
      "blockIps": [],
      "profileUuid": "8c2d9a10-2222-4333-8444-555566667777",
      "geodataSource": "Loyalsoldier/v2ray-rules-dat",
      "geodataRelease": "202612142204",
      "geodataPublishedAt": "2026-12-14T22:04:00Z",
      "geositeSha256": "338ee3a952623c7e8d62e59ee1076bb43f645a124fac749a8e0e66d8687ba196",
      "geoipSha256": "51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013"
    }
  }
}
```

## 5. Geodata Delivery, Daily Refresh, and Upstream UI/CLI Limits

Full `geosite.dat` and `geoip.dat` are supplied from two named pinned releases with mode `0644` and an adjacent `geodata-manifest.json` (`schemaVersion: 2`) in `/opt/gowave-node`:

| File | Source | Pinned release | Download artifact |
| --- | --- | --- | --- |
| `geoip.dat` | `XTLS/Xray-rules-dat` (GeoIP Lite) | `20261227220010` | `geoip-lite.dat.gz` (gzip; archive and unpacked SHA-256 both verified) |
| `geosite.dat` | `Loyalsoldier/v2ray-rules-dat` | `202612290344` | `geosite.dat` |

- **Manifest v2**: `{"schemaVersion": 2, "geoip": {"source": "XTLS/Xray-rules-dat", "release": "20261227220010", "sha256": "<geoip.dat>"}, "geosite": {"source": "Loyalsoldier/v2ray-rules-dat", "release": "202612290344", "sha256": "<geosite.dat>"}}`. Legacy v1 manifests (`version: 1`, single source/release and `geoipSha256`/`geositeSha256`) remain readable during migration; mixed or unknown schemas are rejected.
- **Lite vs geolocation**: the pinned `XTLS/Xray-rules-dat` GeoIP **Lite** build carries named service sets alongside `private` (35 subnets including NAT64); `ru`, `cn`, and `ir` are address sets equivalent to Xray's `in-ru`, `in-cn`, and `in-ir` (hosted/anycast networks included), not strict country geolocation. The pinned Loyalsoldier GeoSite supplies the domain categories (`category-ads-all`, `category-ru`, `cn`, `category-ir`). Neither dataset is a geolocation oracle: matching a preset name never proves the physical country of a destination or client.
- **Updated pair with Xray prefix**: Xray's own downloader prepends the 3-byte `12 01 00` guard when it replaces a `.dat` file. The installer and backup validator accept such a pair without comparing it to the initial pinned hashes (`release: null` when the release is unknown), and a repeat install never downgrades it back to the pinned pair. A fresh pinned download verifies both archives and unpacked hashes in scratch before either `.dat` is published; a missing, corrupt or mismatching second file leaves the previous pair untouched.
- **Standard advertising block**: Managed Config Profiles include `geosite:category-ads-all` (`BLOCK`) ahead of user `DIRECT` or Trunk rules, including when `preset` is `"off"` or after `routing disable`. Existing managed Nodes adopt the updated standard explicitly via `gowave-auto.sh node reapply <node>`; upgrading the Panel does not perform a hidden fleet-wide restart.
- **Xray-native daily schedule**: Managed profiles configure `geodata.cron`, `geodata.assets` and `geodata.outbound`; Xray downloads and reloads both `.dat` files itself, with `log.access: none` and `loglevel: info` (unless debug). The schedule uses `CRON_TZ=UTC <minute> <hour> * * *` derived from the node UUID: `01:00–03:59 UTC` for nodes whose `geodata.outbound` is `DIRECT`, `04:00–06:59 UTC` for nodes using a Cascade trunk. The minute is the first 8 bytes of SHA-256 of the canonical node UUID (big-endian) modulo 180; adding a node never changes another node's slot. For a new node the profile receives the final schedule right after `associate_node` (`finalize_profile_geodata`), before the remote deployment starts.
- **`geodata.outbound`**: an exact tag from the node's own outbounds. A previously chosen permitted trunk is kept; otherwise the lexicographically first permitted trunk is selected. Without a trunk, the node's own `DIRECT` (Freedom) is used. Absent tags, `BLOCK`, API tags and outbound cycles are refused.
- **Operator opt-out**: the legacy `gowave-geodata-refresh.timer`/`.service`, executor and `routing refresh-data` command are removed. If an operator had disabled the legacy timer before migration, `node reapply` preserves that choice by omitting the `geodata` schedule block.
- **Removed commands**: `gowave-auto.sh routing refresh-data` (and `--release`) is no longer part of the CLI, menu or help; invoking it exits non-zero without changing geodata, manifest or `rw-core`.
- **Upstream Panel UI limits**: the GoWave Panel Xray editor's "Load from GitHub" button and node-update dialog manage Node/Xray binaries, not the `.dat` schedule. Manual `GEOIP_URL`/`GEOSITE_URL` or custom `geodata.assets` in a profile are not part of the managed standard.

## 6. Target-Node Verification, Trusted SSH Access, and Lifecycle Preservation

- **Pre-PATCH target verification and runtime readback**:
  - Every managed profile update validates the compiled candidate on the target Node before sending `PATCH /api/config-profiles/{uuid}`: it resolves `XRAY_LOCATION_ASSET` from the Node systemd unit/drop-ins or `.env`, checks `.dat` file permissions and all eight required categories (`geosite: category-ads-all`, `category-ru`, `cn`, `category-ir`; `geoip: private`, `ru`, `cn`, `ir`), verifies that `geodata.assets` match the pinned two-provider pair, and executes `rw-core run -test` in the service asset environment. A fresh All-in-One install runs the same eight-category check and `rw-core run -test` on the compiled local profile before its first activation, including `preset=off`.
  - After `PATCH`, the controller verifies runtime convergence via `/run/gowave-node/connection.json` and Unix HTTP `GET /internal/get-config` (`rw-core` live PID, active `gowave-node.service`, normalized routing/outbounds/sniffing/cron/loglevel, and zero post-cursor geodata/config errors) without exposing tokens or secrets on argv or stdout. If readback fails during `node reapply`, the pre-PATCH profile snapshot is restored automatically.
- **One-shot trusted SSH vs local Node checks**:
  - Local All-in-One Nodes (for `install` and `gowave-auto.sh node reapply <local-node>`) are verified and migrated directly on the host without SSH.
  - Remote Nodes require non-interactive trusted SSH (`BatchMode=yes`, `StrictHostKeyChecking=yes`, pre-pinned `known_hosts` host key, optional `--ssh-user`, `--ssh-port`, `--ssh-key`). Leading `-` values on host, user, key path, or release tag are rejected before any SSH call, and no persistent temporary SSH key is written or left on the Node after onboarding/reapply finishes.
  - `panel-only` hosts require neither `rw-core`/`.dat` assets nor `gowave-geodata-refresh.timer`.
- **Core version compatibility**:
  - Geographic presets (`RU`, `CN`, `IR`) strictly require the pinned Xray core (`v26.12.22`) on the target Node and refuse unpinned/`latest`/foreign binaries before `PATCH`.
  - With `preset: "off"`, explicit `XRAY_SERVER_VERSION=latest` remains supported as long as the actual installed `rw-core` validates the standard profile (including `geosite:category-ads-all`) via `rw-core run -test`.
- **Explicit migration and lifecycle preservation**:
  - `gowave-auto.sh node reapply <node>` migrates a legacy managed profile to the current standard (`geosite:category-ads-all`, `geoip:private`, daily `CRON_TZ=UTC` `geodata.cron`, `geodata.assets`, `geodata.outbound`, `log.loglevel: "info"`, `sniffing.routeOnly: true`, `DIRECT.finalRules` only for custom `blockIps`) while preserving all existing inbound tags/keys/certificates, client permissions, cascade rules, and `state.json.serverRouting` policy. Profiles shared with multiple Nodes, custom unmanaged profiles, or managed inbounds with non-standard server FakeDNS are refused before `PATCH`.
  - Repeated `install`, two-phase `node add`, `domain-change`, `uninstall`/`node remove` cleanup, and Panel channel updates preserve existing routing policies and any newer refreshed geodata release without silently overwriting custom rules or restarting unrelated Nodes.
- **Legacy timer cleanup and backup coordination**:
  - Fresh installs create no geodata timer/service/executor; `node reapply`, rollback and uninstall remove any legacy `gowave-geodata-refresh.timer`/`.service`, executor file and `timer-initialized` sentinel. Manual opt-out is preserved by omitting the schedule block during migration.
  - `gowave-backup.sh` still refuses node backup or restore when a legacy `journal.json` holds a pending `PUBLISHED` or `ROLLBACK_PENDING` transaction, and never re-enables a legacy disabled timer during restore.

## 7. Routing CLI Contract and Crash Recovery

- **Subcommands**:
  - `gowave-auto.sh routing status <node> [--json]`: Read-only command that does not require root when `state.json` and `journal.json` are readable. If either file is unreadable (e.g. `0600` under a non-root caller) or corrupt, it exits `1` (emitting `{"status": "unreadable", ...}` under `--json`) instead of masquerading as `off`. Output shows policy lists, separate advertising block status (`geosite:category-ads-all`), and geodata metadata marked `live` (local manifest readback) or `stored` (Panel state snapshot).
  - `gowave-auto.sh routing set <node> --preset <off|RU|CN|IR> [--rules-file <path>] [--ssh-user <user>] [--ssh-port <port>] [--ssh-key <path>] [--yes]`
  - `gowave-auto.sh routing disable <node> [--ssh-user <user>] [--ssh-port <port>] [--ssh-key <path>] [--yes]`
  - Removed: `routing refresh-data` and `--release` are refused as unknown CLI input (exit `2`) without mutating state.
  - Argument validation runs before root and lock checks and exits `2` on invalid input. Privilege errors (`root`, `sudo`, `su -`) exit `1` before acquiring the lock.
- **Transactional recovery (`SERVER_ROUTING_*`)**:
  - Every `routing set` and `routing disable` captures `before-profile.json` and `before-state.json` under `/var/lib/gowave-auto-nginx/recovery/server-routing-<tx_id>` (`0700`) and journals `SERVER_ROUTING_PREPARED` -> `SERVER_ROUTING_APPLYING` -> `SERVER_ROUTING_VERIFYING` -> `SERVER_ROUTING_COMMITTED`.
  - If PATCH or runtime readback fails during CLI execution, `rollback_server_routing` restores the Panel profile and `state.json` and verifies runtime readback on the target Node (`rollback_sides: {"node": "ROLLED_BACK", "api": "ROLLED_BACK"}` -> `SERVER_ROUTING_ROLLED_BACK`).
  - If the host reboots mid-transaction, `recover --boot-provision` restores the Panel profile and `state.json` once the Panel is healthy; if a remote Node lacks SSH access during unattended boot recovery, `rollback_sides.node` remains `"PENDING"` in `SERVER_ROUTING_ROLLBACK_REQUIRED`, active `server-routing-*` snapshots are exempt from `prune_snapshots`, and mutating operations refuse until recovery completes.

## 8. Backup and Restore Format v1

- **Strict scope separation**:
  - **Panel archive (`--type panel`)**: includes `gowave.db` (mandatory), Panel `.env`, managed NGINX configs, Let's Encrypt trees, and `state.json` (with `serverRouting` when present), never remote Node geodata files.
  - **Node archive (`--type node`)**: includes `opt/gowave-node/.env` (mandatory, regular file with a non-empty `SECRET_KEY`), optional `opt/gowave-node/geosite.dat` + `opt/gowave-node/geoip.dat` (`0644`), and optional `opt/gowave-node/geodata-manifest.json` (`0644`, v2 or legacy v1, only when its hashes match the `.dat` pair or a prefixed Xray-updated pair matches with `release: null`). Legacy `.env`-only Node archives remain valid. The `.dat` pair and manifest are read twice for up to three bounded attempts; a mismatch, mixed schema, one-file pair, or replacement between reads refuses the backup without publishing a mixed archive.
- **Pre-stop validation (`cmd_restore`)**:
  - **Panel scope**: runs `PRAGMA integrity_check` and SQLite schema introspection (`PRAGMA table_info(config_profiles)` for `uuid, name, config` and `PRAGMA table_info(nodes)` for `uuid, name, active_config_profile_uuid`), checks archived DB against archived `state.json` (or preserved live `state.json` if omitted; logs unmanaged geodata-dependent profiles without inventing policy if both are absent), and verifies local `.dat` + referenced categories **only** when restoring an All-in-One deployment with a geodata-dependent local Node profile. Remote Nodes on `panel-only` or `multi-node` emit a warning about unverified remote readiness without failing locally or opening hidden SSH.
  - **Node scope**: requires a regular `.env` with non-empty `SECRET_KEY`, validates `.dat` pairing and manifest SHA-256 checksums without requiring Panel SQLite or `state.json`, warns without forging a manifest when `.dat` files lack `geodata-manifest.json`, and checks all eight categories with `rw-core run -test` when installed. Both backup and restore acquire `/var/lib/gowave-node/geodata-refresh/geodata.lock`, refuse while a local geodata refresh transaction is `PUBLISHED` or `ROLLBACK_PENDING`, preserve manual timer opt-out (never re-enabling `gowave-geodata-refresh.timer`), and restore rollback returns the previous presence of `.env`, `state.json`, `.dat` and manifest files (removing files the target did not have before). Restore traps `INT`, `TERM` and `HUP` after the snapshot and rolls back to that snapshot instead of leaving a partial apply; completion clears the trap before printing success.




