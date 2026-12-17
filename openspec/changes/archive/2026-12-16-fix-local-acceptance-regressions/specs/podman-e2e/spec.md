# Spec Delta: Podman E2E

## ADDED Requirements

### Requirement: Per-topology echo egress allow-lists stay scoped to declared nodes
The echo fixture allow-list MUST expose only the declared egress addresses of each topology: `[.10]` for `AioTopology`, `[.10, .11]` for `MultiNodeTopology`, and `[.10, .11, .12, .13]` for `PanelOnlyTopology` with dynamic Cascade nodes.

#### Scenario: Basic AIO and Multi-Node topologies reject unowned egress IPs
- **WHEN** `AioTopology.echo_allow_sources()` or `MultiNodeTopology.echo_allow_sources()` is evaluated
- **THEN** AIO returns only `[data_target_ip]` and Multi-Node returns only `[data_target_ip, data_node_ip]`, while `PanelOnlyTopology` retains `[.10..13]` for Cascade cells

### Requirement: Local Podman image reuse avoids redundant registry pulls
Before executing `podman pull` in `Podman.ensure_image()`, the harness SHALL inspect local Podman image digests and skip the network pull whenever the pinned digest is already present in the rootful store.

#### Scenario: Cached pinned digest skips Docker Hub pull
- **GIVEN** the distribution's pinned `repo@sha256:...` digest is loaded in local Podman storage
- **WHEN** `ENV-01` or `ENV-02` invokes `ensure_image()`
- **THEN** local `podman image inspect` satisfies the digest check without invoking `podman pull`

### Requirement: ACME renewal evidence handles full per-attempt logs and archive pruning
`ACME_RENEWAL_SCRIPT` MUST scan the full per-attempt `letsencrypt.log` for HTTP-01 challenge lines rather than slicing the last 20,000 characters, and archive verification MUST compare highest certificate sequence numbers when Certbot >= 2.3.0 prunes `/etc/letsencrypt/archive` at six certificates while preserving exact archive path lists on failure.

#### Scenario: P-384 Certbot debug logs and 6-certificate archive pass ACME-01 and ACME-02
- **WHEN** a renewal produces debug logs exceeding 20 KB or renews after the archive already holds 6 pruned certificates
- **THEN** challenge detection finds the HTTP-01 line in the full log and issuance asserts `sequence(after[-1]) > sequence(before[-1])`

### Requirement: Cascade and restart Podman cases synchronize readiness and restore host state
`wait_for_node_sync()` MUST reject malformed or unready node payloads (`response` list or `response.nodes`) instead of passing vacuously, Cascade domain changes MUST restore `host.reality_domain` and `mn-b` inside `finally:` cleanup, `MN-COMPOSED-MIXED` MUST poll Node TLS readiness after service restart, and `AIO-SERVER-ROUTING-NEG` MUST verify on-disk geodata assets and explicit `rc == 1` SHA refusal.

#### Scenario: Transient domain-change or node-restart failure cleans up and avoids races
- **WHEN** `MN-CASCADE-2SERVER`, `MN-CASCADE-2SERVER-NEG`, `MN-COMPOSED-MIXED`, or `AIO-SERVER-ROUTING-NEG` runs across all four distributions
- **THEN** post-mutation probes wait up to bounded readiness deadlines, `finally:` restores panel/REALITY domain and removes temporary Cascades on failure, and geodata probes verify on-disk files and exit-1 SHA errors
