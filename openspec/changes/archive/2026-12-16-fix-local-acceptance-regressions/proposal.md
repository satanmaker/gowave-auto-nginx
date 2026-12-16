# Proposal

## Why

The full 4-distribution local acceptance baseline run at commit `211662b` passed `root` (75 passed, 3 host-skipped where `fail2ban` is absent) and `panel-only` Podman E2E (4/4 distros PASS), but exposed regressions and harness parity gaps across `nonroot` (8 FAIL of 4514), `aio` Podman E2E (0/4 PASS), and `multi-node` Podman E2E (0/4 PASS). Resolving these 5 product defects and 6 harness, test-registry, and documentation gaps is required to reach a clean 12/12 local Podman and full unit/CI green gate before executing Live VPS acceptance (task `7.5`) and archiving `add-server-routing` and `add-cascade-routing`.

## What Changes

### Product Fixes
- **Retired-only Cascade Entry protection (`modules/cascade.py`, `modules/api_client.py`)**: Distinguish zero active Entry Cascades with retired `vlessRoute` marks (`not entry_cascades and retired_marks`) from active-Cascade protected mode. Keep fail-closed defaults (`outbounds[0] = BLOCK`, `domainStrategy = "AsIs"`, `sniffing.routeOnly = True`, explicit `BLOCK` rule for retired marks), while allowing UUIDv4 Panel direct credentials (`vlessRoute: "16384-20479"`), Trojan `DIRECT`, and active Exit Trunk users without freezing per-user IDs so newly created or credential-rotated Panel direct users are not permanently blackholed after removing the last Cascade (`MN-REVOKE` on all 4 distributions).
- **Protected-mode `routeOnly` on managed trunk inbounds (`modules/api_client.py`)**: Apply `sniffing.routeOnly = bool(active or protected_mode)` across every managed non-API inbound (`managed_block_tags`) rather than `client_tag_set` alone so protected routing with `trunk_inbound_tags` satisfies `validate_compiled_protected_routing()` (`AIO-SERVER-ROUTING` on all 4 distributions and `TestPodmanServerRouting`).
- **Scoping Remote node compensation cleanup (`gowave-node-auto.sh`)**: Confine geodata refresh unit, script, and state marker deletion inside `compensate_remote_node` to `NODE_HOST_ROOT` (`host_root="${NODE_HOST_ROOT:-/}"`), preventing `TXN-01` from deleting the live AIO host's `/usr/local/lib/gowave-node/geodata_refresh.py` and breaking `AIO-SERVER-ROUTING-NEG` on all 4 distributions.
- **Runtime payload manifest (`packaging/runtime-files.txt`)**: Register `modules/cascade.py`, `modules/cascade_backup.py`, and `modules/cascade_cli.py` in the explicit runtime allow-list (`TestRuntimeDistribution`).
- **Local geodata timer sync tolerance & UFW rollback diagnostics (`modules/node.sh`, `assets/security/firewall_image.py`, `gowave-node-auto.sh`)**: Add bounded retry on transient `GeodataHotReloadUnsupportedError` in `_install_local_geodata_timer_locked` across transient Panel–Node config resyncs, and quiesce `fail2ban` before restoring the UFW/iptables before-image while emitting a normalized ruleset diff on mismatch across all four synchronized copies (`MN-ENV-CONTRACT` on `ubuntu-24.04`).

### Harness, Test & Documentation Fixes
- **Per-topology echo egress allow-list (`tools/podman_e2e/topology.py`)**: Remove the two duplicate shadowing `echo_allow_sources()` definitions in `AioTopology` and `MultiNodeTopology` (restoring `[.10]` for AIO and `[.10, .11]` for Multi-Node), while keeping `[.10..13]` on `PanelOnlyTopology` (`MN-EGRESS` on all 4 distributions, `TestTrafficTopology`, `TestMultiNodeZone`).
- **Local digest-aware image reuse (`tools/podman_e2e/podman.py`)**: Inspect local `RepoDigests` via `podman image inspect` in `Podman.ensure_image()` before calling `podman pull` to prevent anonymous Docker Hub `toomanyrequests` exhaustion in `ENV-01`/`ENV-02`.
- **ACME log truncation & Certbot archive pruning (`tools/podman_e2e/aio.py`)**: Scan the full per-attempt `letsencrypt.log` in `challenged()` (fixing Ubuntu USN-9809-1 P-384 logs exceeding 20 KB), and verify forced renewal by advancing highest archive certificate sequence (`sequence(after[-1]) > sequence(before[-1])`) while asserting exact archive path equality on refusal (`ACME-01`/`ACME-02` on `ubuntu-24.04`/`ubuntu-26.04`).
- **Cascade E2E sync & guaranteed cleanup (`tools/podman_e2e/cascade_e2e.py`)**: Fix `wait_for_node_sync()` response unwrapping (`response` list vs `response.nodes`) and strict `isConnected`/`isXrayRunning` checks, raise post-`domain-change` probe deadline to 60s, wrap `domain-change` in `case_mn_cascade_2server` with a `try...finally:` restore to `host.reality_domain`, and widen `finally:` cleanup of `mn-b` in `case_mn_cascade_2server_neg` (fixing the `debian-12` cascading failures).
- **Restart TLS wait & geodata probe accuracy (`tools/podman_e2e/multi_node.py`, `tools/podman_e2e/server_routing.py`)**: Poll `verify_public_tls_sni` / node peer readiness after `gowave-node.service` restart in `MN-COMPOSED-MIXED` (`ubuntu-24.04`), and verify on-disk `geodata_refresh.py`/unit existence plus explicit SHA refusal (`rc == 1`) in `AIO-SERVER-ROUTING-NEG`.
- **Unit expectations, CLI docs & map regeneration (`tests/test_podman_panel_only.py`, `tests/test_podman_topology.py`, `README.md`, `README.ru.md`, `tests/cases/matrix.yaml`, `docs/PODMAN_E2E.md`, `docs/PODMAN_E2E_DISCOVERY.md`, `docs/TEST_MAP.md`)**: Update expected `panel-only` case lists to include the 4 `PO-CASCADE-*` cases, document `cascade` in paired EN/RU README blocks, refresh stale prose counts, and regenerate `docs/TEST_MAP.md`.

### Out of Scope
- Executing Live VPS acceptance (`add-cascade-routing` task `7.5`).
- Archiving `add-server-routing` and `add-cascade-routing` (happens after this change's local gate passes).
- Introducing new Cascade features beyond regression remediation.

## Capabilities

### New Capabilities
- None.

### Modified Capabilities
- `protocol-profiles`: Retired-only Cascade protection preserving direct Panel user creation/rotation without freezing per-user IDs, and enforcing `sniffing.routeOnly = true` on all managed non-API inbounds including `trunk_inbound_tags` in protected mode.
- `panel-node-integration`: Confining `compensate_remote_node` geodata timer cleanup to `NODE_HOST_ROOT`, tolerating transient Panel–Node resync in `_install_local_geodata_timer_locked`, and quiescing `fail2ban` + reporting normalized diffs on UFW before-image rollback.
- `podman-e2e`: Scoping per-topology echo allow-lists cleanly, avoiding redundant `podman pull` via local digest inspection, handling P-384 full per-attempt ACME logs and 6-cert archive pruning, and synchronizing node/TLS readiness with guaranteed `finally:` cleanup across Cascade and restart cases.
- `release-artifacts`: Keeping `packaging/runtime-files.txt` and paired EN/RU CLI documentation (`README.md`, `README.ru.md`) complete for shipped Cascade modules and subcommands.

## Impact
- **Product code**: `modules/cascade.py`, `modules/api_client.py`, `modules/node.sh`, `gowave-node-auto.sh`, `assets/security/firewall_image.py`, `packaging/runtime-files.txt`.
- **Podman E2E harness**: `tools/podman_e2e/topology.py`, `tools/podman_e2e/podman.py`, `tools/podman_e2e/aio.py`, `tools/podman_e2e/cascade_e2e.py`, `tools/podman_e2e/multi_node.py`, `tools/podman_e2e/server_routing.py`.
- **Tests & Docs**: `tests/test_api_client.py`, `tests/test_cascade.py`, `tests/test_cascade_lifecycle.py`, `tests/test_podman_server_routing.py`, `tests/test_server_routing_lifecycle.py`, `tests/test_firewall.py`, `tests/test_podman_panel_only.py`, `tests/test_podman_topology.py`, `tests/cases/matrix.yaml`, `README.md`, `README.ru.md`, `docs/PODMAN_E2E.md`, `docs/PODMAN_E2E_DISCOVERY.md`, `docs/TEST_MAP.md`.
