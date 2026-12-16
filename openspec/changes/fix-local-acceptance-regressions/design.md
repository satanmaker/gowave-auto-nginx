# Design

## Context

See `proposal.md` for motivation and scope. All findings below come from the full 4-distribution baseline executed at commit `211662b`:
- `root` (`gsudo python3 tests/run_ci.py --suite root`): **75 PASS, 0 FAIL, 3 skipped** (`TestFail2banJailOnAHost`, host lacks `fail2ban`).
- `nonroot` (`python3 tests/run_ci.py --suite nonroot --workers 4`, unsandboxed): **4500 PASS, 8 FAIL, 0 ERROR, 6 skipped** across 589 classes.
- `panel-only` Podman E2E (`matrix-6df189b88cb944319e6d6d1cef9b2b92`): **4/4 PASS** (12 PASS, 2 `NOT_APPLICABLE` per distribution).
- `aio` Podman E2E (`matrix-c5477fd0d6b04e3283a8393b256da7dc`): **0/4 PASS** (`AIO-SERVER-ROUTING` and `AIO-SERVER-ROUTING-NEG` failed on all 4 distributions; `ACME-01` and `ACME-02` + `REQUIRED-GROUP` failed on `ubuntu-24.04` and `ubuntu-26.04`).
- `multi-node` Podman E2E (`matrix-d5028a96f41945769001873e6a114d03`): **0/4 PASS** (`MN-EGRESS`, `ENV-01`/`ENV-02`, and `MN-REVOKE` + `REQUIRED-GROUP` failed across all/3+ distributions; `debian-12` hit a cascading failure from `MN-CASCADE-2SERVER`; `ubuntu-24.04` also hit `MN-ENV-CONTRACT` and `MN-COMPOSED-MIXED`).

Constraints from `AGENTS.md`:
- `set -Eeuo pipefail`, `bash -n`, and `shellcheck --severity=error` on all shell files.
- Parity across all four synchronized copies of `assets/security/firewall_image.py` (`gowave-node-auto.sh:1225, 3516, 7855`) proven with exact `grep -c` match counts.
- Canonical vocabulary only (never `bridge`, `мост`, `master`, `worker`, `узел`).
- Podman E2E acceptance matrices share a 4-subnet `/24` pool and must run strictly one `--all-distributions` matrix at a time with no working-tree edits during a matrix run.

## Goals / Non-Goals

**Goals:**
- Resolve all 5 real product defects exposed at `211662b` without weakening any security invariant (fail-closed `BLOCK`, `AsIs`, `routeOnly`, non-collision of `vlessRoute` marks, `NODE_HOST_ROOT` isolation).
- Eliminate the 6 harness, test-registry, and documentation parity failures so `nonroot`, `integration`, `root`, and all three 4-distribution Podman E2E matrices (`panel-only`, `aio`, `multi-node`) pass cleanly on commit.

**Non-Goals:**
- Changing Cascade 5-transport/bipartite semantics, quota behavior, or Live VPS runner logic (`add-cascade-routing` task `7.5`).
- Running Live VPS acceptance or archiving `add-server-routing` / `add-cascade-routing` within this change.

## Decisions

### 1. Retired-only Cascade Entry protection (`modules/cascade.py`, `modules/api_client.py`)
- **Problem**: `compile_entry_cascade_profile()` (`modules/cascade.py:759-774`) sets `protected_mode = bool(entry_cascades or retired_marks)`. After removing the last Cascade on a node, `entry_cascades == []` while `retired_marks` remains non-empty (e.g., `[1002]`). `apply_server_routing_to_config()` (`modules/api_client.py:483-672`) leaves `outbounds[0] = BLOCK` and freezes `DIRECT` allow rules to only the user IDs returned by `client.list_users()` at removal time (`MN-REVOKE` creates a fresh direct user afterwards and gets `HTTP 503` across all 20 outbounds; credential revocation/rotation also breaks).
- **Decision**: Pass `"retired_routes": sorted(retired_marks)` inside `cascade_state` from `compile_entry_cascade_profile()`, distinguishing:
  1. **Active-Cascade protected mode (`bool(entry_cascades)`)**: unchanged — per-user `vlessRoute` + `user` allow lists on every `DIRECT` and cascade rule (`validate_compiled_protected_routing(require_user_allow_lists=True)`).
  2. **Retired-routes-only mode (`not entry_cascades and bool(retired_marks)`)**: keep `outbounds[0] = BLOCK`, `routing.domainStrategy = "AsIs"`, `sniffing.routeOnly = True`, and emit an explicit fail-closed rule before any `DIRECT` allow rule:
     ```json
     {"type": "field", "inboundTag": ["...non_trojan_tags..."], "vlessRoute": "1002,...", "outboundTag": "BLOCK"}
     ```
     Then scope server-routing rules (if active) and direct fallback rules without freezing per-user IDs:
     - `{"type": "field", "inboundTag": ["...non_trojan_tags..."], "vlessRoute": "16384-20479", "outboundTag": "DIRECT"}` (matches UUIDv4 Panel credentials whose version byte `0x4?` puts `vlessRouteId` exclusively in `16384..20479`, disjoint from Cascade marks outside that range; plus any non-UUIDv4 direct/Exit Trunk marks not in `retired_marks`), and `{"type": "field", "inboundTag": ["...trojan_tags..."], "outboundTag": "DIRECT"}` when Trojan inbounds exist.
     - Keep explicit Exit Trunk rules if `exit_trunk_allow` is present, and relax `validate_compiled_protected_routing(..., require_user_allow_lists=False)` only when `not cascades and retired_routes` while still asserting `BLOCK` at index 0, `AsIs`, `routeOnly = True`, disjoint `vlessRoute` ranges, and explicit `BLOCK` coverage of every retired mark.
- **Alternative rejected**: Clearing `protected_mode` (`outbounds[0] = DIRECT`) after last Cascade removal violates `add-cascade-routing/design.md:214` and allows leaked pre-removal subscription credentials with retired `vlessRouteId`s to silently turn into `DIRECT` egress.

### 2. Protected-mode `routeOnly` across all managed non-API inbounds (`modules/api_client.py`)
- **Problem**: `extract_managed_inbound_tags()` (`modules/api_client.py:369-389`) excludes `trunk_inbound_tags` from `client_tags`, placing all managed non-API inbounds in `managed_block_tags`. `apply_server_routing_to_config()` (`modules/api_client.py:491-508`) only updated `sniffing.routeOnly` for `client_tag_set`, while `validate_compiled_protected_routing()` (`:426-433`) enforces `sniffing.routeOnly is True` on every non-API inbound (`AIO-SERVER-ROUTING` failed on `trunk-in`).
- **Decision**: Compute `managed_tag_set = set(managed_block_tags)` in `apply_server_routing_to_config()` and set/inject `sniffing = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": bool(active or protected_mode)}` whenever `inbound.get("tag") in managed_tag_set`. Leave `tools/podman_e2e/server_routing.py:313` (`"routeOnly": False` in fixture input) untouched so the probe continues proving the compiler upgrades it.
- **Alternative rejected**: Mutating `server_routing.py`'s probe fixture would leave a real production contradiction unfixed whenever `trunk_inbound_tags` is passed alongside `protected_mode=True`.

### 3. Scoping Remote node compensation to `NODE_HOST_ROOT` (`gowave-node-auto.sh`)
- **Problem**: `TXN-01` runs the sliced `compensate_remote_node()` (`gowave-node-auto.sh:5983-6033`) inside the live AIO container with `NODE_HOST_ROOT="$work/root-$scenario"` and `systemctl` shimmed to no-op. Lines `6027-6031` execute `rm -f -- /etc/systemd/system/gowave-geodata-refresh.{timer,service} /usr/local/lib/gowave-node/geodata_refresh.py /var/lib/gowave-node/geodata-refresh/timer-initialized` without `host_root`, deleting the live AIO host's executor script and breaking `AIO-SERVER-ROUTING-NEG` (`rc=2`) on all 4 distros whenever `AIO-SERVER-ROUTING` does not precede it with `node reapply`.
- **Decision**: Compute `local root_prefix="${host_root%/}"` in `compensate_remote_node` and prefix all four paths (`"${root_prefix}/etc/..."`, `"${root_prefix}/usr/local/lib/gowave-node/geodata_refresh.py"`, `"${root_prefix}/var/lib/gowave-node/geodata-refresh/timer-initialized"`). When `NODE_HOST_ROOT=/`, `root_prefix` is `""`, keeping production paths and existing `tests/test_server_routing_lifecycle.py:608` substring count unchanged. Also strengthen `tools/podman_e2e/server_routing.py` (`_check_host_geodata_and_timer` checking regular files on disk and `case_aio_server_routing_neg` requiring `bad_sha["rc"] == 1` + `"sha"` in output).

### 4. Local geodata timer retry & UFW rollback parity (`modules/node.sh`, `assets/security/firewall_image.py`, `gowave-node-auto.sh`)
- **Problem**: In `MN-ENV-CONTRACT` on `ubuntu-24.04`, `remote_readback_config` confirmed `geodata.cron == "@every 15m"`, then the immediately following unretried call to `read_node_internal_config()` in `_install_local_geodata_timer_locked()` (`modules/node.sh:634-652`) read `{}` (`Unsupported geodata.cron expression: ''`) during a Panel–Node resync window, and compensating UFW rollback failed with `The restored IPv4 ruleset does not match the before-image.` (`assets/security/firewall_image.py:242`).
- **Decision**:
  1. Retry `read_node_internal_config()` + `check_hot_reload_ready()` inside `_install_local_geodata_timer_locked` over a short bounded deadline (e.g., 15s, 1s sleep) on transient `GeodataRefreshError` / empty config.
  2. In `assets/security/firewall_image.py` and its 3 heredoc copies (`gowave-node-auto.sh:1225, 3516, 7855`), quiesce `fail2ban` if active before restoring `iptables`/`ip6tables` before-images (preserving clean state without live fail2ban chain injection during compare) and include `difflib.unified_diff` of `normalized(...)` output on mismatch so any future mismatch is immediately diagnosable. Use `grep -c` = 4 to verify parity across all copies (`AGENTS.md` §3.7).

### 5. Podman E2E Harness & Registry Parity Fixes
- **Echo allow-lists (`tools/podman_e2e/topology.py`)**: Delete the two accidental duplicate shadowing `echo_allow_sources()` methods at `AioTopology` (`1479-1486`) and `MultiNodeTopology` (`2161-2168`), restoring `[data_target_ip]` and `[data_target_ip, data_node_ip]`, while keeping `[.10..13]` on `PanelOnlyTopology` (`2258-2265`). This avoids adding dynamic `control.json` mutation to `echo_server.py` because `MN-CASCADE-2SERVER*` only uses `.10`/`.11` and `PO-CASCADE-*` runs on `PanelOnlyTopology`.
- **Local image digest check (`tools/podman_e2e/podman.py`)**: Before running `podman pull` in `Podman.ensure_image()`, run `podman image inspect --format '{{json .RepoDigests}}' <pinned>`; if exit 0 and any entry ends with `@<sha256_digest>`, record and return `<pinned>` without hitting Docker Hub (`ENV-01`/`ENV-02`).
- **Ubuntu USN-9809-1 ACME P-384 logs & 6-cert pruning (`tools/podman_e2e/aio.py`)**: Update `ACME_RENEWAL_SCRIPT`'s `challenged()` (`aio.py:1094-1114`) to search the full per-attempt `letsencrypt.log` instead of slicing `[-20000:]` (P-384 debug payloads push HTTP-01 challenge lines past 20 KB), pass `-v`, and update `require_renewal_issued()` (`:6202-6206`) to assert `sequence(after[-1]) > sequence(before[-1])` (supporting Certbot >= 2.3.0 6-cert archive pruning) while `require_failure_left_the_lineage_alone()` (`:6519-6523`) asserts exact archive filename equality.
- **Cascade sync, timeouts, and cleanup (`tools/podman_e2e/cascade_e2e.py`, `multi_node.py`)**: Fix `wait_for_node_sync()` to unwrap both `list` and `response["nodes"]` and require non-empty nodes with `isConnected is True` and `isXrayRunning is True`; increase post-`domain-change` `wait_for_probe_ok` deadline to `60s`; wrap `domain-change` in `case_mn_cascade_2server` with `try...finally:` restoring `host.reality_domain` + `wait_for_node_sync`; widen `case_mn_cascade_2server_neg` `finally:` so `mn-b` is always removed even on pre-check failure; wait for node peer + `wait_until` TLS readiness after `gowave-node.service` restart in `MN-COMPOSED-MIXED`.
- **Registries, README & Test Map**: Add `modules/cascade.py`, `modules/cascade_backup.py`, `modules/cascade_cli.py` to `packaging/runtime-files.txt`; document `cascade` in `README.md` and `README.ru.md` with matching bash blocks and ASCII inline tokens and zero forbidden words; update hardcoded `panel-only` 14-case expectations in `tests/test_podman_panel_only.py` and `tests/test_podman_topology.py`; update stale comments (`tests/cases/matrix.yaml:259`, `docs/PODMAN_E2E.md`, `docs/PODMAN_E2E_DISCOVERY.md`); regenerate `docs/TEST_MAP.md`.

## Risks / Trade-offs

- **Xray `vlessRoute` range syntax (`"16384-20479"`) in `xray-core 26.11.9`**: Mitigated by verifying both CSV retired marks (`"1002,1003"`) and UUIDv4 range (`"16384-20479"`) with real pinned `xray run -test` in `tests/test_cascade.py`.
- **`test_cascade_lifecycle.py:809-828` assertion sensitivity on retired Exit nodes**: Mitigated by preserving explicit Exit Trunk rule checks or aligning the test with retired-only `16384-20479` + retired-mark `BLOCK` semantics.
- **4-copy drift in `firewall_image.py` (`gowave-node-auto.sh`)**: Mitigated by counting matches (`grep -c` == 4) before and after editing and verifying with `tests/test_firewall.py` (`StreamedNodeParityTests`).
- **`fail2ban` state during UFW rollback**: If `fail2ban` was active before install, stopping it cleanly before `iptables-restore` avoids transient rule injection; if a pre-existing `fail2ban` unit existed, `compensate_remote_node` / package handling preserves package state while keeping `ufw`/`iptables` deterministic.
- **Test map line-number shifts (`docs/TEST_MAP.md`)**: Mitigated by running `python3 -m tools.test_map generate` and `python3 -m tools.test_map check` after all test file edits.

## Verification Plan

Staged cheapest-first before touching Live VPS (`7.5`):
1. `bash -n` and `shellcheck --severity=error` on modified shell scripts; `openspec validate --all --strict`; `python3 -m tools.podman_e2e.catalog check`, `trace --strict`, `gate --check`, `tools.test_map check`, `tests/run_ci.py --check-completeness`.
2. Targeted unit suites (`test_api_client`, `test_cascade`, `test_cascade_lifecycle`, `test_podman_server_routing`, `test_server_routing_lifecycle`, `test_firewall`, `test_podman_panel_only`, `test_podman_topology`, `test_podman_traffic`, `test_podman_multi_node`, `test_podman_cascade`, `test_runtime_distribution`, `test_readme`, `test_terminology_guard`, `test_test_map`).
3. Full suites: `python3 tests/run_ci.py --suite nonroot --workers 4`, `python3 tests/run_ci.py --suite integration`, `gsudo python3 tests/run_ci.py --suite root`.
4. Sequential 4-distribution Podman E2E acceptance (strictly one matrix at a time, clean tree):
   - `panel-only --all-distributions`
   - `aio --all-distributions --require-group recovery`
   - `multi-node --all-distributions --require-group recovery`
