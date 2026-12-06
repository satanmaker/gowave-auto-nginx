# Xray Core Pin/Swap Module — Deep Code Study

**Date**: 2026-12-03  
**Context**: GoWave Auto NGINX — Deployment Script Only (no upstream changes)  
**Scope**: `modules/xray_core.sh`, `modules/artifact.sh`, `modules/tempdir.sh`, `modules/node.sh`, `gowave-node-auto.sh` (payload copy), `assets/backup/gowave-backup.sh`
**Note (2026-12-06)**: line ranges below were measured on 2026-12-03 and drift as the files change; the function or section name is the durable reference. Ranges found stale have been corrected in place.

---

## 1. Exact Files to Modify + Line Ranges

| File | Function / Section | Line Range | Purpose |
|------|-------------------|------------|---------|
| `modules/xray_core.sh` | `pinned_xray_deliver()` | 82–138 | Core delivery: fetch → verify → unpack → version check → atomic rename + sync |
| `modules/xray_core.sh` | `install_pinned_xray_core()` | 146–187 | Entry point: value dispatch (unset/pin/`latest`/foreign) + idempotency check |
| `modules/xray_core.sh` | Pin table constants | 18–25 | `GOWAVE_PINNED_XRAY_VERSION`, URLs, SHA256 for amd64/arm64 |
| `modules/node.sh` | `install_local_node()` | 346–347 | Call site: `install_pinned_xray_core "$GOWAVE_NODE_INSTALL_DIR"` inside `node_restart_required` branch |
| `modules/node.sh` | `ensure_pinned_xray_core()` | 38–78 | Narrowed: explicit foreign version path only (delegates to `gowave-node core install`) |
| `gowave-node-auto.sh` | Payload copy of pin table + `pinned_xray_deliver` + `install_pinned_xray_core` | 5461–5599 | SSH-streamed Worker payload; duplicates module logic (cannot source `modules/`) |
| `gowave-node-auto.sh` | `run_upstream_node_installer()` | 5669–5671 | Call site: `install_pinned_xray_core "/opt/gowave-node"` before installer fetch |
| `assets/backup/gowave-backup.sh` | `create_node_backup()` / `NODE_ALLOWLIST_PATTERNS` | 435–483 | **Does NOT back up `rw-core`** — only `.env` |
| `assets/backup/gowave-backup.sh` | `validate_archive_py()` | 40–172 | 15-point validator; `NODE_ALLOWLIST_PATTERNS` = `["opt/gowave-node/.env"]` |
| `tests/cases/matrix.yaml` | `clients[id=xray]` | ~26 | Matrix pin: version, URL, SHA256 must match `modules/xray_core.sh` |
| `tests/test_node_integration.py` | `TestPinnedXrayCore` | 2501–2934 | Unit tests: delivery, idempotency, dispatch, failure modes, parity guard |

---

## 2. Current Pinned Version Flow Diagram

```mermaid
flowchart TD
    A[Node Installation Triggered] --> B{XRAY_SERVER_VERSION}
    B -->|unset or empty| C[install_pinned_xray_core: deliver pin 26.11.9]
    B -->|26.11.9 or v26.11.9| C
    B -->|latest| D[abstain: return 0, upstream installer fetches]
    B -->|other version| E[abstain: return 0, ensure_pinned_xray_core handles]

    C --> F[detect_arch → amd64/arm64]
    F --> G{arch in pin table?}
    G -->|no| H[fail: unsupported arch + opt-out]
    G -->|yes| I[pinned_xray_artifact → URL + SHA256]

    I --> J[track_temp_dir scratch]
    J --> K[fetch_verified_artifact]
    K -->|transport fault| L[try next host]
    K -->|digest mismatch| M[fail: mismatch + opt-out]
    K -->|success| N[python3 unzip xray member]

    N --> O[chmod 0755 + version self-check]
    O -->|version mismatch| P[fail: wrong version + opt-out]
    O -->|match| Q[atomic install: staged → sync → mv → sync dir]

    Q --> R[install_pinned_xray_core returns 0]
    R --> S[Upstream installer runs]
    S --> T{rw-core exists & executable?}
    T -->|yes| U[installer SKIPS core install]
    T -->|no| V[installer fetches from api.github.com]

    D -.-> V
    E -.-> W[ensure_pinned_xray_core: gowave-node core install --version]
```

**Key invariants**:
- **Idempotency**: `install_pinned_xray_core` checks existing `rw-core` version before download (line 164–171).
- **Fail-closed**: On any failure, **no handover** to upstream core path (design D5).
- **Atomic install**: Staged file `install_dir/.rw-core.pinned.$$` → `sync` → `mv` → `sync dir` (lines 128–138).
- **Version token match**: `core_version_matches` splits by whitespace; `26.11.90` ≠ `26.11.9`.

---

## 3. Missing Pieces for Full Swap CLI

The current implementation covers **install-time pinning only**. A full swap CLI (`gowave-auto.sh core swap <version>`) requires:

| Missing Piece | Location | Effort |
|---------------|----------|--------|
| **CLI command entry point** | `gowave-auto.sh` → `cmd_core()` subcommand | New function + dispatch in `case` (line 2904) |
| **Pin table mutation** | `modules/xray_core.sh` — add `update_pin_table VERSION URL SHA256 ARCH` | New function; must update both module + payload copy |
| **Swap execution** | `modules/node.sh` — `swap_pinned_xray_core INSTALL_DIR NEW_VERSION` | Stop node → atomic replace → restart; mirrors `pinned_xray_deliver` |
| **Version validation** | Reuse `core_version_matches` + `pinned_xray_artifact` lookup | Must reject versions not in table unless `XRAY_SERVER_VERSION=latest` |
| **Rollback on failure** | Leverage `modules/recovery.sh` + mutation lock | Capture pre-swap `rw-core` → restore on failure |
| **Backup/restore integration** | `assets/backup/gowave-backup.sh` — add `rw-core` to `NODE_ALLOWLIST_PATTERNS` | See §5 |
| **State persistence** | `/var/lib/gowave-auto-nginx/state.json` — record pinned version | So repeat runs know what was swapped |
| **Parity guard extension** | `tests/test_node_integration.py::TestPinnedXrayCore::test_parity` | Must also verify swap updates both copies |
| **Podman E2E case** | `tools/podman_e2e/catalog.py` — new case `CORE-SWAP` | See §6 |

**Current gap**: No CLI surface for operator-initiated core swap; pin table is hard-coded constants.

---

## 4. Atomic Swap Verification: Does Current `pinned_xray_deliver` + Restart Guarantee Zero-Downtime?

**Short answer**: **No — current code does not implement swap-at-all.** The `pinned_xray_deliver` function is only called during **initial installation** (inside `node_restart_required` branch). There is no swap operation.

**What would be needed for zero-downtime swap**:

| Step | Current State | Required for Swap |
|------|---------------|-------------------|
| 1. Stop Xray gracefully | `systemctl restart gowave-node.service` (full unit restart) | `systemctl stop gowave-node.service` → replace binary → `systemctl start` |
| 2. Atomic binary replace | ✅ `pinned_xray_deliver` does staged → sync → mv → sync dir | Reuse same pattern |
| 3. Verify new binary runs | ✅ version self-check before install | Same |
| 4. Restart node | Full unit restart (drops inbound config) | Node restarts, Panel pushes config again — **not zero-downtime** |
| 5. Traffic continuity | No — Xray is supervised by `gowave-node` ProcessManager | **Impossible without upstream change**: GoWave Node owns Xray process; replacing binary under running process is undefined behavior |

**Critical constraint from AGENTS.md §2**: *"Xray-core is supervised strictly by `gowave-node`. Do not create separate watchdog timers or systemd units for Xray."* → The node **must** restart to pick up the new binary. Zero-downtime is **not achievable** at deployment-script level without upstream GoWave Node support for hot-reload.

**Best achievable**: Minimized restart window (stop → replace → start) with pre-verified binary.

---

## 5. Backup/Restore Impact: Does Format v1 Capture Core Version? How to Restore Pinned Core?

### Current Backup Format v1 — Node Backup (`create_node_backup`)

```bash
# assets/backup/gowave-backup.sh lines 435–483
NODE_ALLOWLIST_PATTERNS = ["opt/gowave-node/.env"]
NODE_REQUIRED_MEMBERS = ["opt/gowave-node/.env"]
```

**What is backed up**: Only `/opt/gowave-node/.env` (SECRET_KEY, NODE_PORT, SNI_VERIFICATION).

**What is NOT backed up**:
- `/opt/gowave-node/rw-core` (the pinned Xray binary)
- `/opt/gowave-node/gowave-node` (the node binary)
- Core version metadata

### Restore Behavior

```bash
# cmd_restore() for node type — lines 850+
# Stops gowave-node.service → extracts .env → restarts service
```

**On restore**:
1. `.env` is restored → node starts with same credentials
2. **`rw-core` is NOT restored** — node's ProcessManager will detect missing core and **fetch from api.github.com** (upstream behavior)
3. If `XRAY_SERVER_VERSION` was pinned, the **install-time pin logic does not run on restore**

### Required Changes for Pinned Core Restore

| Change | File | Description |
|--------|------|-------------|
| Add `rw-core` to allowlist | `assets/backup/gowave-backup.sh:58` | `NODE_ALLOWLIST_PATTERNS += ["opt/gowave-node/rw-core"]` |
| Add `rw-core` to required | `assets/backup/gowave-backup.sh:66` | `NODE_REQUIRED_MEMBERS += ["opt/gowave-node/rw-core"]` |
| Capture core version in meta.json | `create_node_backup()` | Store `rw-core version` output in metadata |
| Restore hook | `cmd_restore()` node path | After extracting, verify `rw-core` version matches metadata; if not, re-run `install_pinned_xray_core` |

**Risk**: `rw-core` is a ~30 MB binary. Backup size grows. Format v1 limit: 1 GB total, 5000 members — acceptable.

---

## 6. Acceptance Test Cases Needed (Podman E2E)

| Case ID | Topology | Description | Evidence Required |
|---------|----------|-------------|-------------------|
| `CORE-PIN-INSTALL` | AIO, Multi-Node | Default install (`XRAY_SERVER_VERSION` unset) → `rw-core` = 26.11.9, no `api.github.com` call | `rw-core version` output, host block proof (`api.github.com` refused) |
| `CORE-PIN-IDEMPOTENT` | AIO | Repeat install on same host → no re-download, same binary | `curl` stub not invoked, binary SHA256 unchanged |
| `CORE-PIN-FOREIGN-REPLACED` | AIO | Host has `rw-core` = 26.11.8 → install replaces with 26.11.9 | Pre/post version diff, download occurred |
| `CORE-PIN-LATEST-OPTOUT` | AIO | `XRAY_SERVER_VERSION=latest` → upstream installer fetches core | `rw-core` version ≠ 26.11.9, host block NOT triggered |
| `CORE-PIN-UNSUPPORTED-ARCH` | AIO (emulated) | `riscv64` host → pin step abstains, names arch + opt-out | Failure message contains `riscv64` and `XRAY_SERVER_VERSION=latest` |
| `CORE-PIN-DIGEST-MISMATCH` | AIO | Corrupted artifact → install fails, no handover to upstream | Exit non-zero, no `rw-core`, message names digest mismatch |
| `CORE-SWAP-CLI` | AIO | `gowave-auto.sh core swap 26.11.10` (new pin) → stop node, replace, restart | Pre/post version, node restart observed, Panel pushes config |
| `CORE-SWAP-ROLLBACK` | AIO | Swap fails (bad digest) → pre-swap `rw-core` restored | Pre-swap binary SHA256 matches post-rollback |
| `CORE-BACKUP-RESTORE` | Multi-Node | Backup node → destroy `rw-core` → restore → `rw-core` present & correct version | Restored binary version = backed-up version, no upstream fetch |

**Parity Guards** (already exist in `TestPinnedXrayCore::test_parity`):
- `modules/xray_core.sh` table ≡ `gowave-node-auto.sh` payload copy ≡ `tests/cases/matrix.yaml` client `xray` artifact

**New guards needed**:
- Swap CLI updates both module + payload pin tables atomically
- Backup/restore includes `rw-core` and version metadata

---

## 7. Effort Estimate with Task Breakdown

| Phase | Task | File(s) | Est. Hours | Notes |
|-------|------|---------|------------|-------|
| **1. CLI Surface** | Add `cmd_core()` with `swap` subcommand to `gowave-auto.sh` | `gowave-auto.sh` | 3 | Dispatch, help, arg validation |
| | Add `swap_pinned_xray_core()` to `modules/xray_core.sh` | `modules/xray_core.sh` | 4 | Stop node, atomic replace, restart, rollback |
| | Wire into `modules/node.sh` for local node | `modules/node.sh` | 2 | Call from `cmd_core` |
| **2. Pin Table Mutation** | Add `update_pin_table()` — updates module constants | `modules/xray_core.sh` | 3 | Must rewrite own source; atomic write |
| | Sync payload copy in `gowave-node-auto.sh` | `gowave-node-auto.sh` | 3 | `sed`-based rewrite with match counting (AGENTS.md §3.7) |
| | Extend parity guard to verify both copies updated | `tests/test_node_integration.py` | 2 | |
| **3. Backup/Restore** | Add `rw-core` to `NODE_ALLOWLIST_PATTERNS` + `NODE_REQUIRED_MEMBERS` | `assets/backup/gowave-backup.sh` | 1 | |
| | Capture `rw-core version` in `create_node_backup` | `assets/backup/gowave-backup.sh` | 2 | Store in `meta.json` files array |
| | Restore hook: verify version, re-pin if mismatch | `assets/backup/gowave-backup.sh` | 3 | Call `install_pinned_xray_core` on restore |
| **4. State Persistence** | Record pinned version in `state.json` | `modules/node.sh` / `modules/panel.sh` | 2 | So repeat runs know current pin |
| **5. Unit Tests** | Extend `TestPinnedXrayCore` for swap, rollback, backup | `tests/test_node_integration.py` | 6 | Stub `systemctl`, `curl`, version checks |
| **6. Podman E2E Cases** | Implement 9 cases in `catalog.py` + fixtures | `tools/podman_e2e/catalog.py`, `aio.py`, `multi_node.py` | 12 | Host block reuse, core version probes |
| | Update scripted fixtures for new probes | `tests/test_podman_aio.py`, `test_podman_multi_node.py` | 4 | |
| **7. Documentation** | Update `README.md`, `README.ru.md` core swap CLI | `README*.md` | 2 | |
| | Update `tools/live_vps_config.env.example` | `tools/live_vps_config.env.example` | 1 | |
| **8. Verification** | `bash -n`, `shellcheck`, `run_ci.py --suite nonroot` | All | 2 | |
| | `openspec validate` + Podman E2E runs | | 4 | AIO + Multi-Node green |

**Total**: **~53 hours** (≈ 7 working days)

**Critical path**: CLI → swap logic → payload sync → backup/restore → Podman E2E cases.

---

## 8. Key Risks & Constraints

| Risk | Impact | Mitigation |
|------|--------|------------|
| **Payload copy drift** | Silent divergence between module + SSH payload | Parity guard runs on every CI; `grep -c` match counting before rewrites |
| **Zero-downtime impossible** | Operator expectation mismatch | Document: swap = node restart; traffic interruption ~5–10 s |
| **Backup size growth** | `rw-core` ~30 MB per node backup | Format v1 supports 1 GB; acceptable |
| **Upstream Node owns Xray process** | Cannot hot-reload; must restart unit | Accept restart window; pre-verify binary reduces failure risk |
| **`XRAY_SERVER_VERSION=latest` semantics** | Opt-out must remain explicit | Never auto-fallback; fail-closed on pin failure |
| **ARM64 pin not in matrix** | Parity guard only checks amd64 from matrix | Guard asserts module+payload agree on arm64; digest from published `.dgst` |

---

## 9. Recommended Implementation Order

1. **CLI skeleton** (`cmd_core swap`) — validates UX early
2. **Swap logic in `modules/xray_core.sh`** — pure function, unit-testable
3. **Payload sync mechanism** — `sed` with anchor counting (AGENTS.md §3.7)
4. **Backup/restore `rw-core`** — low risk, high value for disaster recovery
5. **Podman E2E cases** — proves end-to-end; catches integration bugs
6. **Documentation** — last, reflects actual behavior

---

**Prepared for**: Implementation of Xray Core Pin/Swap Module  
**Standard**: AGENTS.md §3 (Shell Formatting), §4 (Zero-Leak Credentials), §5 (Acceptance Evidence)  
**No upstream GoWave changes** — deployment script only.