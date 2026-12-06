# Decoy Rotation CLI Evaluation

**Context:** GoWave Auto NGINX uses static cover sites in `assets/cover-sites/cover-reality/` for REALITY fallback. No rotation mechanism exists. This evaluates adding `gowave-auto.sh decoy rotate` command.

---

## Current Architecture

| Aspect | Details |
|--------|---------|
| **Template Location** | `assets/cover-sites/cover-reality/` (17 files: HTML, CSS, SVG, ICO, JS) |
| **Deployment Path** | `/var/www/gowave-auto-nginx/cover-reality/` (Master + Workers) |
| **Rendering Function** | `render_cover_site()` in `modules/nginx.sh` (Master) + duplicate in `gowave-node-auto.sh` (Worker) |
| **Placeholders** | `{{BRAND}}`, `{{ACCENT}}`, `{{ACCENT2}}`, `{{SOFT}}`, `{{HOME_HEADLINE}}`, `{{HOME_LEDE}}` |
| **NGINX Decoy Listeners** | Master: `127.0.0.1:9443` (REALITY fallback) + optional Vision fallback `:9444`<br>Worker: `127.0.0.1:9443` (REALITY decoy) + Vision fallback `:9444` |
| **Brand Derivation** | Auto-derived from domain label (e.g., `cdn.example.com` → "Cdn") or `GOWAVE_COVER_BRAND` env |

---

## Pros/Cons Analysis

### Pros (Benefits)

| # | Benefit | Rationale |
|---|---------|-----------|
| 1 | **Cluster fingerprint reduction** | Identical cover sites across deployments create a detectable cluster signature. Rotation breaks this correlation. |
| 2 | **Per-deployment uniqueness** | Each installation gets a distinct decoy without operator effort. Matches remnawave's `selfsteal_templates.sh` approach. |
| 3 | **Operational hygiene** | Periodic rotation prevents "stale" decoys from becoming detection vectors (per inspiration-repos.md: "rotting decoy becomes a detector"). |
| 4 | **Zero upstream changes** | Purely a deployment-script concern. No GoWave/GoWave-Node modifications needed. |
| 5 | **Atomic swap capability** | Stage→swap pattern (render to temp, atomic rename) ensures no partial-site exposure during rotation. |
| 6 | **Backup/restore compatible** | Not covered: Format v1 allowlists `var/lib/gowave-auto-nginx/state.json`, the Panel database and `.env`, `etc/nginx` and `etc/letsencrypt` only (`assets/backup/gowave-backup.sh:48-60`). A rotation feature would have to regenerate the tree from the template instead of relying on restore. |

### Cons (Risks/Costs)

| # | Risk | Mitigation |
|---|------|------------|
| 1 | **Added complexity** | New command surface, state tracking (rotation history, current template hash). |
| 2 | **Worker synchronization** | Master rotation must propagate to all registered Workers. Requires SSH orchestration or Panel-driven push. |
| 3 | **Certificate alignment** | Decoy served on REALITY domain TLS cert. Rotation must not break SNI/cert matching. |
| 4 | **State persistence** | Need to track which template variant is active for rollback/recovery. |
| 5 | **Testing burden** | New acceptance cases needed (rotation atomicity, worker sync, cert continuity). |
| 6 | **Marginal threat model value** | If adversary controls TLS termination, decoy content is irrelevant. Value only against passive fingerprinting. |

---

## Implementation Sketch

### Files to Modify/Create

| File | Change |
|------|--------|
| `gowave-auto.sh` | Add `decoy` subcommand router + `cmd_decoy_rotate()` |
| `modules/decoy.sh` (NEW) | Core rotation logic: template pool, variant selection, atomic render, state tracking |
| `modules/nginx.sh` | Export `render_cover_site` as callable (already modular) |
| `assets/cover-sites/cover-reality/` | Add template variants or mutation logic (hue-rotate, brand randomization) |
| `assets/backup/gowave-backup.sh` | Ensure decoy state included in backup (already under `/var/www/`) |

### Command Structure

```bash
gowave-auto.sh decoy rotate [--all] [--worker <name>] [--dry-run]
```

| Flag | Purpose |
|------|---------|
| `--all` | Rotate on Master + all registered Workers (default: Master only) |
| `--worker <name>` | Target specific Worker (requires Panel API) |
| `--dry-run` | Show what would change without writing |

### Rotation Algorithm (modules/decoy.sh)

```bash
# 1. Load template pool (base + variants)
# 2. Select next variant (round-robin or random, persist index in state.json)
# 3. Render to staging: /var/www/gowave-auto-nginx/cover-reality.new/
# 4. Atomic swap: mv cover-reality cover-reality.old && mv cover-reality.new cover-reality
# 5. Reload NGINX (decoy vhosts pick up new content immediately)
# 6. If --all: SSH to each Worker, stream rotation payload (reuse gowave-node-auto.sh pattern)
# 7. Update state.json: decoyVariant, decoyRotatedAt, decoyContentHash
```

### State Tracking (state.json additions)

```json
{
  "decoyVariant": "variant-3",
  "decoyRotatedAt": "2026-12-03T14:22:10Z",
  "decoyContentHash": "sha256:abc123...",
  "decoyHistory": [
    {"variant": "variant-1", "rotatedAt": "...", "hash": "..."},
    {"variant": "variant-2", "rotatedAt": "...", "hash": "..."}
  ]
}
```

### Template Variants Strategy

| Approach | Implementation |
|----------|----------------|
| **Pre-baked variants** | `assets/cover-sites/cover-reality.variant-{1..N}/` (simpler, auditable) |
| **Runtime mutation** | Apply hue-rotate, brand randomization, byte noise in `render_cover_site()` (more unique, harder to test) |
| **Hybrid** | Base template + runtime brand/color mutation per rotation (recommended) |

---

## Verdict

### Recommendation: **CONDITIONAL YES** — Implement as a low-priority enhancement behind a feature flag.

**Status (2026-12-06): superseded.** `docs/BACKLOG.md` records #13 "Rotate the cover site" as **Not selected**, and the two items this document measures priority against — DNS-01 and the Panel cookie gate — are likewise closed or not selected there. The text below is the dated evaluation, not a pending recommendation.

**Rationale:**

1. **Threat model alignment**: The primary benefit (cluster fingerprint reduction) is real but marginal. Most REALITY deployments are detected via TLS handshake patterns, not decoy HTML. This is defense-in-depth, not a primary control.

2. **Complexity budget**: The codebase already has significant surface area (install, node mgmt, backup, channel switching, domain change). Adding Worker synchronization, state persistence, and acceptance tests for a cosmetic feature competes with higher-impact work (e.g., DNS-01 wildcard certs, Panel cookie gate, UDS fallback).

3. **Implementation path exists**: The atomic render + swap pattern is already proven in `render_cover_site()`. Adding a `decoy` subcommand follows existing CLI conventions.

4. **Gated rollout**: Can ship behind `GOWAVE_DECOY_ROTATION=1` env flag. Default off. Operators who value fingerprint reduction opt in.

### Minimum Viable Implementation (if approved)

| Phase | Scope | Est. Effort |
|-------|-------|-------------|
| 1 | `decoy rotate` on Master only, single pre-baked variant, atomic swap, state.json tracking | 1-2 days |
| 2 | Worker sync via SSH payload (reuse `ssh_bootstrap.sh` pattern) | 1 day |
| 3 | Acceptance cases (Podman E2E: rotation atomicity, worker sync, cert continuity) | 1 day |
| 4 | Documentation + feature flag | 0.5 day |

**Total: ~3.5 days** for a complete, tested feature behind a flag.

---

## Decision Criteria for Approval

Approve if **any** of:
- Operator explicitly requests decoy rotation for fingerprint reduction
- Threat intel shows decoy fingerprinting used in blocking
- Resources available for 3.5-day implementation + ongoing test maintenance

Defer if:
- Higher-priority items (DNS-01, Panel cookie gate, UDS fallback) are incomplete
- No concrete operator demand
- Test infrastructure capacity constrained

---

*Generated: 2026-12-03 | GoWave Auto NGINX Evaluation*