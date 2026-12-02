# Design

## Context

See `proposal.md` — Why. The facts the approach rests on:

- `configure_panel_systemd` (`modules/panel.sh:453-485`) writes the base unit; a
  comment beside the unit registration (`:555-556`) already calls it "the
  hardened unit" and forbids calling the upstream `service install` from here.
- `verify_panel_startup` (`modules/panel.sh:559`) is where the installer reads the
  running Panel; it is the natural place for a read-back.
- Upstream's policy (`backend/internal/serviceunit/install.sh`) is 18 directives;
  it reaches a host only through `gowave service install`
  (`backend/internal/server/server.go:165`), which `applyRelease` re-executes at
  step 90 (`backend/internal/system/selfupdate.go:124-125`).
- `retain_panel_data_ownership` (`modules/panel.sh:266-276`) already writes `0600`
  on the database, while `assets/backup/gowave-backup.sh:339` hardcodes `0640`
  in the manifest and `:700` restores `0640`.

Measured on 2026-12-02 in `gowave-testbed:ubuntu-24.04`, systemd 255, released
`gowave v1.4.0` (sha256 verified), `/opt/gowave` `root:gowave 1770`:

| Reading | Without the policy | With upstream's policy |
|---|---|---|
| `systemctl is-active` | active | active |
| `GET /api/system/health` | 200 | 200 |
| `gowave.db` | `-rw-r--r--` (0644) | `-rw-------` (0600) |
| write `/run/gowave` | allowed | allowed |
| write `/etc`, `/usr/local/bin`, `/var/lib` | allowed by ownership | `Read-only file system` |
| `systemd-analyze security` | 9.2 UNSAFE | 4.9 OK |
| `UpdateHelperInstalled()` | reports unavailable | reports available once the path unit exists |

The last row matters: `updates.go:225` stats `/etc/systemd/system/gowave-update.path`,
which `ProtectSystem=strict` leaves readable, and `updateRequestDir` is `/run/gowave`,
which the same policy leaves writable.

## Goals / Non-Goals

**Goals:**

- One installed state: the same effective policy before and after the first
  in-panel update.
- Files the service creates are owner-only, and the manifest tells the truth about
  them.
- A host whose systemd did not apply the policy fails the installation instead of
  reporting success.

**Non-Goals:**

- A policy stricter than upstream's. Divergence is what makes the first update a
  change; identity is what makes it a no-op.
- Closing the panel → node path. `ReadWritePaths=/opt/gowave` keeps the database
  writable by design, and that path is a separate backlog entry.
- A new control in the security report (see D5).

## Decisions

### D1. The policy lives in the base unit, not in a drop-in

Four artefacts today assert that the installation creates no
`gowave.service.d/90-unprivileged.conf`: `lifecycle-management` (two scenarios),
`live-vps-e2e` (the Master services scenario), `tools/podman_e2e/aio.py:2428` and
`tests/test_podman_aio.py:562`. Writing our own drop-in would falsify all four.

Putting the directives in the base unit keeps every one of them literally true and
also makes the unit a **floor**: systemd reads drop-ins after the base unit, so a
future upstream tightening still wins, while a host that never updates is still
protected. Alternatives rejected:

- **Our own `95-…conf`** — permanently overrides upstream, including its future
  improvements, and requires rewriting four assertions.
- **Our own `90-unprivileged.conf`** — same filename as upstream's, so the two
  writers fight over one file with no stated owner.

### D2. Upstream's set verbatim, including `UMask=0077`

`UMask=0077` is the only directive that changes a documented contract: files the
service creates become `0600`, which is what `retain_panel_data_ownership`
already writes and what the probe measured. Choosing `0027` to keep `0640` would
diverge from upstream, so the first in-panel update would flip the mode back — the
exact non-determinism this change removes.

`MemoryDenyWriteExecute` is safe here: the release binary is statically linked
(`CGO_ENABLED=0`, `Dockerfile:34`) and the probe started it under the full set.

### D3. The read-back compares `systemctl show`, and it is fatal

`verify_panel_startup` already waits for the listener; the read-back joins it and
compares each declared directive with what systemd reports, plus the database
mode. The unit file states an intention, `systemctl show` states what was applied,
and only the second one is the claim. A mismatch names the directive and fails the
run before the host is reported installed.

### D4. The manifest measures, and the requirement stops promising a pair

`stat -c '%a %U:%G'` replaces the two literals for the database; the `.env` entry
keeps `0640` because the installer writes that mode explicitly and no service
umask touches it. The requirement's "preserving database permissions (`0640 …`)"
becomes "records the mode and ownership each file actually has", which is true on
a fresh host, after an update and after a restore.

### D5. Evidence is the acceptance case, not a report control

`CONTROLS` in `modules/security_report.py:23` is a closed set enforced by
`_fields`, so a fifth control means a schema change, an aggregate change and six
test sites — for a score that `systemd-analyze security` already reports. The
acceptance case reads the effective policy and the database mode directly, which
is the same evidence without a new contract.

### D6. The case is new, and it derives from a new live scenario

`AIO-04` asserts the *absence* of the drop-in and must keep doing so. Extending it
would require a `MODIFIED` block in `live-vps-e2e`, which `spec-doc-alignment`
(37/39) is editing; a new requirement and scenario avoid that collision. The case
`AIO-06` reads `systemctl show` and the database mode, and a second half of the
same case performs the in-panel update and compares the readings before and after
— the convergence the repository currently only asserts in a comment
(`tools/podman_e2e/aio.py:2391-2393`).

## Risks / Trade-offs

- **`MemoryDenyWriteExecute` breaks a future binary** → the AIO cell fails at the
  first health check; the fallback is to drop that one directive and record why,
  never to drop the set.
- **A future upstream drop-in changes a value** → the convergence comparison turns
  it into a red case instead of a silent change.
- **An existing host keeps 0644 until something writes it** → a rerun reaches
  `secure_panel_directory` → `retain_panel_data_ownership` (`modules/panel.sh:261`,
  `:595`), which sets `0600`; the task states that an upgrade repairs the mode and
  a test covers it.
- **Case-count churn** → the new case moves `tests/cases/catalog.yaml` (269 → 270)
  and the AIO group in `tests/cases/PARITY.md` (5 → 6); `catalog generate`
  regenerates them, and the guards `spec-doc-alignment` just added compare the
  page with the catalog rather than with a literal.
- **Two changes adding a case at once** → `node-api-prestart-isolation` also adds
  one; whichever lands second regenerates the catalog and the parity page.

## Migration Plan

No data migration. An installation rerun applies the policy and repairs the
database mode; `uninstall` removes the unit it already removes. A host that
updates from the Panel before rerunning gets the same policy from upstream's
drop-in, so the effective values do not change under it.
