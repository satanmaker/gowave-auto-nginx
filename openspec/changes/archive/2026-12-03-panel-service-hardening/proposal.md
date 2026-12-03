# Proposal

## Why

A fresh installation serves the Panel with no systemd sandbox at all, and its
database is world-readable. Measured on 2026-12-02 in `gowave-testbed:ubuntu-24.04`
with the released `gowave v1.4.0` binary and our own `/opt/gowave` layout
(`root:gowave 1770`):

- `configure_panel_systemd` (`modules/panel.sh:453-485`) writes a base unit with
  no `ProtectSystem`, `PrivateTmp`, `NoNewPrivileges` or `CapabilityBoundingSet`,
  and those words appear nowhere in the product code.
- `gowave.db` is created `-rw-r--r--` (0644) by the service's default umask; the
  same mode is recorded in `artifacts/podman-e2e/podman-panel-only-20261201T135605-…/operator.txt:178`.
  The database holds password hashes, subscription tokens and node credentials.
- The product's own code disagrees with itself: `retain_panel_data_ownership`
  (`modules/panel.sh:274`) writes `0600`, the backup manifest hardcodes `0640`
  (`assets/backup/gowave-backup.sh:339`), and `backup-recovery` states `0640`.
  Measured modes in run artifacts include 0644 and 0660, so the mode depends on
  the host's history and the manifest is false in every observed case.
- Upstream's `90-unprivileged.conf` is created only by `gowave service install`
  (`backend/internal/server/server.go:165`), which `applyRelease` re-executes at
  step 90 (`backend/internal/system/selfupdate.go:124-125`). So the first in-panel
  update silently turns the sandbox on, while an existing 0644 database stays
  0644 because upstream's script chowns database files without chmodding them.

Applying the same policy at install makes the installed state deterministic and
removes the world-readable database; it does not invent a policy of our own.

## What Changes

- The Panel base unit this project authors carries upstream's exact hardening
  set, including `UMask=0077`, so files the service creates are owner-only.
- The installation reads the effective policy back from systemd after the service
  starts and fails when systemd did not apply it.
- The first in-panel update becomes a no-op for the effective policy: the
  upstream drop-in appears with the same values, and a case compares
  `systemctl show` before and after.
- The backup manifest records the staged database snapshot's actual mode and
  ownership. Restore applies `0600 gowave:gowave` to the live database, including
  when restoring an older Format v1 archive.
- An install rerun applies the policy to a legacy Panel with one restart; an
  already compliant Panel with unchanged startup inputs is not restarted.
- No service drop-in is created by the installation; the existing statements that
  say so stay true.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: adds the requirement that the installation establishes
  and verifies the Panel service policy in the unit it authors.
- `backup-recovery`: records observed metadata for the archived SQLite member
  and applies owner-only permissions to the published restored database.
- `live-vps-e2e`: adds a read-only Master probe after installation and describes
  the equivalent acceptance coverage across deployment topologies.

## Impact

`gowave-auto.sh` and `modules/panel.sh` (unit, install-only proof and restart
policy), `assets/backup/gowave-backup.sh` (manifest and restore), the Podman and
live runners, `tests/cases/` (catalog, behaviours, traceability and parity), and
focused tests. The real update proof uses an isolated Podman cell with a fixed
release pair; it never triggers an update on a live VPS.

**Coordination:** `spec-doc-alignment` (37/39) owns `MODIFIED` blocks in
`live-vps-e2e`; this change only `ADD`s a requirement there, so the two do not
touch the same requirement. `node-api-prestart-isolation` (0/11) adds a second
case to `tools/podman_e2e/aio.py` and the same case artifacts, so whichever
lands second regenerates the catalog. No change in flight modifies
`lifecycle-management` or `backup-recovery`.

**Not in scope:** the SNI/Host guard and the subscription portal (separate
backlog entries), and any change to the role firewall policy.
