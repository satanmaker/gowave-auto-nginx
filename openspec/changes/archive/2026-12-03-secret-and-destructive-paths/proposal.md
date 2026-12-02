# Proposal

## Why

The 2026-11-29 review found seven places where a tool trusts a value it should not:

- **B05-03.** `gowave-cleanup.sh` `rm -rf`s directories whose paths come entirely from the environment (`GOWAVE_DIR`, `NODE_DIR`, `STATE_DIR`, `WWW_GOWAVE`, `WWW_ACME`), without the `realpath`/`require_tree_under` guard the project already uses elsewhere, and the confirmation banner shows only the defaults.
- **B03-02.** `gowave-backup.sh` interpolates paths into `python3 -c` source; a quote in a path breaks the literal and executes code as root.
- **B51-03.** `hosts_block.py` inserts an address into JSON by string interpolation.
- **B57-01.** The admin-password scan silently drops passwords shorter than eight characters.
- **B48-01.** The argv probe skips base64 forms shorter than sixteen bytes, so a leaked short secret scans clean.
- **B40-02.** A traffic test fixture writes its private key mode `0644`.
- **B45-03.** `write_redacted_text` creates its temporary file by following a symlink.

## What Changes

- Destructive cleanup resolves every path, confines it below an owned root, prints the resolved list before confirmation and refuses otherwise.
- Operator-controlled values reach executed code as arguments, never as source text.
- Host payloads are built with a serializer.
- Credential scanning covers short values and every encoding it claims to cover.
- Private fixtures are `0600` in a `0700` directory and cleaned up.
- Redaction temp files are created without following symlinks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: destructive cleanup path confinement.
- `backup-recovery`: no code interpolation of operator values.
- `podman-e2e`: host payload escaping, credential-scan coverage, fixture permissions.
- `live-vps-e2e`: symlink-safe redaction writes.

## Impact

`gowave-cleanup.sh`, `assets/backup/gowave-backup.sh`, `tools/podman_e2e/hosts_block.py`, `tools/podman_e2e/aio.py`, `tools/podman_e2e/panel_surface.py`, `tools/podman_e2e/argv_probe.py`, `tools/live_vps/redaction.py`, `tests/test_podman_traffic.py`, and focused tests.
