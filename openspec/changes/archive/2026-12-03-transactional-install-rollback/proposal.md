# Proposal

## Why

The 2026-11-29 review found that several compensating paths cannot undo what the transaction did:

- **B06-01.** The Worker ownership record is written last, after every mutation. A first install that fails earlier leaves created files that rollback refuses to delete (`no ownership record proves this transaction wrote it`), so the host keeps a vhost on port 80 and the next install refuses the unowned path.
- **B06-02.** `reconcile_worker_transaction_journals` closes an aborted journal using only two before-images, while the journal covers the hardening stage (apt, sysctl, swap, DoT, fail2ban, unattended-upgrades) which has no image; it also deletes `packages-before.txt`, the only evidence of what the aborted run installed.
- **B06-03.** A temporary executable certbot deploy hook left in `renewal-hooks/deploy` by a hard kill is executed on every renewal and is not removed by any path.
- **B09-02.** `generate_panel_env` truncates the live `/opt/gowave/.env` in place; an interrupted write loses `APP_SECRET`, making every encrypted credential in `gowave.db` unreadable.
- **B10-02.** `execute_file_rollback` overlays the snapshot and never deletes files the failed transaction created, then prints `File rollback completed and services verified`.
- **B03-01.** A backup that lacks its required member (`gowave.db` for panel, `.env` for node) is published as `created successfully` and only rejected at restore time.
- **B03-03.** Restore unconditionally deletes `/etc/nginx/conf.d/00-bootstrap-acme.conf`, which no Format v1 archive can contain or restore.

## What Changes

- Record what a Worker transaction owns before the first mutation; refuse to start when that record cannot be written.
- Make reconcile compensate every stage its journal covers, or refuse to close it and keep the evidence.
- Sweep orphaned temporary deploy hooks.
- Replace the Panel `.env` atomically.
- Make file rollback delete what the transaction created, and report it.
- Refuse to publish a backup missing a required member.
- Restore only what the archive owns.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `panel-node-integration`: Worker ownership, reconcile coverage and deploy-hook hygiene.
- `lifecycle-management`: atomic Panel `.env` and a rollback that removes created files.
- `backup-recovery`: backup completeness and restore scope.

## Impact

`gowave-node-auto.sh`, `modules/panel.sh`, `modules/recovery.sh`, `gowave-auto.sh`, `assets/backup/gowave-backup.sh`, and focused tests. No upstream change.
