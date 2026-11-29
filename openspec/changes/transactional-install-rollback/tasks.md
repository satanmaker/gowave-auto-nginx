# Tasks

## 1. Worker ownership is recorded before mutation

- [ ] 1.1 B06-01 `gowave-node-auto.sh:1505` +1 more — The compensating rollback of a first install cannot delete any path it created, because the only ownership proof is `worker-install-ownership.json`, written by `record_worker_mutation_targets` after every mutation in `main()`, so each path the before-image marks `state: absent` reaches `keep(path, "no ownership record proves this transaction wrote it")` and the ACME bootstrap vhost of the failed run stays active. Acceptance: a test that aborts the install right after the bootstrap vhost is created and before the ownership record exists shows the vhost removed by compensation with pre-existing files intact — red on the current tree, green once the intent record is persisted before the first created path.

## 2. Reconcile covers every stage or refuses

- [ ] 2.1 B06-02 `gowave-node-auto.sh:1725` +2 more — `reconcile_worker_transaction_journals` closes a `started` transaction from the worker-targets and firewall before-images alone, although the journal is recorded before `setup_system_prereqs` and `configure_host_security` (packages, sysctl, swap/fstab, DoT drop-in, fail2ban), and then deletes the transaction directory with `packages-before.txt` while printing `Reconciled uncommitted Worker transaction … from its before-images`. Acceptance: a test with a journal interrupted before the firewall image either names the uncovered stages without the `Reconciled … from its before-images` line or compensates them explicitly, keeps `packages-before.txt`, and a fully imaged journal still reconciles and prunes — red before the fix, green after.

## 3. Temporary deploy hooks are atomic and swept

- [ ] 3.1 B06-03 `gowave-node-auto.sh:1912` +1 more — `install_managed_deploy_hook` keeps the executable `${hook_file}.tmp.$$` inside `renewal-hooks/deploy` between `chmod 0755` and `mv`, and neither `compensate_remote_worker`, `ROLLBACK_REMOTE_SCRIPT` nor journal reconcile sweeps that sibling, so a hard kill leaves a hook certbot executes at every renewal. Acceptance: a test that kills the install between `chmod` and `mv` leaves no executable `*.tmp.*` sibling after compensation, and a sibling planted before the run is removed by the start-time sweep — red on the current tree, green after.

## 4. Panel `.env` is written atomically

- [ ] 4.1 B09-02 `modules/panel.sh:400` — `generate_panel_env` truncates the live `/opt/gowave/.env` with `cat > "$env_file" <<EOF` instead of a temporary sibling and `rename`, so an interruption mid-write loses `APP_SECRET` (and with it every `gowave.db` row encrypted under it) and `PANEL_BASE_PATH`. Acceptance: a crash injected between the temporary write and the rename leaves the previous `APP_SECRET` and `PANEL_BASE_PATH` unchanged and readable, a completed run replaces the file with mode `0600`, and the test is red on the current code and green after.

## 5. File rollback removes what it created

- [ ] 5.1 B10-02 `modules/recovery.sh:284` +2 more — `execute_file_rollback` overlays `/etc/nginx` and `/etc/letsencrypt` with `cp -a src/. dest/` and never deletes files the interrupted transaction created, yet marks the journal `ROLLED_BACK` and prints `File rollback completed and services verified`. Acceptance: a failed domain change (certbot refuses) leaves no `00-bootstrap-acme.conf` and no partial ACME lineage after rollback, the report names what was removed, pre-existing files survive, and the test is red on the current tree and green after.

## 6. Backup completeness and restore scope

- [ ] 6.1 B03-01 `assets/backup/gowave-backup.sh:313` +3 more — `create_panel_backup` and `create_node_backup` skip a missing `gowave.db` or `.env` and still print `… created successfully` and publish the archive, which the `PANEL_REQUIRED_MEMBERS`/`NODE_REQUIRED_MEMBERS` preflight rejects only at restore time. Acceptance: panel and node backups missing their required member exit non-zero, print no success line and publish no archive; the test is red before the fix and green after.
- [ ] 6.2 B03-03 `assets/backup/gowave-backup.sh:703` — The restore `APPLYING` phase removes `/etc/nginx/conf.d/00-bootstrap-acme.conf`, a file Format v1 can neither carry (outside the allowlist) nor restore, so a restore reported as completed and verified permanently stops HTTP-01 for the next certificate. Acceptance: a restore on a host carrying the bootstrap vhost leaves it in place and names it in the restore report as preserved, or removes it by design with a reporting line and a test that asserts it; red on the current code, green after.

## 7. Acceptance

- [ ] 7.1 Run the nonroot suite and the affected Podman Multi-Node lifecycle cell; record the run directory and commit.
- [ ] 7.2 Record, per finding, the failing assertion observed before the fix.
