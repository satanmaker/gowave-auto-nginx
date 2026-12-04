# Tasks

## 1. Worker ownership is recorded before mutation

- [x] 1.1 B06-01 `gowave-node-auto.sh:1505` +1 more — The compensating rollback of a first install cannot delete any path it created, because the only ownership proof is `worker-install-ownership.json`, written by `record_worker_mutation_targets` after every mutation in `main()`, so each path the before-image marks `state: absent` reaches `keep(path, "no ownership record proves this transaction wrote it")` and the ACME bootstrap vhost of the failed run stays active. Acceptance: a test that aborts the install right after the bootstrap vhost is created and before the ownership record exists shows the vhost removed by compensation with pre-existing files intact — red on the current tree, green once the intent record is persisted before the first created path.
  - Done: `record_worker_mutation_targets` now names a target whose path is absent as
    `{"kind": "absent_at_capture"}` instead of skipping it, and `main()` calls it right after the
    before-image capture — before `setup_system_prereqs`, `configure_host_security` and every other
    mutation — so the record of intent exists before the first created path. The post-image call at the
    end still replaces it with the digests the run observed. `remove_created` in all three copies of the
    rollback payload accepts that kind (it refuses a symlink at the path, which this install never
    creates). The edit landed on both `record_worker_mutation_targets` copies and all three
    `remove_created` copies — counted before and after (`absent_at_capture`: 2 record sites + 3 guards).
    `tests/test_worker_rollback_intent.py` (3 cases, suite nonroot) drives the shipped
    `worker_targets_image capture|restore` against a fixture root: a record written *before* the vhost
    appears lets the restore remove `/etc/nginx/conf.d/00-bootstrap-worker-acme.conf` while an
    operator-owned file keeps its bytes; without a record the vhost is preserved and the cleanup reports
    `no ownership record proves this transaction wrote it`; and the record itself names the absent path.
    On the pre-fix script 2 of the 3 are red (the removal and the recorded kind); green after.
    `python3 -m unittest tests.test_node_integration tests.test_worker_rollback_intent` →
    `Ran 158 tests in 9.287s … OK`; `bash -n` and `shellcheck --severity=error gowave-node-auto.sh` clean;
    `COMPLETENESS: PASS`.

## 2. Reconcile covers every stage or refuses

- [x] 2.1 B06-02 `gowave-node-auto.sh:1725` +2 more — `reconcile_worker_transaction_journals` closes a `started` transaction from the worker-targets and firewall before-images alone, although the journal is recorded before `setup_system_prereqs` and `configure_host_security` (packages, sysctl, swap/fstab, DoT drop-in, fail2ban), and then deletes the transaction directory with `packages-before.txt` while printing `Reconciled uncommitted Worker transaction … from its before-images`. Acceptance: a test with a journal interrupted before the firewall image either names the uncovered stages without the `Reconciled … from its before-images` line or compensates them explicitly, keeps `packages-before.txt`, and a fully imaged journal still reconciles and prunes — red before the fix, green after.
  - Done: `reconcile_worker_transaction_journals` now checks, before restoring anything, whether the
    transaction directory carries `packages-before.txt` — the baseline written right after the journal, i.e.
    the proof the run reached `setup_system_prereqs` and `configure_host_security`. Those stages changed the
    package set, sysctl/swap/fstab, the DoT drop-in and the fail2ban jail, which no before-image covers, so
    such a journal is named (`reached stages no before-image covers (packages, host security)`), its
    directory is retained with the baseline inside it, and the new install is refused; the
    `Reconciled … from its before-images` line is not printed; the journal is released and the baseline is
    kept, so a retry proceeds instead of being refused (the first form of this guard refused the retry and
    `podman-multi-node-20261202T081715-13fdde20` failed `MN-COMPOSED-MIXED`, `NGX-WORKER-ACME80` and
    `VIS-06` — the naming arm is the one that holds). A journal with only its images reconciles and prunes
    as before. The guard landed on all three copies of the reconcile (the same text exists three
    times in the streamed payload; counted 3 before and after).
    `tests/test_worker_journal_reconcile.py` (2 cases, suite nonroot) drives the shipped function against a
    fixture state root: a journal beside `packages-before.txt` exits 1, names the stages, keeps the baseline
    and the directory, and prints no reconcile line; a fully imaged journal (captured with
    `worker_targets_image capture`) prints `Reconciled …` and prunes both the journal and the directory. On
    the pre-fix script the first case is red (reconciled and pruned with the baseline deleted); green after.
    `python3 -m unittest tests.test_node_integration tests.test_worker_rollback_intent
    tests.test_worker_journal_reconcile` → `Ran 160 tests in 10.972s … OK`; `bash -n` and
    `shellcheck --severity=error gowave-node-auto.sh` clean; `COMPLETENESS: PASS`.

## 3. Temporary deploy hooks are atomic and swept

- [x] 3.1 B06-03 `gowave-node-auto.sh:1912` +1 more — `install_managed_deploy_hook` keeps the executable `${hook_file}.tmp.$$` inside `renewal-hooks/deploy` between `chmod 0755` and `mv`, and neither `compensate_remote_worker`, `ROLLBACK_REMOTE_SCRIPT` nor journal reconcile sweeps that sibling, so a hard kill leaves a hook certbot executes at every renewal. Acceptance: a test that kills the install between `chmod` and `mv` leaves no executable `*.tmp.*` sibling after compensation, and a sibling planted before the run is removed by the start-time sweep — red on the current tree, green after.
  - Done: `install_managed_deploy_hook` writes its sibling `0600`, renames it, and only then makes the
    published `<hook>` executable, so no moment of the run leaves an executable file in
    `renewal-hooks/deploy` (certbot runs every executable file there at each renewal); a leftover
    `${hook_file}.tmp.*` from an earlier crash is swept before this run writes its own.
    `tests/test_deploy_hook_sibling.py` (2 cases, suite nonroot) drives the shipped function against a
    fixture hooks directory: a planted `gowave-nginx.sh.tmp.99999` at `0755` is gone after the run while the
    published hook is `0755`, and a source-order case refuses a `chmod 0755` on the sibling or a `chmod`
    of the published name before the `mv`. On the pre-fix module the first case is red (`an old sibling
    survived the next run`) and the source-order case red as well; green after.
    `python3 -m unittest tests.test_deploy_hook_sibling` → `Ran 2 tests … OK`; `bash -n` and
    `shellcheck --severity=error modules/nginx.sh` clean; `COMPLETENESS: PASS`.

## 4. Panel `.env` is written atomically

- [x] 4.1 B09-02 `modules/panel.sh:400` — `generate_panel_env` truncates the live `/opt/gowave/.env` with `cat > "$env_file" <<EOF` instead of a temporary sibling and `rename`, so an interruption mid-write loses `APP_SECRET` (and with it every `gowave.db` row encrypted under it) and `PANEL_BASE_PATH`. Acceptance: a crash injected between the temporary write and the rename leaves the previous `APP_SECRET` and `PANEL_BASE_PATH` unchanged and readable, a completed run replaces the file with mode `0600`, and the test is red on the current code and green after.
  - Done: `generate_panel_env` writes the new `.env` to `${env_file}.tmp.$$`, sets owner and mode on that
    sibling, `sync`s it, and renames it over the live file; every failure path removes the sibling and
    reports that the previous file is unchanged. A leftover sibling from a killed run is swept by name
    before the write (no `trap ... RETURN`: under `errexit` it would not run on the path that matters).
    `tests/test_panel_env_atomic.py` (2 cases, suite nonroot) drives the shipped function against a fixture
    install directory with an existing `.env` holding `APP_SECRET` and `PANEL_BASE_PATH`: a run whose
    directory cannot take the sibling leaves both values byte-for-byte unchanged and exits non-zero; a
    completed run keeps the secret, keeps the prefix, publishes `GOWAVE_PROXY=external` at mode `0640`, and
    leaves no temporary behind. On the pre-fix module the failed-write case is red (the file was
    truncated); green after. `python3 -m unittest tests.test_panel_env_atomic tests.test_panel_deployment
    tests.test_install_mode` → `Ran 88 tests in 16.799s … OK`; `bash -n` and `shellcheck --severity=error
    modules/panel.sh` clean.

## 5. File rollback removes what it created

- [x] 5.1 B10-02 `modules/recovery.sh:284` +2 more — `execute_file_rollback` overlays `/etc/nginx` and `/etc/letsencrypt` with `cp -a src/. dest/` and never deletes files the interrupted transaction created, yet marks the journal `ROLLED_BACK` and prints `File rollback completed and services verified`. Acceptance: a failed domain change (certbot refuses) leaves no `00-bootstrap-acme.conf` and no partial ACME lineage after rollback, the report names what was removed, pre-existing files survive, and the test is red on the current tree and green after.
  - Done: `execute_file_rollback` calls a new `remove_created_since_snapshot` for both trees it overlays
    (`/etc/letsencrypt` before the ACME restore, `/etc/nginx` before the NGINX restore): a path present live
    and absent from the snapshot the change was taken against is that transaction's work — the pair lock
    keeps every other writer out — so it is removed before the overlay and each removal is printed, with a
    count at the end. Pre-existing files and lineages are in the snapshot and survive the overlay.
    `tests/test_rollback_removes_created.py` (2 cases, suite nonroot) drives the shipped helper against
    fixture trees: the created `00-bootstrap-acme.conf` and the partial `live/new.example.com` lineage are
    gone and reported while `conf.d/keep.conf` and `live/old.example.com` survive; a snapshot directory that
    does not exist leaves the live tree untouched. On the pre-fix module both cases are red (the helper does
    not exist and the overlay alone leaves the created paths); green after.
    `python3 -m unittest tests.test_rollback_removes_created` → `Ran 2 tests … OK`; `bash -n` and
    `shellcheck --severity=error modules/recovery.sh` clean.

## 6. Backup completeness and restore scope

- [x] 6.1 B03-01 `assets/backup/gowave-backup.sh:313` +3 more — `create_panel_backup` and `create_node_backup` skip a missing `gowave.db` or `.env` and still print `… created successfully` and publish the archive, which the `PANEL_REQUIRED_MEMBERS`/`NODE_REQUIRED_MEMBERS` preflight rejects only at restore time. Acceptance: panel and node backups missing their required member exit non-zero, print no success line and publish no archive; the test is red before the fix and green after.
  - Done: both creators refuse before staging when their required member is missing
    (`PANEL_REQUIRED_MEMBERS` = `opt/gowave/gowave.db`, `NODE_REQUIRED_MEMBERS` = `opt/gowave-node/.env`), print
    which file is missing and that nothing was published, and exit non-zero.
    `tests/test_backup_required_members.py::TestBackupRefusesAMissingRequiredMember` (2 cases, suite nonroot)
    runs the shipped CLI against fixture directories: a panel directory without `gowave.db` and a worker
    directory without `.env` each exit non-zero, print no `created successfully` line and leave no archive.
    On the pre-fix script both are red (the archive was published); green after.
    `python3 -m unittest tests.test_backup_required_members` → `Ran 3 tests … OK`;
    `bash -n` and `shellcheck --severity=error assets/backup/gowave-backup.sh` clean.
- [x] 6.2 B03-03 `assets/backup/gowave-backup.sh:703` — The restore `APPLYING` phase removes `/etc/nginx/conf.d/00-bootstrap-acme.conf`, a file Format v1 can neither carry (outside the allowlist) nor restore, so a restore reported as completed and verified permanently stops HTTP-01 for the next certificate. Acceptance: a restore on a host carrying the bootstrap vhost leaves it in place and names it in the restore report as preserved, or removes it by design with a reporting line and a test that asserts it; red on the current code, green after.
  - Done: the restore paths no longer `rm` `/etc/nginx/conf.d/00-bootstrap-acme.conf` — Format v1 can neither
    carry nor restore it — and the snapshot restore prints
    `Preserved /etc/nginx/conf.d/00-bootstrap-acme.conf: it serves HTTP-01 and Format v1 does not carry it.`
    `tests/test_backup_required_members.py::TestRestoreKeepsTheBootstrapVhost` (suite nonroot) refuses the old
    `rm` line in the restore section and requires the preservation sentence; red before the change, green
    after.

## 7. Acceptance

- [x] 7.1 Run the nonroot suite and the affected Podman Multi-Node lifecycle cell; record the run directory and commit.
  - Done: on `1157f78`, the commit that carries every task of this change:
    `python3 tests/run_ci.py --suite nonroot` → `Ran 4092 tests in 4028.815s`, `OK (skipped=6)`, `rc=0`
    (log `/tmp/nonroot-suite-9.log`);
    `artifacts/podman-e2e/podman-multi-node-20261202T094416-bd1a514b` → `overall: PASS`, 136 cases, no case
    outside PASS, including `MN-COMPOSED-MIXED`, `NGX-WORKER-ACME80` and `VIS-06` — the three that the first
    multi-node run of this change (`…081715-13fdde20`) failed when the reconcile refused a retry behind a
    crashed transaction whose package baseline existed; that run is kept as the evidence for the correction
    described in 2.1, and the guard was changed to name the stages and release the journal instead of
    refusing.
  - Two harness fixtures moved with the code and are part of this change: the mutation-baseline damage probe
    now rewrites the `elif` form of the rollback guard (`tests/test_podman_mutation_baseline.py`), and the
    subscription scan accepts the Panel's sibling-then-rename writer
    (`tests/test_podman_subscriptions.py`).
- [x] 7.2 Record, per finding, the failing assertion observed before the fix.
  - Red forms, each observed on the pre-fix tree with the new case in place:
    B06-01 — `tests.test_worker_rollback_intent`: the vhost is not removed
    (`VHOST=present`, `RC=1` with `no ownership record proves this transaction wrote it`) and the record names
    no absent path (2 of 3 red).
    B06-02 — `tests.test_worker_journal_reconcile`: a journal beside `packages-before.txt` is
    `Reconciled … from its before-images` and the directory pruned with the baseline inside it.
    B06-03 — `tests.test_deploy_hook_sibling`: `an old sibling survived the next run` for a planted `0755`
    `${hook}.tmp.99999`, and the source-order case finds `chmod 0755 -- "$tmp_file"` before the `mv`.
    B09-02 — `tests.test_panel_env_atomic`: a failed write leaves the live `.env` truncated, so
    `APP_SECRET` and `PANEL_BASE_PATH` are gone.
    B10-02 — `tests.test_rollback_removes_created`: both cases red because the helper does not exist and the
    overlay alone leaves `00-bootstrap-acme.conf` and the partial lineage.
    B03-01 — `tests.test_backup_required_members`: both `backup --type …` cases publish an archive and print
    `created successfully` for a directory missing its required member.
    B03-03 — the same file's restore case finds the `rm … 00-bootstrap-acme.conf` line in the restore
    section and no preservation sentence.
