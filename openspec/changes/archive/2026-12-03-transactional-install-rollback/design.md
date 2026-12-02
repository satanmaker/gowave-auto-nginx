# Design

## Context

See [proposal.md](proposal.md). The Worker installer keeps a transaction journal, per-path before-images, a firewall before-image and an ownership record (`worker-install-ownership.json`). The compensating rollback trusts the ownership record as proof that a path with state `absent` may be deleted; the record is written at the end of `main()`. Reconcile reconstructs an aborted transaction from before-images only.

## Goals / Non-Goals

**Goals.** After a failure at any point, the host is either restored to its pre-install baseline or visibly left with a named, actionable residue. A backup is either complete or refused. A restore does not change state the archive cannot reproduce.

**Non-Goals.** Rewriting the journal format, adding a new recovery service, or changing what a successful install writes.

## Decisions

1. **Ownership before mutation.** The ownership record (or an equivalent append-only intent log) is written and fsynced before the first created path. It names each path the run intends to create, so a later failure can delete exactly those. A run that cannot persist its intent refuses before mutating anything.
2. **Reconcile is all-or-nothing per journal.** If every stage in the journal has a before-image, reconcile restores them and closes. If a covered stage has no image (hardening), reconcile either compensates it explicitly or refuses to close the journal, reports the uncovered stages, and keeps `packages-before.txt` and the ACME snapshots for the next attempt. It never prints `Reconciled … from its before-images` while closing uncovered work.
3. **Temporary hooks are atomic and swept.** The deploy hook is written to a temporary sibling, fsynced, `chmod 0755` and renamed into place; a sweep at install and reconcile removes `*.tmp.*` siblings older than the transaction, and the ownership record covers them.
4. **Atomic `.env`.** `generate_panel_env` writes mode `0600` to `<file>.tmp.<pid>`, fsyncs, renames and fsyncs the directory. The previous file survives any failure.
5. **Rollback removes created files.** `execute_file_rollback` restores the snapshot and then deletes paths recorded as created after the snapshot (bootstrap vhost, new ACME lineage, new stream entries), and reports what it removed. Pre-existing files are never deleted.
6. **Backup completeness is a precondition, not a restore-time check.** The create path validates the required-member list for its type before publishing, exits non-zero, and prints no success line.
7. **Restore scope.** Restore replaces only allowlisted members. A managed file outside the archive's allowlist (`00-bootstrap-acme.conf`) is preserved; if the design intends it removed, the removal is explicit, named in the restore report, and covered by a test.

## Risks / Trade-offs

- Writing intent before mutation adds one write to a path that already writes several. The alternative is an unrecoverable half-install.
- Refusing to close an uncovered journal can require operator action. That is the honest outcome; the message names the stages and the recovery command.
- Preserving `00-bootstrap-acme.conf` keeps a file the archive does not own. It is a managed bootstrap helper, and the next install replaces it; preserving is safer than deleting a file the restore cannot recreate.
