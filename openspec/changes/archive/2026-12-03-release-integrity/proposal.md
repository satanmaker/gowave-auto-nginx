# Proposal

## Why

The 2026-11-29 review found that the supply path trusts things it does not verify:

- **B09-01.** The default All-in-One installation downloads `install.sh` from the mutable `main` branch and executes it as root with `SECRET_KEY` in the environment; the pinned-and-digest-verified path exists but is opt-in and never enabled by the manager.
- **B47-01.** The installer commit pin is duplicated as a constant in `gowave-node-auto.sh` and in the Podman harness, so the two can drift.
- **B62-01.** `prepare_release.py` builds the archive from the working tree but names it after a commit, so uncommitted changes ship under a clean commit name.
- **B62-02.** The archive is advertised as reproducible, but `tarfile` writes real mtimes, uid/gid and gzip mtime, so two builds of one commit differ.
- **B62-03.** A failed prerequisite exits `1` (FAIL) while the artifact records `INCOMPLETE`.
- **B62-04.** A bare `except` swallows a signature-verification error and the affected cases disappear silently.
- **B62-05.** The pre-push gate passes on a dirty worktree.

## What Changes

- The node installer is digest-verified on the default path; the floating branch is an explicit opt-in with a warning.
- One authoritative installer pin.
- Release archives are built only from a clean, named commit and are byte-reproducible.
- Prerequisite failures and verification failures are reported with the status they actually are.
- The pre-push gate refuses a dirty worktree.

## Capabilities

### New Capabilities

- `release-artifacts`: how a release archive is built, bound to a commit and verified.

### Modified Capabilities

- `panel-node-integration`: installer digest verification and one pin.
- `live-vps-e2e`: prerequisite and verification failure status.
- `podman-e2e`: pre-push gate scope.

## Impact

`modules/node.sh`, `gowave-node-auto.sh`, `tools/podman_e2e/aio.py`, `tools/prepare_release.py`, `tools/test_live_vps.py`, `tools/pre_push_e2e.py`, a new `openspec/specs/release-artifacts/spec.md`, and focused tests. **Open decision:** making digest verification mandatory by default removes the current "always works without a pin" path; see design.
