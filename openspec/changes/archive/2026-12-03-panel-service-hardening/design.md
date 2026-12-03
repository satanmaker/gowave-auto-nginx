# Design

## Context

`configure_panel_systemd` authors the base unit and update-helper units. The upstream updater later invokes `gowave-server service install`, which creates the upstream policy drop-in. The project still owns its base unit; installation must not create that drop-in or invoke the upstream service installer.

The 2026-12-02 probe used `gowave v1.4.0` and systemd 255 on Ubuntu 24.04 with a `root:gowave 1770` install directory. The full tested sandbox kept health at HTTP 200 and `/run/gowave` writable, reduced new SQLite files from `0644` to `0600`, and changed the `systemd-analyze security` exposure from 9.2 to 4.9. This is compatibility evidence for that combination only, not for the supported matrix or for a completed update.

## Goals / Non-Goals

- Fresh installs run under a verified policy; legacy installs can adopt it without needless restarts on subsequent unchanged runs.
- The backup manifest truthfully describes the archived database, and a successful restore never widens the live database permissions.
- No new security-report control, firewall policy, or Panel-to-Node isolation work. The managed Panel directory remains writable by the service account.

## Decisions

### D1. One project-owned base policy and a reviewed upstream baseline

Keep policy in the base unit, never in a project-authored drop-in. Record the full directive set from the immutable upstream source revision associated with the selected baseline release, including `UMask=0077` and `ReadWritePaths` for the actual managed installation directory. Preserve the existing `RuntimeDirectory=gowave`, its mode and lifetime. Do not paper over `ProtectSystem=strict` with broader writable exceptions. The unit test must catch removal of the writable exception or another required directive from the rendered unit. Do not fetch a floating policy at install time.

An upstream drop-in on an existing host stays upstream-owned. Compare normalized effective values, not the byte representation or ordering of systemd lists. An incompatible override is reported and the install does not report success; the installer does not silently delete it. Changes to the upstream baseline require review, not a local fallback that silently removes sandbox directives.

### D2. Verify installation separately from common health checks

Use an explicit install-only check after the correct invocation is running. Read the loaded properties from systemd, reject unavailable or mismatched evidence, and check health and live database owner/mode. Keep the shared `verify_panel_startup` health contract unchanged for `channel` and `domain-change`. Tie the policy evidence to the intended running invocation: reloading a unit alone does not apply its sandbox to an existing process. Acceptance also observes a successful Panel database write through the running service and, in the update cell, a request written by the Panel to `/run/gowave`.

A verified draft checkpoint does not waive this read-back on resume. Recheck the live invocation without rewriting the unit, changing database permissions or restarting the Panel. If the read-back fails, retain the checkpoint and direct the operator to an explicit installer rerun. Check the running process's umask and mount namespace as well as `systemctl show`: systemd can report a reloaded unit's settings while the old process still serves.

### D3. Restart to apply changed startup inputs, not merely to repeat install

Compare the unit/startup inputs, including release assets and environment without logging credentials. A running legacy service that needs a policy or startup-input change gets one restart; repair permissions on the database and existing SQLite sidecars independently. An already compliant healthy service with unchanged inputs keeps its invocation. A stopped service is started and verified. Do not treat successful `daemon-reload` or a pre-existing health response as proof that a changed sandbox is running. The CLI test observes invocation identity, not only helper return codes.

### D4. Archive metadata describes the staged database; restore owns destination mode

Read mode/owner/group from the final staged SQLite member after the backup helper's normalization to `0600`. Do not infer this metadata from the source database, and do not widen the staged member to match the source. Keep the existing Format v1 fields and mode representation; this change does not revise metadata for other members. Restore publishes the database with `0600 gowave:gowave` before the service starts, using the managed destination policy, not archive-provided mode or ownership. Preserve the current archive validation, integrity and rollback contracts, including compatibility with older Format v1 metadata.

### D5. Separate the installation probe from the real update

`AIO-06` observes only fresh install state. Register equivalent drivers in both Podman suites, and wire a read-only probe into the live Master runner for both deployments. Keep `AIO-04`'s fresh-install drop-in assertion. The late or separate update acceptance is a dedicated disposable Podman cell, not a mutation of the ordinary AIO/Multi-Node cells. Use a fixed verified source/target pair for which the real Panel API and shipped helper offer and apply the target. During fixture preparation, validate availability and checksum verification for both releases and confirm their policy compatibility. If public discovery cannot reliably offer the fixed target, supply deterministic release metadata/assets to the isolated harness while exercising the shipped helper's verification and installation path. Do not use `latest`, substitute the helper, or accept a no-op.

Require the expected source build, absence of the upstream drop-in, a new completed helper invocation tied to this request, the expected target build serving, the upstream drop-in present, and equal before/after effective policy including writable paths and database permissions. Fail on missing evidence or an unavailable pair instead of reporting PASS. The live runner does not trigger an update.

The selected pair is `v1.3.2` → `v1.4.0`. Both are immutable published releases of `aaaSaZaN/gowave` that ship their own `SHA256SUMS`, and `v1.3.2` predates `v1.4.0`, so a Panel on `v1.3.2` is offered the newer release through the same discovery path a real host uses. The cell pins both tags and the checksums it verified, and records the observed source build, the helper invocation and the serving target build; a run that cannot obtain the pair reports it as unavailable instead of passing.

The cell was run on debian-13 (`podman-aio-20261203T084308-2648c823`, target `aio-2648c823`). It installed `v1.3.2` with `panel_version` pinned in the topology, the database already `0600 gowave:gowave` and no upstream drop-in. An authenticated `POST /api/system/updates/apply` answered 200, `POST`-side status reached `done` with `Updated to v1.4.0`, and the helper's own log recorded `Checksums match, downloaded build is v1.4.0`. After the restart the served build was `v1.4.0`, the upstream drop-in existed, the database stayed `0600 gowave:gowave`, health answered 200, and every asserted service property still matched the install baseline — `ReadWritePaths` simply carries `/opt/gowave` twice, because the upstream drop-in repeats the path the base unit already declares. `GET /api/system/updates/check` answers 502 inside the cell because the harness blocks `api.github.com`; the helper downloads `releases/latest` itself, so the offer-and-verify path still runs through the real release host. The evidence is `artifacts/podman-e2e/update-cell/panel-update-evidence.json`.

## Risks / Trade-offs

- Sandbox or property representation varies by distribution → normalize properties and prove the policy against all supported AIO images; compare security scores only with a same-image baseline if they are recorded.
- An upstream release changes its policy → the pinned update proof detects divergence; review the new baseline before claiming compatibility.
- Restored legacy archives carry older metadata → keep the format and apply the managed destination mode before publishing the database.
- Another change edits the acceptance catalog → regenerate derived parity and inventory from the combined tree; avoid fixed case totals in this plan.

## Migration Plan

No schema or archive format migration. Fresh installations receive the policy immediately. Existing hosts adopt it on a deliberate installer rerun; an earlier in-panel update may already have installed the upstream drop-in, but does not normalize existing SQLite file permissions. Successful restores enforce the same owner-only database mode. Uninstall still removes the managed base unit through its existing path.
