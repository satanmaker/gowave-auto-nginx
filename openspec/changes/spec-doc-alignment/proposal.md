# Proposal

## Why

The 2026-11-29 review found 26 places where the normative text or a durable document disagrees with the code, with another normative document, or with itself. Four of them are contradictions inside the current main specs, which means two readers of the same repository derive opposite acceptance criteria:

- **B17-01.** `live-vps-e2e` requires "exactly three required Master domains" in one requirement while another requirement and the implementation treat Vision as independently optional.
- **B18-01.** `podman-e2e` restates a parity split (115/8/2) that the enforced inventory and `PARITY.md` contradict (111/12/2); the spec is a second source of truth for a number it does not own.
- **B18-02.** `panel-node-integration` requires a profile with all five inbounds and then requires exactly four UUIDs and exactly four compiled inbounds.
- **B18-03.** `vps-security` forbids `fallocate` on XFS in its statement and permits it in its own scenario, while the code uses `fallocate` first.
- **B18-04.** `panel-node-integration` says multi-node client tunneling is deferred and must return exit 77, while `podman-e2e` requires those data-plane cases in the pre-push gate.

The rest are durable documents that misstate the product: `AGENTS.md` names a `config/` directory that does not exist, `.gitignore` silently hides new files matching `*review*`/`*audit*`, `README.ru.md` has a broken section, the notices name a component the repository does not ship, and the E2E discovery/traceability pages disagree with the catalog and the workflows.

## What Changes

- Correct the four main-spec contradictions so each has one canonical statement.
- Correct the durable documents that misstate the product.
- Add or extend tests that pin the numbers, names and ports the documents quote.
- Do **not** rewrite archived change snapshots; they are the historical record. Where an archived contradiction still misleads, the durable document that cites it is corrected instead.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `live-vps-e2e`: Vision is optional in every topology.
- `podman-e2e`: the parity split matches the inventory.
- `panel-node-integration`: the profile holds the inbounds it actually has; multi-node data-plane cases run in the gate.
- `vps-security`: swap allocation does not use `fallocate` on XFS.

## Impact

`openspec/specs/{live-vps-e2e,podman-e2e,panel-node-integration,vps-security}/spec.md`, `AGENTS.md`, `.gitignore`, `README.ru.md`, `THIRD_PARTY_NOTICES.md`, `docs/PODMAN_E2E_DISCOVERY.md`, `docs/PODMAN_E2E_TRACEABILITY.md`, `docs/e2e-test-scenarios.html`, `tests/cases/{catalog.yaml,matrix.yaml,PARITY.md}`, `tests/test_podman_docs.py`, `tests/test_podman_traceability.py`, and the unarchived `openspec/changes/operator-feedback/proposal.md` wording.

One finding (B18-03) cannot be settled by text alone: the `vps-security` requirement forbids `fallocate` on XFS, while its own scenario and `modules/security.sh:226` allow it. This change takes the requirement as canonical — a `fallocate`-created file carries unwritten extents, and whether `swapon` accepts them on XFS depends on the running kernel, with Debian 12 among the supported platforms — so it also repairs the swap branch in `modules/security.sh` and pins it with a test in `tests/test_root.py`. That is the only product behaviour change here; every other task edits documents or tests.
