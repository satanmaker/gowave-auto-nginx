# Design

## Context

See [proposal.md](proposal.md). OpenSpec keeps the current truth in `openspec/specs/<capability>/spec.md`; archived changes under `openspec/changes/archive/` are snapshots of what a past change said. The review found contradictions in both, but they need different treatment.

## Goals / Non-Goals

**Goals.** One canonical statement per behaviour. Every durable document that a reader or a test treats as truth agrees with the code. The numbers the documents quote are pinned by a test.

**Non-Goals.** Rewriting archived change snapshots (`design.md`, `tasks.md`, archived spec deltas). They record what was decided then; editing them falsifies the audit trail. Where an archived contradiction still misleads, the durable document or the main spec that inherited it is corrected, and the archive is left as history.

## Decisions

1. **Main specs win, and are corrected in place through MODIFIED deltas.** Four requirements are rewritten with their existing headings and their scenarios carried, so nothing is silently dropped: `Local interactive operator entrypoint`, `Live scenario parity`, `Exact Node Config Profile and Inbound Association Payload`, `Multi-Node Distributed Edge Podman Verification Gate`, `Optional Swap Space Management`.
2. **Vision is optional everywhere.** The entrypoint requires two Master domains (Panel, REALITY) and two Worker domains (NGINX, REALITY); Master Vision and Worker Vision are independently optional. A topology without Vision is valid and is the eight-endpoint case the rest of the spec already describes.
3. **Counts live in the inventory.** The parity requirement no longer quotes a classification count; `tests/cases/PARITY.md` and `catalog.py` are the only sources, and a test asserts the requirement quotes none so the next case can be added without editing a spec.
4. **Inbound counts follow the profile.** A profile has four inbounds without Vision and five with it; the node association and the compiled-config checklist require "every inbound belonging to the profile", not a fixed four.
5. **Multi-node data plane is container-proved.** The testbed requirement no longer returns 77 for the multi-node data-plane cases; those cases run in the pre-push gate with their independently enabled Vision inbounds, and the legacy exit-77 sentence is removed.
6. **Swap follows the filesystem.** XFS uses `dd` (no unwritten extents), Btrfs uses `btrfs filesystem mkswapfile`, other filesystems may use `fallocate` when it succeeds and fall back to `dd`.
7. **`.gitignore` matches intent, not substrings.** Replace `*review*`/`*audit*` with the specific generated names, or add explicit negations, so a new tracked file cannot be hidden by a broad pattern.

## Risks / Trade-offs

- Correcting a requirement changes what a future archive applies to the main spec. Each rewrite keeps the original scenarios, so the archive replaces the text without losing coverage.
- The `.gitignore` change may surface files that were previously ignored; the task lists them for an explicit decision rather than silently tracking credentials.
- Archived snapshots remain contradictory by design. The durable pages that cite them are corrected, and the policy is stated here so a future reviewer does not reopen it as a defect.
