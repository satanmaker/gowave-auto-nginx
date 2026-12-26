---
name: acceptance-case
description: Add or change one Podman acceptance case across the case catalog, behaviors, traceability and the suite declaration. Use when a spec scenario, product behaviour or error path has to become a case in tests/cases, when the user says "add an acceptance case" or "cover this scenario", or when catalog, behavior or traceability audits report a missing, orphaned or unassigned case.
---

One acceptance case is declared in the catalog/behavior/traceability chain and
driven by a real acceptance suite; the old unittest class registry is gone.

## The chain

| # | Artifact | What it asserts | Validated by |
|---|---|---|---|
| 1 | `tests/cases/catalog.yaml` (generated) | the case exists: id, requirement, assertion, topology, environment | `catalog check` |
| 2 | `tests/cases/behaviors.yaml` | the case belongs to exactly one behaviour, with an error path | `catalog check` |
| 3 | `tests/cases/traceability.yaml` | the case answers a spec scenario or a recorded journey; static audits are named by id | `trace --strict` |
| 4 | `tests/cases/matrix.yaml` | topology, gate tier and runtime budget | `catalog check` |
| 5 | `tools/podman_e2e/aio.py` / `multi_node.py` / `panel_only.py` | the executable `Case` exists and its function returns literal evidence fields | `catalog generate` + `catalog check` |

`tests/cases/PARITY.md`, `docs/PODMAN_E2E_BEHAVIORS.md`, `docs/PODMAN_E2E_TRACEABILITY.md`,
`docs/PODMAN_E2E_DISCOVERY.md` counts and `docs/TEST_MAP.md` are generated or
checked; regenerate with the commands below instead of hand-editing generated
tables.

## Falsifiability

A case that cannot go red is not coverage. Name the product branch, guard or
observable the assertion pins and the mutation that removes it; read evidence
from the side the claim is about (observed status, parsed payload, process exit
status), never from a constant the fixture also asserts. Faults to the host are
restored in the same case. A new key in a returned evidence dict needs
`catalog generate`, and the dict keys must be literal in the function so the
registry can read them.

## Procedure

1. **Decide where the case is born.** A spec scenario is declared in the spec
   and classified in `tests/cases/scenarios.yaml`; a Podman-first case is an
   entry in `tools/podman_e2e/catalog.py`. Run `catalog generate` afterwards.
2. **Partition it into exactly one behaviour** in `behaviors.yaml`: `cases:` for
   establishing behaviour and `error_paths:` for refusal/boundary/rollback.
3. **Add the traceability row or journey** in `traceability.yaml`: a scenario
   row names `journeys`, `audits` or `jobs`; a live scenario journey goes under
   `journeys_by_requirement` with `steps`, `topologies` and `reason`. A static
   obligation maps to an id in `tools/podman_e2e/trace.py::AUDITS` whose command
   exists and runs in `lint-and-nonroot.yml`.
4. **Touch the matrix only for a new data-plane combination.**
5. **Declare and implement the case** in the suite module: no unit tests,
   mocks, fakes, shadowed system binaries, prepared verdict dictionaries or
   isolated calls to internal functions. Faults come from real files, processes
   or network conditions, and a measured outcome is observed from a real
   target. A case that only needs a static source contract belongs in an audit,
   not here. When a check is added or changed, update
   `tests/cases/check-inventory.yaml` and run `python3 -m tools.mock_audit`;
   explain the real observation in the pull request if the interaction is
   ambiguous.
6. **Regenerate and run the cheap gates** cheapest first.

## Commands

```bash
python3 -m tools.podman_e2e.catalog generate
python3 -m tools.podman_e2e.catalog behaviors --write
python3 -m tools.podman_e2e.trace --markdown
python3 -m tools.test_map generate
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
python3 -m tools.podman_e2e.gate --check
python3 -m tools.mock_audit
python3 -m tools.mock_audit --self-check
python3 -m tools.podman_e2e.harness_audit --self-check
```

Container proof is root-only and expensive:
`sudo python3 -m tools.run_podman_e2e --topology aio` (or `multi-node`,
`panel-only`). QEMU install/restore proof is `tests/systemd/cold_boot.sh debian-13`.
Do not launch a suite "to see if it works"; read the failure first.

## Reporting

Name each artifact touched and the gate that accepted it. State the run
directory, case ids and count when a suite ran; if no suite ran, say the case
has no execution evidence and that catalog/trace only prove declaration and
mapping. If an audit fails twice for the same cause, report the cause rather
than trying another edit.
