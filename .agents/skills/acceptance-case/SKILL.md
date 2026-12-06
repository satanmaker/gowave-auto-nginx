---
name: acceptance-case
description: Add or change one Podman acceptance case across all five artifacts it lives in. Use when a spec scenario, a product behaviour, or an error path has to become a case in tests/cases, when the user says "add an acceptance case", "cover this scenario", or when a catalog, behaviour, traceability, or completeness audit reports a case that is missing, orphaned, or unassigned.
---

One acceptance case is written in five files, and each audit fails on the one that was skipped.

## When to use

- A spec scenario, a product behaviour, or an error path needs a case of its own.
- `catalog check`, `trace --strict`, or `--check-completeness` reports a missing case, an orphan, an open gap, or an unassigned `TestCase` class.
- An existing case changes its id, topology, gate, or the test that proves it.

Not for running the suites: that is a separate, root-only action (see Reporting).

## The chain

| # | Artifact | What it asserts | Validated by |
|---|---|---|---|
| 1 | `tests/cases/catalog.yaml` (generated) | the case exists: id, requirement, assertion, topology | `catalog check` |
| 2 | `tests/cases/behaviors.yaml` | the case belongs to exactly one behaviour, and that behaviour has an error path | `catalog check` |
| 3 | `tests/cases/traceability.yaml` | the case answers a spec scenario, and a test and CI job prove it | `trace --strict` |
| 4 | `tests/cases/matrix.yaml` | the case's topology, gate tier, and runtime budget | `catalog check` |
| 5 | `SUITES` in `tests/run_ci.py` | the `unittest` class that pins the case is run by a suite | `--check-completeness` |

`tests/cases/PARITY.md`, `docs/PODMAN_E2E_BEHAVIORS.md`, and `docs/PODMAN_E2E_TRACEABILITY.md` are generated. Never edit them by hand.

## A scenario becomes live the minute its delta is archived

`openspec archive <change> -y` applies each delta to `openspec/specs/<capability>/spec.md` and moves the directory. The next `catalog check` calls every new sentence a live scenario: `tests/cases/scenarios.yaml` has no classification for it, `catalog.yaml` has no case, and `trace --strict` prints `no row for the scenario`. That red is the archive telling the truth, not a bug in it — the scenario needs its case before the change is done. Finish steps 1–8 first, archive second; if the change was archived with a scenario unowned, treat the red gate as the open task it is and add the case now (`safe-http-logs` → `RED-03`, 2026-12-06).

A case is not the only number a new case moves. Three places hold the catalog's
size as a written literal, and each fails with a bare count mismatch rather than
a missing-case message:

- `tests/test_podman_docs.py` — `len(catalog["cases"])` and the per-environment
  counts in the `container` / `partial` / `live-only` row.
- `docs/PODMAN_E2E_DISCOVERY.md` — the prose total, the table's `container`
  row, and the `the other N entries are Podman-first` sentence.
- `tests/test_podman_catalog.py` — `len(self.extras)` for the Podman-first
  total, in `TestPodmanFirstPromotion`.

The `evidence:` list of a driver is read back from that driver's source: keep
every fact a literal `evidence["key"] = …` assignment. A helper that returns a
computed dictionary collapses the derived list and reddens both topologies, and
a new key needs `catalog generate` before `catalog check` can pass.

The message names the artifact that is missing:

- `Case is mapped to no behavior` / `no suite declares the case` → 2 or 6.
- `Behavior has no error-path case` → 2, and the case proves only the happy path.
- `orphan case: … is mapped to no scenario` / `no row for the scenario` → 3.
- `Unassigned TestCase classes` → 5.

## Falsifiability

A case that cannot go red is not coverage. Every assertion names the input that makes it fail, and every evidence field is a measurement:

- name the product branch, guard or observable the assertion pins, and the mutation that removes it. If deleting that branch leaves the case green, the case is the defect — fix it before adding another.
- write evidence from what was read on the side the claim is about — an observed status code, a parsed payload, a process's own exit status — never from a constant the fixture also asserts, or from a harness wrapper's status.
- a claim that a signal ended the product names the process or process group it signalled and records that process's own status; a wrapper's death is not evidence the product died.
- record the mutation probe in the case evidence: the mutation applied, and the failure it produced (or an explicit inapplicable rationale). A touched case without a probe is unfinished.
- a case that faults the host — stops a unit, closes a port, removes a file —
  restores it inside the same case and asserts the restoration before returning.
  The host outlives the case: one that leaves a unit down fails every case after
  it, and the run then reports a product defect the harness caused.
- a probe that waits for a record to land polls a bounded window; a fixed
  `time.sleep` is refused by `tests/test_podman_readiness.py` unless it sits in
  a helper whose name starts with `wait_`. Wait for growth, then read.

## Procedure

1. **Decide where the case is born.** A case with a spec scenario starts as a scenario in `openspec/specs/live-vps-e2e/spec.md`. A Podman-first case (including every `AIO-DP-*` / `MN-DP-*`) is an entry in `PODMAN_FIRST_CASES` or `data_plane_cases()` in `tools/podman_e2e/catalog.py`. Then regenerate: this rewrites `catalog.yaml` and `PARITY.md`, so a hand edit to either is lost.
2. **Partition it into exactly one behaviour** in `behaviors.yaml`: `cases:` for what establishes the behaviour, `error_paths:` for what exercises its failure. A behaviour whose only cases are its happy path is refused, so name the case that proves the refusal, the boundary, or the rollback. The entry's `gate` must equal the case's gate and its `topology` list must cover every topology its cases run in.
3. **Add the traceability row** in `traceability.yaml`, one row per spec scenario, naming `cases`, `topologies`, `tests` (`tests.<module>.<Class>[.<method>]`), and `jobs`. A case serving a requirement with no scenario goes under `cases_by_requirement` with a `reason`.
4. **Touch the matrix only when the case is a new data-plane combination**: the id pattern and `positive_case_counts` are declared per topology, and `gate: [pre-push, …]` plus `runtime_budget` are read from here.
5. **Register the test class** in `SUITES` in `tests/run_ci.py`. A class nobody assigns, or an entry naming a class that is gone, fails the completeness check.
6. **Declare the case in the suite**, in `tools/podman_e2e/aio.py` or `tools/podman_e2e/multi_node.py`: the traceability audit resolves ids from those declarations, so an id that exists only in YAML is reported as one no suite declares.
7. **Regenerate both rendered pages** after every YAML edit — the audit re-renders and compares, so an edited table without a regenerated page fails the same check.
8. **Run the cheap gates** in the order below, cheapest first, before claiming anything.

## Commands

```bash
python3 -m tools.podman_e2e.catalog generate            # after spec / PODMAN_FIRST_CASES edits
python3 -m tools.podman_e2e.catalog check               # catalog + behaviour partition + rendered page
python3 -m tools.podman_e2e.catalog behaviors --write   # rewrite docs/PODMAN_E2E_BEHAVIORS.md
python3 -m tools.podman_e2e.trace --strict              # rows, ids, tests, jobs, no open gaps
python3 -m tools.podman_e2e.trace --markdown            # rewrite docs/PODMAN_E2E_TRACEABILITY.md
python3 tests/run_ci.py --check-completeness
python3 -m unittest -v tests.test_podman_traceability
python3 -m unittest -v tests.test_podman_behaviors
```

All of the above run as a normal user. Container proof is root-only and expensive:
`sudo python3 -m tools.run_podman_e2e --topology aio` or `--topology multi-node`. Do not launch a suite "to see if it works"; read the failure first.

## Reporting

- Name each artifact touched and the gate that accepted it, in the order above. A green exit status is not evidence that the behaviour is proven.
- State the sample: which run directory, which case ids inside it, how many cases the run reported.
- If no suite ran, say the new case has no execution evidence yet, and that `catalog check` and `trace --strict` prove only that the case is declared and mapped.
- If an audit fails twice for the same reason, report the cause instead of trying another edit.
