# Execution plan for the OpenSpec changes of the 2026-11-29 review

**Status: complete.** All fifteen changes named below were executed and archived by 2026-12-03, so
`openspec/changes/` holds only `archive`. The file stays as the record of the order and of the
evidence each step rested on.

Working plan for the fifteen changes that were active under `openspec/changes/` on 2026-11-30. It records the order,
the evidence the order rests on, and the gate that closes each step. It is not an OpenSpec artifact:
the source of truth for a change's scope is that change's own `tasks.md`, and the source of truth for
its progress is `openspec list --json`.

Re-derive the numbers before acting; they move as work lands.

```bash
openspec list --json          # completedTasks / totalTasks per change
openspec list --specs --json  # capability inventory
```

## 1. Where the package stands

| Change | Tasks | State |
|---|---|---|
| `acceptance-evidence-integrity` | 11/11 | implemented — `447694f`, two Podman cells PASS |
| `domain-change-completeness` | 10/10 | implemented — `5fc8295` |
| `readme-quick-start` | 2/2 | implemented — `## Quick start` / `## Быстрый старт` in both READMEs |
| `bare-host-bootstrap` | 0/11 | planned — not started |
| `remove-remote-panel-path` | 0/14 | not started |
| `harness-hygiene` | 0/90 | not started |
| `product-hardening-residual` | 0/14 | not started |
| `operator-verdict-fidelity` | 0/9 | not started |
| `draft-installer-identity` | 0/8 | not started |
| `node-onboarding-identity` | 0/29 | not started |
| `client-routing-presets` | 0/28 | planned — not started |
| `secret-and-destructive-paths` | 0/9 | not started |
| `transactional-install-rollback` | 0/9 | not started |
| `release-integrity` | 0/9 | not started |
| `spec-doc-alignment` | 0/39 | not started |

Three changes are implemented and only await archiving; twelve are unstarted at **269 tasks**.

## 2. What the order rests on

Two measurements, both re-runnable from the tree:

**Requirement text is never shared.** No `### Requirement:` block under `MODIFIED` or `REMOVED` is
claimed by two changes, and no `ADDED` name collides with a modified one. Archiving therefore imposes
no order; a change can be archived the moment its code lands.

**Files and test citations are shared.** Counting the paths each change names in its own artifacts
(`modules/…`, `tests/…`, `tools/…`, `gowave-auto.sh`, `gowave-node-auto.sh`, `README…`) gives the pairs
that force sequencing:

| Pair | Shared files | Why it forces an order |
|---|---|---|
| `remove-remote-panel-path` ↔ `harness-hygiene` | 6 | both rewrite the add-node refusal case and `test_wizard.py`; the case rewrite comes first or its hygiene fix is thrown away |
| `remove-remote-panel-path` ↔ `node-onboarding-identity` | 9 | signatures of `_wizard_onboard_record`, the inventory reader, the i18n keys and the add-node branch |
| `product-hardening-residual` ↔ `operator-verdict-fidelity` | 7 | `wizard.sh`, `ssh_bootstrap.sh`, `test_ssh_bootstrap.py`: the onboarding phase both edit |
| `product-hardening-residual` ↔ `node-onboarding-identity` | 6 | B07-01 remark uniqueness lives in `provision_hosts`, whose labels `node-onboarding-identity` rewrites; B11-03 in the same onboarding function |
| `operator-verdict-fidelity` ↔ `node-onboarding-identity` | 4 | B11-01 stage timing is the mechanism a new probe phase must use; B12-01 edits the recheck the resume path changes |
| `draft-installer-identity` ↔ `node-onboarding-identity` | 7 | the same draft document: identity and schema guard today, `schema_version` bump and label-field removal next |
| `harness-hygiene` ↔ `node-onboarding-identity` | 5 | citations into `test_api_client.py`, `test_podman_subscriptions.py`, `test_wizard.py` |
| `secret-and-destructive-paths` ↔ `transactional-install-rollback` ↔ `release-integrity` | 2 each | `gowave-node-auto.sh`, `tools/podman_e2e/aio.py`, `assets/backup/gowave-backup.sh` |
| `spec-doc-alignment` ↔ everything with cases | 7 | it repairs counts and citations that new cases move |
| `bare-host-bootstrap` ↔ `remove-remote-panel-path` | 5 | `gowave-auto.sh`, `tests/test_wizard.py`, `tests/run_ci.py`: the root guard and quick-start edits meet the add-node removal |
| `client-routing-presets` ↔ `harness-hygiene` | 8 | `tools/podman_e2e/*`, `tests/cases/matrix.yaml`, `tests/test_podman_*`: the sing-box pin and the `/singbox` check edit the harness files the hygiene pass cleans |
| `client-routing-presets` ↔ `node-onboarding-identity` | 8 | `modules/wizard.sh`, `modules/i18n.sh`, `tests/test_wizard.py`, subscription labels: both add a wizard question and touch the subscription summary |
| `client-routing-presets` ↔ `spec-doc-alignment` | 8 | `tests/test_podman_docs.py`, `docs/PODMAN_E2E_DISCOVERY.md`, quoted totals: new cases and a sing-box row move the counts the last change repairs |

## 3. The order

```
0  ARCHIVE THE FINISHED THREE        3 changes, 23 tasks   first, today
A0 bare-host-bootstrap              11   root-first start, root precondition
A  remove-remote-panel-path         14   unblocks the add-node path
B  harness-hygiene                  90   makes the acceptance verdicts mean something
C  product-hardening-residual       14   remark uniqueness, ssh-add abort
D  operator-verdict-fidelity         9   stage timing, recheck reasons
E  draft-installer-identity          8   draft identity and its shape guard
F  node-onboarding-identity         29   the onboarding order and the Panel-side country
G  client-routing-presets           28   optional client routing and sing-box 1.14.6
H  secret-and-destructive-paths      9   destructive paths, injection, secret scans
I  transactional-install-rollback    9   .env truncation, journal compensation
J  release-integrity                 9   supply chain, pinned installer
K  spec-doc-alignment               39   counts and citations, last
```

| Step | Why here | Gate |
|---|---|---|
| **0. Archive** | All three are implemented and their commits are ancestors of `HEAD`. While they stay open, every later rebase carries them and `openspec validate --specs` does not describe the base the next deltas are written against. | `openspec validate <name> --strict` → `openspec archive <name>` → `openspec validate --specs --strict` |
| **A0. `bare-host-bootstrap`** | It adds the root precondition to the entrypoint and recovery commands before A rewrites the add-node branch, so every later mutating path inherits the guard rather than re-arguing it. | its 3.1–3.3: `bash -n`/ShellCheck, nonroot suite, and the four pinned base images |
| **A. `remove-remote-panel-path`** | Deletes the off-host Panel branch inside `_wizard_onboard_record`, settles its signature and rewrites the add-node refusal case. Everything in C–F builds on that shape. | its 5.1/5.2: nonroot suite plus `MN-ADD-NODE-REFUSED` in both Podman contexts |
| **B. `harness-hygiene`** | 74 files and about forty vacuous assertions. It must follow A (or its fix to the refusal case is rewritten), and precede C–F, whose test files it cites by line. | its 7.1–7.3: falsifiability probe per case, `--check-completeness`, nonroot, affected cells |
| **C. `product-hardening-residual`** | B07-01 repairs the duplicate-remark guard on `PATCH`, B11-03 aborts onboarding when `ssh-add` fails — both inside what F rewrites. | its 11.1/11.2: nonroot, affected cells, a recorded failing assertion per finding |
| **D. `operator-verdict-fidelity`** | B11-01 repairs per-stage timing, the mechanism a new reachability phase uses; B12-01 edits the recheck path F changes. Sequential with C because they share seven files. | its 7.1/7.2 |
| **E. `draft-installer-identity`** | Changes the draft document whose `schema_version` F moves and whose label fields F removes. | its 4.1/4.2 |
| **F. `node-onboarding-identity`** | All five hard blockers are gone: one onboarding order, names asked in onboarding, `countryCode` in the node record, labels as flag + name + one transport token. | its groups 7–8: three Podman cells, nonroot, falsifiable new assertions |
| **G. `client-routing-presets`** | F settles the wizard, onboarding and subscription-label shape this question and the template apply build on; B has already cleaned the harness the sing-box pin edits. It must precede K, which recounts the cases it adds. | its 5.1–5.5: nonroot, a preset install, a positional no-op, a rollback, and the multi-node subscription bodies |
| **H–J. Independent product fixes** | They share `gowave-node-auto.sh`, `aio.py` and the backup script with each other, so they run in sequence. Order by severity: destructive `rm -rf` and command injection, then `.env` loss and compensation, then the supply chain. | each change's own nonroot run and affected cells |
| **K. `spec-doc-alignment`** | Thirty-four statements and every quoted total. Everything before it moves those totals; running it earlier means doing it twice. | its 5.1/5.2: `--strict`, `--check-completeness`, nonroot |

## 4. The fast path

Only A, C, D and E actually block `node-onboarding-identity`. `harness-hygiene` blocks the quality of
the evidence, not the code; `bare-host-bootstrap` is independent and can run first, and
`client-routing-presets` builds on F's wizard and B's harness cleanup:

```
A0 → A → C → D → E → F → B → G → H → I → J → K
```

Cost of taking it: `harness-hygiene` re-points its line citations in three test files after C–F, and
`client-routing-presets` adds cases to two of them after B, so the final line counts wait for K; the
acceptance verdicts of C–F rest on assertions it has not repaired — though the two Criticals of
the 2026-11-29 review are already closed by `acceptance-evidence-integrity`.

Taking it also requires one artifact edit first: `node-onboarding-identity` records in `## Coordination`
and in `design.md` that `harness-hygiene` is a hard blocker and lands first. That statement must be
narrowed before the work starts, not after.

## 5. Merging into `develop`

`spec/review-remediation` carries the whole package. One pull request for all of it is one acceptance
run but a single unreviewable diff and no way to revert one change. Eight pull requests, cut by step
boundary, give each group its own gate:

| PR | Changes | Boundary |
|---|---|---|
| 0 | `bare-host-bootstrap` | root-first start and the root precondition |
| 1 | `remove-remote-panel-path` | small isolated deletion |
| 2 | `harness-hygiene` | tests only, no product behaviour |
| 3 | `product-hardening-residual` + `operator-verdict-fidelity` | verdicts and onboarding, seven shared files |
| 4 | `draft-installer-identity` + `node-onboarding-identity` | draft shape and node identity |
| 5 | `client-routing-presets` | optional client routing and the sing-box 1.14.6 pin |
| 6 | `secret-and-destructive-paths` + `transactional-install-rollback` + `release-integrity` | Worker, backup, supply chain |
| 7 | `spec-doc-alignment` | documents and counts, once everything has settled |

Each PR is cut from `develop`, so the integration line never receives a half-applied group. The
acceptance gate runs on a pull request whose base is `develop`; a push to a feature branch starts
nothing, which is why the gate belongs to these merges rather than to the pushes before them.

## 6. Open choice

The order in section 3 is the recorded one — it matches the `## Coordination` notes already written
into seven changes' `tasks.md`. `bare-host-bootstrap` and `client-routing-presets` have no
Coordination section of their own; their placement at A0 and G is recorded here. Section 4 is the
alternative if the onboarding feature is wanted sooner. Nothing in the tree depends on which is
chosen except those notes, and they are cheap to narrow.
