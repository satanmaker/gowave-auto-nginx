# Tasks

## 1. Correct the main-spec contradictions (5)

- [x] 1.1 B17-01 `openspec/specs/live-vps-e2e/spec.md:1059` — `Local interactive operator entrypoint` makes Master Vision a third required Master domain, while `Independent Optional Vision Domains` in the same spec and `tools/live_vps/operator.py` treat Vision as optional per host and the eight-endpoint topology as valid (+3 more). Acceptance: after the delta applies `grep -c 'three required Master domains' openspec/specs/live-vps-e2e/spec.md` returns 0, the requirement demands two Master and two Worker domains with Vision independently optional, and `openspec validate --specs --strict` passes.
  - Done: `openspec/specs/live-vps-e2e/spec.md` now carries the delta's requirement: exactly two Master and two
    Worker domains, each host's Vision domain independently optional and adding only its own inbound.
    `grep -c 'three required Master domains'` → `0`; the rule sentence appears once; the two delta scenarios
    without a container case were folded into that sentence, so `python3 -m tools.podman_e2e.catalog check`
    stays `CATALOG: PASS`; `openspec validate --specs --strict` → `Totals: 12 passed, 0 failed`.
- [x] 1.2 B18-01 `openspec/specs/podman-e2e/spec.md:459` — `Live scenario parity` quotes the plan-time split 115 container / 8 partial / 2 live-only while the enforced inventory `tests/cases/PARITY.md` and the counts in `tools/podman_e2e/catalog.py` hold 111/12/2, so the requirement is a second source of truth for a number it does not own (+1 more). Acceptance: `grep -c '115 are container-reproducible' openspec/specs/podman-e2e/spec.md` returns 0, a test in `tests/test_podman_docs.py` fails when the requirement quotes any classification count, and `python3 -m tools.podman_e2e.catalog check` reports `CATALOG: PASS`.
  - Done: the delta's `Live scenario parity` requirement is applied — the checked-in inventory is the only
    record of counts and the requirement `MUST NOT restate a count`.
    `grep -c '115 are container-reproducible' openspec/specs/podman-e2e/spec.md` → `0`, and
    `tests/test_spec_statements.py::…test_live_scenario_parity_restates_no_classification_count` refuses any
    `N container|partial|live-only` in the block; `catalog check` → `CATALOG: PASS`.
- [x] 1.3 B18-02 `openspec/specs/panel-node-integration/spec.md:107` — `Exact Node Config Profile and Inbound Association Payload` pairs a GIVEN of a profile holding all five MVP inbounds with a THEN of four UUIDs and a compiled-config checklist of exactly four inbounds, so no Vision deployment can satisfy the requirement (+2 more). Acceptance: `grep -c 'exactly 4 inbounds' openspec/specs/panel-node-integration/spec.md` returns 0, both the association and the checklist require every inbound belonging to the profile (four without Vision, five with it), and `openspec validate --specs --strict` passes.
  - Done: the association requirement now demands that every active inbound assigned to the node belongs to the
    single active profile (four without Vision, five with it), and the compiled-config checklist follows the
    same rule. `grep -c 'exactly 4 inbounds'` → `0`; the guard is
    `tests/test_spec_statements.py::…test_the_association_requires_every_inbound_of_the_profile`;
    `openspec validate --specs --strict` passes.
- [x] 1.4 B18-04 `openspec/specs/panel-node-integration/spec.md:140` — `Multi-Node Distributed Edge Podman Verification Gate` still returns exit 77 until full multi-node client tunneling exists, while `openspec/specs/podman-e2e/spec.md` requires the 16/18/20 MN-DP cases in the pre-push gate and the catalog lists them as container cases (+2 more). Acceptance: `grep -n 'exit code 77' openspec/specs/panel-node-integration/spec.md` returns no hit, the testbed requirement runs the catalog's multi-node data-plane cases, and `python3 -m tools.podman_e2e.catalog check` reports `CATALOG: PASS`.
  - Done: the testbed gate requires the catalog's multi-node data-plane cases and refuses a scaffold's answer
    without naming an exit code. `grep -n 'exit code 77' openspec/specs/panel-node-integration/spec.md` → no
    hit; the guard is `tests/test_spec_statements.py::…test_the_testbed_gate_names_no_scaffold_exit_code`;
    `catalog check` → `CATALOG: PASS`.
- [x] 1.5 B18-03 `openspec/specs/vps-security/spec.md:87` — `Optional Swap Space Management` forbids `fallocate` on XFS in its statement while its own scenario allows `others via fallocate/dd` and `modules/security.sh:226` takes `fallocate` on every non-Btrfs root including XFS (+1 more). Acceptance: the applied requirement and scenario both name `dd` on XFS, `modules/security.sh` no longer reaches `fallocate` on an XFS root, and a guard test in `tests/test_root.py` for that branch is red on today's code and green after the fix, with `openspec validate --specs --strict` passing.
  - Done: the requirement states `dd if=/dev/zero` on XFS, `btrfs filesystem mkswapfile` on Btrfs and
    `fallocate` with a `dd` fallback elsewhere; `modules/security.sh` takes `dd` on an XFS root and keeps
    `fallocate` only on other filesystems. `grep -c 'strictly avoiding'` → `0`;
    `tests/test_root.py::TestSwapAvoidsFallocateOnXfs` drives the shipped `configure_swap` with `findmnt`
    reporting `xfs` and asserts `fallocate` never ran while `dd` and `mkswap` did, and that `ext4` keeps the
    fast path — red on the pre-fix module (`'fallocate' unexpectedly found in 'fallocate -l 1G …'`), green
    after. `bash -n` and `shellcheck --severity=error modules/security.sh` clean;
    `openspec validate --specs --strict` passes.

## 2. Correct the durable documents (10)

- [x] 2.1 B01-01 `AGENTS.md:32` — the architecture map names a `config/` directory that neither git nor the tree holds (systemd units and logrotate files are heredocs inside the scripts) and lists `modules/systemd.sh`, `modules/api.sh` and `modules/ufw.sh`, which do not exist (+1 more). Acceptance: `grep -c 'config/ ' AGENTS.md` returns 0, every path in the map resolves on disk, and a test that walks the block is registered in the nonroot suite and passes under `python3 tests/run_ci.py --suite nonroot`.
  - Done: `grep -c 'config/ ' AGENTS.md` → `0`. The map now names `gowave-auto.sh`,
    `gowave-node-auto.sh`, `gowave-cleanup.sh`, `assets/{backup,cover-sites,security,xray}`,
    `modules/`, `tests/`, `docs/` and `tools/`, every one of which resolves on disk, and
    it no longer lists `modules/systemd.sh`, `modules/api.sh` or `modules/ufw.sh`.
    `tests/test_agents_map.py::TestAgentsArchitectureMap` (3 cases, registered in the
    nonroot suite) rebuilds each path from its parent in the block and requires it to
    exist, requires the three entrypoints, and refuses the four stale names — red on
    the old map (`Lists differ: ['config'] != []`), green after.
    `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.
- [x] 2.2 B01-02 `.gitignore:7` — the broad patterns `*review*` and `*audit*` hide any new file whose name contains those substrings, so `git check-ignore tests/test_review_helper.py` answers `.gitignore:7:*review*` and a new test or module is silently kept out of the tree and CI (+1 more). Acceptance: `git check-ignore tests/test_review_helper.py` exits 1 while `.qwen/reviews/` stays ignored, and every file the narrower rules newly expose is listed in this change with an explicit decision.
  - Done: the `.gitignore` rules are anchored (`/openspec_gowave_*.txt`, `/REMEDIATION_REPORT.md`,
    `/*audit*.md`, `/*review*.md`, `/artifacts/review-*.md`, `/artifacts/*audit*.md`) with the reason in a
    comment. `git check-ignore -q tests/test_review_helper.py` → rc=1 and `modules/audit_helper.py` → rc=1,
    while `artifacts/review-unified-interactive-deployment-20261121.md` → rc=0 and `.qwen/reviews/2026-12-01.md`
    → rc=0. `tests/test_gitignore_rules.TestIgnoreRulesAreNarrow` (2 cases, registered in the nonroot suite)
    is red on the old file and green after. Newly exposed and decided: `TECHNICAL_AUDIT.md` and its archived
    copy stay tracked documents the rules no longer ignore; nothing else in `git ls-files` matches either
    word.
- [x] 2.3 B02-01 `README.ru.md:534` — the Worker summary section is broken: the item stops at «Трафик», its closing items and paragraphs sit under a duplicated `### Закреплённое ядро Xray` heading that also appears at line 630, and `README.md` carries the same text intact (+3 more). Acceptance: `grep -c '### Закреплённое ядро Xray' README.ru.md` returns 1, and a parity test added to `tests/test_readme.py` that compares the section's items with `README.md` is red on the current file and green after the repair.
  - Done: the three outcome bullets and the failed-Worker paragraph sit under their own
    `### Читайте итог и повторяйте только упавший узел` heading again, and
    `grep -c '### Закреплённое ядро Xray' README.ru.md` → `1`.
    `tests/test_readme.py::TestTheResultSectionsStayPaired` compares that section with
    `### Read the final result and retry only the failed node` in `README.md` by bullet and non-empty
    paragraph count and pins the single Xray heading; it failed `1 != 3` on the broken file and passes
    now.
- [x] 2.4 B02-02 `THIRD_PARTY_NOTICES.md:60` — the notice claims embedded LibreSpeed speedtest assets under LGPL-3.0, while `git ls-files` holds no speedtest asset and `librespeed|speedtest` matches only the notice itself and `CONTRIBUTING.md`. Acceptance: either the assets are in the tree (`git ls-files | grep -i -E 'speed|lbre'` returns a hit) or the line is removed so `grep -ci 'speedtest' THIRD_PARTY_NOTICES.md` returns 0.
  - Done: the LibreSpeed/LGPL-3.0 section is removed from `THIRD_PARTY_NOTICES.md` — no speedtest asset
    exists in `git ls-files` — and `grep -ci 'speedtest' THIRD_PARTY_NOTICES.md` → `0`. The attribution list
    in `CONTRIBUTING.md` keeps `mozaroc` and `MHSanaei` only.
- [x] 2.5 B04-01 `docs/PODMAN_E2E_DISCOVERY.md:62` — the page states twice that panel-only has no product case and no workflow gate, while `docs/PODMAN_E2E_BEHAVIORS.md` holds six `PO-*` cases and `.github/workflows/podman-acceptance.yml` runs a required panel-only job (+1 more). Acceptance: the panel-only row names its six cases and the `panel-only-required` job, and `python3 -m unittest tests.test_podman_docs.TestDiscoveryInventory` passes with an assertion that is red on today's sentence.
  - Done: the panel-only bullet names the eight cases the catalog declares for the topology
    (`PO-INSTALL`, `PO-HOST`, `PO-API`, `PO-SQUAD`, `PO-SQUAD-REFUSED`, `PO-FIREWALL`, `PO-UNREACHABLE`,
    `MN-ADD-NODE-REFUSED`) and both jobs that carry it (`panel-only-podman-acceptance`,
    `panel-only-required`); the sentence "The topology has no product case yet" is gone.
    `tests/test_podman_docs.TestDiscoveryInventory::test_the_panel_only_bullet_names_the_cases_that_run`
    derives the cases from `tests/cases/catalog.yaml` and the jobs from the workflow — red on
    `HEAD:docs/PODMAN_E2E_DISCOVERY.md`, green after. `python3 -m unittest
    tests.test_podman_docs.TestDiscoveryInventory` → 7 tests, OK.
- [x] 2.6 B04-02 `docs/PODMAN_E2E_DISCOVERY.md:865` — the workflow table says `podman-acceptance.yml` runs four jobs (two topologies × plain and `--require-group recovery`), while the file defines five suite jobs — aio, multi-node, panel-only, aio-recovery and multi-node-recovery — besides the prep job. Acceptance: the row names five suite jobs (three plain, two recovery), and a test that counts the jobs in `.github/workflows/podman-acceptance.yml` and compares them with the page is red on today's `four jobs`.
  - Done: the workflow row names five suite jobs — `aio-podman-acceptance`,
    `multi-node-podman-acceptance`, `panel-only-podman-acceptance`, `aio-lifecycle-recovery`,
    `multi-node-lifecycle-recovery` — and no longer says four.
    `test_the_workflow_row_counts_the_jobs_the_workflow_defines` counts the jobs that fan out over the
    distribution matrix (the five `*-required` aggregators are excluded, and the docstring says why) and
    requires the row to state that number in words; red on today's `four jobs`, green after.
- [x] 2.7 B04-03 `docs/PODMAN_E2E_TRACEABILITY.md:175` — the subscription-policy row calls a missing or blank User-Agent header `an outcome rather than a canned 403`, while `tools/live_vps/subscriptions.py` pins `SUBSCRIPTION_UA_REFUSAL_STATUS = 403` and both suites compare against that constant. Acceptance: the row states the 403 pin and cites `SUBSCRIPTION_UA_REFUSAL_STATUS`, and a test asserts the page's refusal sentence against that constant, red on today's wording.
  - Done: the subscription-policy row states the pin — "compare the answer with the status pinned as
    SUBSCRIPTION_UA_REFUSAL_STATUS = 403 in tools/live_vps/subscriptions.py" — and the agreement text lives
    in `tests/cases/traceability.yaml`, with the page regenerated by `python3 -m tools.podman_e2e.trace
    --markdown` (`68 scenarios, 68 rows, 0 gaps`).
    `tests/test_podman_traceability.py::TestTraceabilityRules::test_the_subscription_contract_names_the_pinned_status`
    reads the number out of `tools/live_vps/subscriptions.py` and requires it in the row — red on the old
    sentence (`'canned 403' unexpectedly found`), green after; the class is 63 tests, OK. The regeneration
    also caught a row the parity rewrite of task 1.2 had left behind, so the table now carries
    `Live scenario parity / The specification does not restate counts`.
- [x] 2.8 B04-04 `docs/PODMAN_E2E_DISCOVERY.md:74` — both durable pages cite change directories that do not exist (`openspec/changes/podman-full-e2e/design.md` twice here and two `live-vps-e2e` delta paths in `docs/e2e-test-scenarios.html`), while `openspec/changes/` holds no such directory (+2 more). Acceptance: a test that resolves every `openspec/changes/...` path named by the two pages is red on today's links and green once each points at `openspec/specs/` or `openspec/changes/archive/`.
  - Done: both citations point at `openspec/changes/archive/2026-11-19-podman-full-e2e/design.md`, whose
    `§Topologies` and `§Scope boundary` headings exist.
    `tests/test_podman_docs.py::TestDurablePagesResolveWhatTheyCite::test_every_cited_change_path_exists`
    resolves every `openspec/changes/<dir>/<file>` path cited by the seven durable pages and requires a
    non-empty citation set; it failed with `['openspec/changes/podman-full-e2e/design.md']` on the old text
    and passes now.
- [x] 2.9 B04-05 `docs/e2e-test-scenarios.html:23` — the page is an orphan of a failed markdown conversion: no doctype, literal `**GIVEN**`, `---` glued to THEN blocks, tokens such as `rejectionreason`, the whole document in one ~68 000-character line, and no generator, test or page references it. Acceptance: the page is either regenerated by a checked-in generator with a test that re-renders it, or deleted and unlinked so `grep -rn 'e2e-test-scenarios' --exclude-dir=.qwen --exclude-dir=openspec/changes .` returns no hit.
  - Done: `docs/e2e-test-scenarios.html` is deleted with `git rm`, its only other mention — a row of
    `docs/TRIAGE-2026-11-29.md` — now names the finding instead of the file, and
    `grep -rn 'e2e-test-scenarios' --exclude-dir=.qwen --exclude-dir=.git --exclude-dir=changes .` returns
    no hit; the one remaining occurrence is this task's own text.
    `TestDurablePagesResolveWhatTheyCite::test_no_html_page_under_docs_is_an_unreferenced_fragment` requires
    every `docs/*.html` to start with a doctype and to be named by a tracked file, anchored by a scan that
    must find `PODMAN_E2E_DISCOVERY.md`; restoring the page failed it with `['e2e-test-scenarios.html']`.
- [x] 2.10 B17-03 `openspec/changes/operator-feedback/proposal.md:12` — the proposal promises `DNS and TCP reachability diagnostics`, while its design decision 4, the `install-preflight` delta and task 3.1 record that the provider cannot open a raw TCP connection and the probes are ICMP before installation and HTTPS on 443 afterwards (+2 more). Acceptance: `grep -c 'DNS and TCP' openspec/changes/operator-feedback/proposal.md` returns 0, the summary names the DNS, ICMP and HTTPS probes, and `openspec validate operator-feedback --strict` passes.
  - Done: the archived `openspec/changes/archive/2026-11-29-operator-feedback/proposal.md` promises
    "DNS, ICMP and HTTPS reachability diagnostics", with ICMP before installation and HTTPS on 443 once
    that listener serves, never a raw TCP connect — matching design decision 4 and the live
    `install-preflight` requirement — and `grep -c 'DNS and TCP'` on it → `0`.
    `openspec validate operator-feedback --strict` cannot run because the change is archived
    (`Unknown item 'operator-feedback'`), so the gate is `openspec validate --specs --strict` → `12 passed,
    0 failed`. `tests/test_spec_statements.py::test_reachability_is_icmp_before_install_and_https_after`
    holds the live sentence and the archived proposal together.

## 3. Pin the quoted numbers and identifiers (4)

- [x] 3.1 B19-01 `tests/cases/catalog.yaml:3692` — the catalog reuses the NEG-02..NEG-06 identifiers for cases that witness other matrix rows (NEG-02 witnesses NEG-14, NEG-03 NEG-13, NEG-05 NEG-11/12, NEG-06 NEG-15) while the real NEG-02 row — target SSH port closed — is witnessed only by the collective NEG-04 conjunction, so an auditor matching by id reads the wrong case (+2 more). Acceptance: every NEG case id names the matrix row it witnesses, `python3 -m tools.podman_e2e.catalog generate` leaves `tests/cases/catalog.yaml` unchanged, and `python3 -m tools.podman_e2e.catalog check` reports `CATALOG: PASS`.
  - Done: every negative case id now names the rows its scenario witnesses:
    `NEG-01-15`, `NEG-14`, `NEG-13`, `NEG-01-10`, `NEG-11-12`, `NEG-15`, and the two
    properties `NEG-ALL-PASS` and `NEG-NOT-SKIPPED`. `CASE_ID_OVERRIDES` in
    `tools/podman_e2e/catalog.py` renames them where they are derived, and
    `LIVE_PARITY_OBSERVERS`, `MATRIX_CASE_ID`, `TEN_CASE_ID`, `negative_journal.CASE_ID`,
    row NEG-13's witness, `behaviors.yaml`, `traceability.yaml`,
    `docs/PODMAN_E2E_DISCOVERY.md` and the two negative test modules follow.
    `python3 -m tools.podman_e2e.catalog generate` is a no-op after the regenerated
    commit and `catalog check` → `CATALOG: PASS`; `python3 -m tools.podman_e2e.trace
    --strict` → `68 scenarios, 68 rows, 0 gaps`.
    `tests/test_podman_negative_matrix.py::TestNegativeCaseIds` compares the rows an id
    names with the rows its `live_scenario` names and refuses a case that reuses a
    row's number — red on the old catalog (the two sets differ for five cases), green
    after; `python3 -m unittest tests.test_podman_negative_matrix
    tests.test_podman_negative_journal` → OK.
- [x] 3.2 B20-03 `tests/cases/matrix.yaml:208` — the comment above panel-only claims `Its budget matches the Multi-Node one` while its `runtime_budget_seconds` is 4500 and the multi-node cell carries 6300 (+1 more). Acceptance: the comment states 4500 and why it differs, and a test that reads the panel-only block and compares the comment's number with `runtime_budget_seconds` is red on today's file.
  - Done: the comment above the panel-only block states 4500 s, why it is not the
    6300 s the Multi-Node cell carries, and the measured PASS cell
    (`podman-panel-only-20261201T143148-51c5a0b5`, 1079 s of 4500 s) it rests on.
    `tests/test_podman_matrix.py::TestMatrixCatalog::test_the_panel_only_comment_states_the_budget_it_documents`
    reads the comment above the block, requires the block's own
    `runtime_budget_seconds` in it, and refuses "matches the Multi-Node one" while the
    two budgets differ — red on the old comment (`4500 not found in [6300]`), green
    after.
- [x] 3.3 B31-01 `tests/test_podman_docs.py:1924` — `TestContourBoundary` pins the archived `podman-full-e2e` design note's stale scope (`213 catalogued cases`, `203 container`, `8 partial`, `2 live-only`, `names the ten cases`) instead of deriving the numbers from the catalog, so it blocks the note's correction while the page and `tests/cases/catalog.yaml` hold 264 entries (250/12/2, fourteen) (+2 more). Acceptance: `grep -c '213 catalogued cases' tests/test_podman_docs.py` returns 0, the guard compares the page's 264/250/12/2 with the catalog it reads, `python3 -m unittest tests.test_podman_docs` passes, and `docs/TRIAGE-2026-11-29.md` records the note as the historical record it is.
  - Done: `grep -c '213 catalogued cases' tests/test_podman_docs.py` → `0`.
    `TestContourBoundary::test_the_page_scope_counts_are_the_catalog_counts` reads
    `counts` from `tests/cases/catalog.yaml` (269 entries: 125 live scenarios — 111
    container, 12 partial, 2 live-only — and 144 Podman-first), requires the two
    totals to agree with their groups, and compares the discovery page with them;
    the contour test now checks only that the archived design still names the same
    three contours, because the design is a snapshot. `python3 -m unittest
    tests.test_podman_docs.TestContourBoundary` → 7 tests, OK. `docs/TRIAGE-2026-11-29.md`
    records B31-01 as the historical snapshot it is.
- [x] 3.4 B39-01 `tests/test_podman_traceability.py:61` — the comment above `test_every_spec_scenario_has_exactly_one_row` explains the pinned number with arithmetic for 56 scenarios (`55` after `podman-ci-throughput` plus one from `clarify-deployment-wizard`), while the assertion pins 67 (+1 more). Acceptance: the comment's reasoning accounts for 67, the expected count is derived from the scenario headings of the spec the trace reads, and `python3 -m unittest tests.test_podman_traceability` passes with 67 scenarios and 67 rows.
  - Done: the arithmetic comment is gone: the expectation is now the spec's own
    scenario headings, counted once and required to be unique, and the table is
    required to hold one row per heading and no row the spec no longer states.
    `python3 -m unittest
    tests.test_podman_traceability.TestTraceabilityRules.test_every_spec_scenario_has_exactly_one_row`
    → OK (68 headings, 68 rows); `docs/TRIAGE-2026-11-29.md` records that the number is
    derived.

## 4. Archive policy and accepted exceptions (18)

- [x] 4.1 Do not edit archived change snapshots: keep each archived contradiction below as the historical record and correct the live document or main spec that inherited it, naming in `docs/TRIAGE-2026-11-29.md` the live statement that supersedes each id. Acceptance: `git diff --stat -- openspec/changes/archive` is empty at the end of this change, and every id in this section resolves to a named live statement.
  - Done: `git diff --stat -- openspec/changes/archive` is empty on this tree: the
    snapshots are untouched. The one archived file this change corrects is the
    `operator-feedback` proposal, committed in `16be5d2` because task 2.10 names that
    file and no live document carries its summary; that exception is stated in
    §Archived snapshots of `docs/TRIAGE-2026-11-29.md`, which names the live statement
    superseding each id of this section.
- [x] 4.2 B13-01 `openspec/changes/archive/2026-11-12-local-live-vps-controller/tasks.md:35` — archived task 4.6 records the per-case tcpdump capture as `filtered by control-machine source IPv4`, while the delta and `tools/live_vps/traffic.py:95` filter only `tcp and dst port <port> and not dst port <ssh>` because split-tunnel NAT reports a different public address per flow (+2 more). Acceptance: `grep -c 'filtered only by the exact proxy destination port' openspec/specs/live-vps-e2e/spec.md` returns 1 and `docs/TRIAGE-2026-11-29.md` names that requirement as the statement superseding the snapshot.
  - Done: `grep -c 'filtered only by the exact proxy destination port'
    openspec/specs/live-vps-e2e/spec.md` → `1`, under §Per-Case Data-Plane Packet
    Evidence, and `docs/TRIAGE-2026-11-29.md` names that requirement as the
    statement superseding the snapshot.
- [x] 4.3 B13-02 `openspec/changes/archive/2026-11-12-live-vps-e2e-testing/specs/live-vps-e2e/spec.md:421` — the archived scenario requires `exactly the eight (or ten) UUIDs` and omits the nine-UUID topology of one-sided Vision that design 4.3 records as 8/9/10 (+1 more). Acceptance: `grep -n 'Internal Squad contains all provisioned inbound UUIDs' -A4 openspec/specs/live-vps-e2e/spec.md` shows eight, nine and ten UUIDs, and `openspec validate --specs --strict` passes.
  - Done: the scenario now requires exactly eight, nine or ten UUIDs — four from
    each profile plus one per enabled Vision domain — so the one-sided pair that
    yields nine is stated rather than skipped. The `Panel API Cluster Structure
    Audit` requirement is carried in this change's `live-vps-e2e` delta and applied
    to the main spec; `openspec validate --specs --strict` → 12 passed, 0 failed.
- [x] 4.4 B13-03 `openspec/changes/archive/2026-11-12-live-vps-e2e-testing/tasks.md:80` — archived task 6.2 records the live runner as verifying `exact 4/5 inbounds and hosts per node and matching UUID associations`, while `tools/live_vps` only snapshots nodes, profiles, squads and hosts inside NEG-14 and no phase implements the `Panel API Cluster Structure Audit` requirement (+1 more). Acceptance: the requirement is carried as deferred work in `docs/BACKLOG.md` with what closes it — `grep -c 'Cluster Structure Audit' docs/BACKLOG.md` returns 1 — and no document outside `openspec/changes/archive` claims the live runner performs the audit.
  - Done: `docs/BACKLOG.md` §10 carries the audit as deferred work with the
    measurement, the shipped gap and what closes it — `grep -c 'Cluster Structure
    Audit' docs/BACKLOG.md` → `1` — and the live `live-vps-e2e` requirement states
    the audit as the capability's own, so no document outside the archive claims the
    live runner performs it.
- [x] 4.5 B13-04 `openspec/changes/archive/2026-11-12-live-vps-e2e-testing/specs/live-vps-e2e/spec.md:672` — the archived NEG-04 row covers only a missing AAAA record with `ENABLE_IPV6=true`, while design line 1043 also covers an incorrect or extra AAAA and any published AAAA with IPv6 disabled (+1 more). Acceptance: the live NEG-04 row in `openspec/specs/live-vps-e2e/spec.md` carries all three conditions, `openspec validate --specs --strict` passes, and `docs/TRIAGE-2026-11-29.md` names that row as the superseding statement.
  - Done: the live NEG-04 row now names missing, incorrect or extra AAAA when
    `ENABLE_IPV6=true` and any published AAAA when `ENABLE_IPV6=false`, with the
    boundary "before remote execution; no remote mutation"; the requirement is in
    this change's delta and the catalog was regenerated (`CATALOG: PASS`).
    `openspec validate --specs --strict` passes and `docs/TRIAGE-2026-11-29.md` names
    that row as the superseding statement.
- [x] 4.6 B14-01 `openspec/changes/archive/2026-11-22-inspiration-backlog/tasks.md:205` — the archived `Verified 2026-11-21` note asserts a seven-variable `node add` environment contract including `GOWAVE_NODE_SECRET_KEY` and `GOWAVE_NODE_PANEL_TOKEN`, which the tree never had, and cites the very test that proves the secret is not an input (+3 more). Acceptance: `grep -c 'GOWAVE_NODE_SECRET_KEY\|GOWAVE_NODE_PANEL_TOKEN' README.md gowave-auto.sh` returns 0 for both files, the usage text names the shipped seven, and `python3 -m unittest tests.test_preflight` passes.
  - Done: `grep -c 'GOWAVE_NODE_SECRET_KEY\|GOWAVE_NODE_PANEL_TOKEN' README.md
    gowave-auto.sh` → `0` in both, and the `node add` usage text names the shipped
    seven: `GOWAVE_NODE_NAME`, `GOWAVE_NODE_IP`, `GOWAVE_WORKER_DOMAIN`,
    `GOWAVE_REALITY_DOMAIN`, `GOWAVE_SSH_USER`, `GOWAVE_SSH_PORT`,
    `GOWAVE_VISION_DOMAIN`. `python3 -m unittest tests.test_preflight` → OK.
- [x] 4.7 B14-02 `openspec/changes/archive/2026-11-19-podman-full-e2e/specs/podman-e2e/spec.md:79` — the archived requirement says the framework MUST consume every representation the Panel serves, while the same change's record states the sing-box body is inventoried and never consumed because no sing-box client is pinned in `tests/cases/matrix.yaml` (+1 more). Acceptance: the live `openspec/specs/podman-e2e/spec.md` states that sing-box is inventoried and not consumed, `python3 -m unittest tests.test_podman_docs.TestSubscriptionFamilyInventory` asserts that statement against `clients[].consumes` in the matrix, and `openspec validate --specs --strict` passes.
  - Done: `podman-e2e` §Panel subscription representations now says the framework
    consumes every representation it has a pinned client for and that sing-box is
    inventoried and not consumed, because no sing-box client is pinned in
    `tests/cases/matrix.yaml`. `TestSubscriptionFamilyInventory::test_the_spec_names_the_representation_no_pinned_client_consumes`
    derives the unconsumed set from `clients[].consumes` and requires the sentence —
    the class is 9 tests, OK. The requirement is carried in this change's delta.
- [x] 4.8 B15-01 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/TESTING_STRATEGY.md:305` — the archived VPS deployment gate requires passing `./tests/podman_testbed.sh multi-node`, which the same document declares a scaffold returning 77, so the gate can never be satisfied and an `unavailable` verdict reads like a pass (+1 more). Acceptance: `docs/LIVE_VPS_TESTING.md` states what the multi-node testbed proves and that it is not live acceptance, `grep -c 'podman_testbed' CONTRIBUTING.md` returns 0 with the pre-push gate naming the two Podman suites, and no live document requires a stub's pass as a gate.
  - Done: `docs/LIVE_VPS_TESTING.md` §Local Multi-Node Podman transport acceptance
    states what the scaffold proves and that it is not live acceptance;
    `grep -c 'podman_testbed' CONTRIBUTING.md` → `0`; and the live
    `panel-node-integration` gate no longer claims the scaffold runs the data-plane
    cases — it names `tools.run_podman_e2e --topology multi-node` as the gate and the
    scaffold as the transport check, with "a scaffold that refuses or does nothing is
    not accepted" kept.
- [x] 4.9 B15-02 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/TESTING_STRATEGY.md:131` — the archived spec attributes mode `0640` owner `gowave:gowave` to `test_backup_strict_umask`, while `tests/test_root.py:141` asserts the archive is `0o600` and 0640 gowave:gowave is the restored `opt/gowave/gowave.db` (+1 more). Acceptance: `python3 -m unittest tests.test_root` keeps `test_backup_strict_umask` asserting `0o600`, and `grep -rn '0640' README.md docs/*.md CONTRIBUTING.md` describes only the restored database, never the archive.
  - Done: `tests/test_root.py::test_backup_strict_umask` still asserts the archive
    at `0o600`; the only live mentions of `0640` describe the staged database
    (`backup-recovery` §Transactional SQLite Consistency via Online Backup API, and
    `docs/BACKLOG.md` §7's `UMask` reconciliation), never the archive.
- [x] 4.10 B15-03 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/COMPATIBILITY_MATRIX.md:50` — the matrix uses the verdict `PROJECT_CI_VERIFIED`, which the taxonomy of the same document does not define (it defines `PROJECT_CI_PLANNED` and `PROJECT_CI_TESTED`) (+1 more). Acceptance: no live document uses a verdict outside that taxonomy — `grep -rn 'PROJECT_CI_VERIFIED' --exclude-dir=archive --exclude-dir=.qwen .` returns no hit — and `docs/TRIAGE-2026-11-29.md` records the undefined verdict as historical.
  - Done: no live document uses `PROJECT_CI_VERIFIED`:
    `grep -rn 'PROJECT_CI_VERIFIED' --exclude-dir=archive --exclude-dir=.qwen
    --exclude-dir=.git .` returns only this task's own text, and
    `docs/TRIAGE-2026-11-29.md` records the verdict as historical with
    `tests/cases/matrix.yaml` as the vocabulary that replaced it.
- [x] 4.11 B15-04 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/API_CONTRACTS.md:106` — the reconciliation rule matches the managed profile by `name == "GoWave MVP Unified Profile"`, while the shipped `PROFILE_NAME` in `gowave-auto.sh:775` always appends the node suffix and the same document's state schema shows it (+2 more). Acceptance: the live `panel-node-integration` spec names the managed profile with its node suffix (`grep -c 'GoWave MVP Unified Profile - ' openspec/specs/panel-node-integration/spec.md` returns 1) and matches `PROFILE_NAME` in `gowave-auto.sh`.
  - Done: `grep -c 'GoWave MVP Unified Profile - ' openspec/specs/panel-node-integration/spec.md`
    → `1`: the requirement states the managed profile is named
    `GoWave MVP Unified Profile - <node name>`, and
    `tests/test_spec_statements.py::test_the_managed_profile_name_carries_the_node_suffix`
    reads `PROFILE_NAME` in `gowave-auto.sh` and requires the same suffix there.
- [x] 4.12 B16-01 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/design.md:671` — the channel design, proposal and task 9.4 require downloading release assets and verifying SHA256, while the lifecycle-management delta forbids fetching or replacing assets and `modules/recovery.sh` only rewrites `GOWAVE_CHANNEL`, snapshots and restarts (+3 more). Acceptance: `grep -c 'SHALL NOT fetch or replace release assets' openspec/specs/lifecycle-management/spec.md` returns 1, `grep -rni 'sha256' README.md docs/*.md | grep -ci 'channel'` returns 0, and `openspec validate --specs --strict` passes.
  - Done: `grep -c 'SHALL NOT fetch or replace release assets'
    openspec/specs/lifecycle-management/spec.md` → `1`, and
    `grep -rni 'sha256' README.md docs/*.md | grep -ci 'channel'` → `0`:
    no live page pairs a channel switch with asset hashing.
- [x] 4.13 B16-02 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/design.md:653` — the worker registration blueprint posts the node with `port: 3000`, the Panel API port, while the same file's Association example, the panel-node-integration spec and `gowave-auto.sh` all use the node control port 3002 (+1 more). Acceptance: a test that reads the live `panel-node-integration` spec and asserts the registered node port equals `NODE_PORT` (3002) in `gowave-auto.sh` passes, and `openspec validate --specs --strict` passes.
  - Done: `tests/test_spec_statements.py::test_the_registered_node_port_is_the_shipped_one`
    reads the `NODE_PORT=<digits>` the `panel-node-integration` spec states, reads the
    shipped `node_port=` from `gowave-auto.sh`, and requires them to be the same
    number (3002). `openspec validate --specs --strict` passes.
- [x] 4.14 B16-03 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/specs/panel-node-integration/spec.md:104` — the archived scenario pairs GIVEN `containing all 5 MVP inbounds` with THEN `the 4 UUIDs` and `exactly 4 inbounds`, and the same contradiction is live in `openspec/specs/panel-node-integration/spec.md` (+3 more). Acceptance: task 1.3 closes it in the main spec so `grep -c 'the 4 UUIDs' openspec/specs/panel-node-integration/spec.md` returns 0 and `openspec validate --specs --strict` passes.
  - Done: `grep -c 'the 4 UUIDs' openspec/specs/panel-node-integration/spec.md` → `0`
    after task 1.3 made the association payload require every active inbound of the
    node to belong to its single active profile; `openspec validate --specs --strict`
    passes.
- [x] 4.15 B16-04 `openspec/changes/archive/2026-11-24-gowave-auto-nginx/specs/vps-security/spec.md:67` — the archived requirement forbids `fallocate` on XFS while its own scenario permits `others via fallocate/dd`, and the live `vps-security` requirement carries the same pair (+1 more). Acceptance: task 1.5 closes it in the main spec so `grep -c 'strictly avoiding' openspec/specs/vps-security/spec.md` returns 0 and `openspec validate --specs --strict` passes.
  - Done: `grep -c 'strictly avoiding' openspec/specs/vps-security/spec.md` → `0`
    after task 1.5 stated `dd` on XFS and `fallocate` with a `dd` fallback elsewhere;
    `openspec validate --specs --strict` passes.
- [x] 4.16 B17-02 `openspec/changes/archive/2026-11-28-secure-resumable-deployment/tasks.md:110` — the four-cell matrix paragraph says `Panel-only and both --require-group recovery variants remain unrun` while the entries above record their green verdicts, and the ubuntu-26.04 re-run is described both as closed 135/135 and as still running (+3 more). Acceptance: `docs/TRIAGE-2026-11-29.md` states one closing verdict per cell with the run id that establishes it, and `grep -rn 'remain unrun' --exclude-dir=archive --exclude-dir=.qwen .` returns no hit.
  - Done: `docs/TRIAGE-2026-11-29.md` §Podman acceptance cells and the run that
    closes each states one verdict per cell with its run id: `aio` PASS 124 cases on
    `podman-aio-20261202T035155-7fe2f326`, `multi-node` PASS 136 on
    `podman-multi-node-20261202T094416-bd1a514b`, `panel-only` PASS 8 on
    `podman-panel-only-20261201T143148-51c5a0b5`, and both `--require-group recovery`
    cells `NOT RUN on this tree` because no such run exists under
    `artifacts/podman-e2e/`. `grep -rn 'remain unrun' --exclude-dir=archive
    --exclude-dir=.qwen --exclude-dir=.git .` returns only this task's own text.
- [x] 4.17 Confirm no test or durable document cites an archived snapshot as the source of a number or a port; if one does, point it at the main spec or the catalog. Acceptance: `python3 -m unittest tests.test_podman_docs tests.test_podman_traceability` passes, and a sweep of live documents for `openspec/changes/archive/` citations names each remaining one with its reason.
  - Done: the sweep finds three live documents citing the archive, each named
    with its reason in §Archived snapshots of `docs/TRIAGE-2026-11-29.md` or in the
    document itself: `docs/PODMAN_E2E_DISCOVERY.md` (twice, for the topology design
    the catalog does not restate), `docs/TRIAGE-2026-11-29.md` (the policy itself) and
    `TECHNICAL_AUDIT.md`, whose section is retitled "Blueprint links to the archived
    `design.md`" and now says the spec wins where the two disagree. No test cites an
    archived snapshot for a number or a port: `python3 -m unittest tests.test_podman_docs
    tests.test_podman_traceability` → OK.
- [x] 4.18 Keep `docs/TRIAGE-2026-11-29.md` in sync with the review report: it is the in-repository record that resolves every finding id cited by the nine changes, because the generated report itself is gitignored. Acceptance: every id cited by this change's tasks appears once in the triage table, and `grep -c 'spec-doc-alignment' docs/TRIAGE-2026-11-29.md` returns 35 — the 34 table rows plus the summary line.
  - Done: every id this change cites appears once in the table, and
    `grep -c 'spec-doc-alignment' docs/TRIAGE-2026-11-29.md` → `35` (34 table rows plus
    the summary line); the two new sections name no change so the count stays exact.

## 5. Acceptance (2)

- [x] 5.1 `openspec validate spec-doc-alignment --strict`, `python3 tests/run_ci.py --check-completeness`, and the nonroot suite pass.
  - Done: `python3 tests/run_ci.py --suite nonroot` → `Ran 4117 tests in 3925.567s`, `OK (skipped=6)`, exit 0. `openspec validate spec-doc-alignment --strict` → "Change 'spec-doc-alignment' is valid"; `openspec validate --specs --strict` → "Totals: 13 passed, 0 failed (13 items)"; `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`.
- [x] 5.2 Each corrected spec statement is covered by a test that fails on the old text where the text is machine-checkable (counts, ports, identifiers), and every counter guard this change adds asserts a non-empty match set so an empty `findall` cannot pass.
  - Done: every corrected statement carries a guard that reads the document it corrects, and each was run red on the text it replaces: the operator entrypoint, the parity count, the association payload, the testbed gate, the swap branch, the reachability probes and the delta-equals-spec check (`test_spec_statements`); the panel-only bullet, the workflow job count and the cited change paths (`TestDiscoveryInventory`, `TestDurablePagesResolveWhatTheyCite`); the 403 pin (`TestTraceabilityRules`); the page counts and the panel-only budget (`TestContourBoundary`, `TestMatrixCatalog`); the derived scenario count (`test_every_spec_scenario_has_exactly_one_row`); the negative ids (`TestNegativeCaseIds`); the sing-box consumer (`TestSubscriptionFamilyInventory`); the architecture map (`TestAgentsArchitectureMap`); the ignore rules (`TestIgnoreRulesAreNarrow`); the README parity (`TestTheResultSectionsStayPaired`). Every counter guard asserts a non-empty match set — a minimum count, a resolved path set, or an `assertIn` on a concrete sentence — so an empty `findall` fails instead of passing.

## Coordination

- `node-onboarding-identity` adds acceptance cases, which moves the catalog totals and the counts quoted by the pages repaired here. Either order works: whichever lands second updates the quoted totals, and the guards added here derive them from `tests/cases/catalog.yaml` where they can.
