# Tasks

## 1. Coordination with in-flight changes

- [x] 1.1 Land `remove-remote-panel-path` first and rebase this change on it. Verify: the three precondition tasks below pass against its result, and `grep -rn "panel_is_local" --include=*.sh modules gowave-auto.sh` returns nothing.
  - Done: `remove-remote-panel-path` landed at `531bf31` and this change is built on it;
    `grep -rn "panel_is_local" --include=*.sh modules gowave-auto.sh` prints **0** matches, so every precondition
    below is written against the two-exit flow (no Panel here / service stopped) rather than a locality flag.
- [x] 1.2 Land `product-hardening-residual` first and keep its B07-01 duplicate-remark guard and B11-03 `ssh-add` abort intact while `provision_hosts` labels and the onboarding phase are rewritten. Verify: `python3 -m unittest tests.test_api_client` still covers remark uniqueness on `PATCH`, and a test keeps an `ssh-add` failure aborting that node before the probe.
  - Done: the B07-01 guard on the `PATCH` path is still
    `TestHostReconciliation.test_a_claimed_host_cannot_take_a_remark_another_host_holds` and
    `…test_a_stranger_holding_our_label_is_refused_rather_than_adopted`, both green after the label rewrite.
    The B11-03 abort is still `TestStartAgentChecksItsOwnLoad`: a refused `ssh-add` names `start_agent` and
    returns 1, so `ssh_bootstrap_onboard_one` returns before `node add`. Since 5.3 the probe runs *before*
    the agent rather than after it, so the abort now lands after the probe and still before any
    registration — the property the task protects (no key, no node on a failed load) is unchanged.
    `python3 -m unittest tests.test_api_client.TestHostReconciliation
    tests.test_ssh_bootstrap.TestStartAgentChecksItsOwnLoad tests.test_deployment_state
    tests.test_wizard.TestDeploymentDraftPersistence` → `Ran 70 tests in 14.238s … OK`.
- [x] 1.3 Land `operator-verdict-fidelity` first, then make the new reachability phase use its repaired per-stage timing. Verify: `tests/test_ssh_bootstrap.py` shows the probe phase recording its own start time and its timeout notice firing.
  - Done: the `reachability` phase goes through `_ssh_phase` → `ssh_bootstrap_phase_transition`, and the stage
    now has its own five-minute budget in `_SSH_BOOTSTRAP_STAGE_BUDGETS`; without an entry the budget array
    is the allowlist and the stage would have been silently untimed. `TestStageBudgetsAreMeasured` grew two
    cases: `test_the_reachability_stage_has_its_own_budget_and_notice` fires
    `Stage reachability on node.example.com exceeded its budget … 400 seconds elapsed`, and
    `test_entering_the_reachability_stage_records_its_start` seeds the *previous* stage so only a real
    record by the new phase puts `reachability<TAB><start>` in the file. Removing the budget entry turns
    both red. `python3 -m unittest tests.test_ssh_bootstrap.TestStageBudgetsAreMeasured` → `Ran 6 tests in
    0.184s … OK`.
- [x] 1.4 Land `harness-hygiene` first, then re-point every line citation it records for `tests/test_api_client.py`, `tests/test_podman_subscriptions.py` and `tests/test_wizard.py` to the rewritten files. Verify: `grep -rn "test_api_client.py:[0-9]" openspec/changes/harness-hygiene/tasks.md` resolves to the cited line's subject, and its catalog divergence guard still passes with the added cases.
  - Done: `harness-hygiene` landed (90/90). Its five stale citations were re-pointed to the line that now holds
    the subject: B43-01 `tests/test_wizard.py:730`→`:769` (the `self.assertTrue` that replaced the `lines[1]
    == two` tautology), B43-02 `:3830`→`:3981` (`def test_ssh_fingerprint_match_allows`), B43-03
    `:301`→`:321` (`def test_a_third_script_with_catalog_lookup_is_still_rejected`), B22-01
    `tests/test_api_client.py:45`→`:54` (`registered_users = {}`), B38-01
    `tests/test_podman_subscriptions.py:518`→`:538` (`tempfile.TemporaryDirectory(prefix="gowave-subscription-panel-")`).
    Each new number was read back and prints the subject above. The divergence guard
    `python3 -m unittest tests.test_podman_gate_tiers` → `Ran 12 tests in 161.636s … OK`, and
    `openspec validate harness-hygiene --strict` is still valid at 90/90.
- [x] 1.5 Land `draft-installer-identity` first, then move the draft schema version and drop the label fields without weakening its legacy-identity rule. Verify: a draft carrying a legacy identity value still resumes after the schema change, and a draft carrying label fields is refused for its shape with the reason stated.
  - Done: `SCHEMA_VERSION` moved to 2 and the plan lost `name`, while the revision rule keeps comparing
    only `d-` digests. `TestDeploymentDraftPersistence.test_a_draft_from_another_installer_revision_is_a_choice`
    saves under `rev-a` (not a digest) and still offers continue/restart/keep under `rev-b`, adopting
    `rev-a` when the operator continues — so a legacy identity still resumes after the schema change.
    A draft carrying a label field is refused for its shape:
    `TestDeploymentState.test_a_plan_answer_cannot_carry_a_display_name` raises `StateError` and now also
    asserts the reason `unexpected state fields`. `python3 -m unittest tests.test_deployment_state
    tests.test_wizard.TestDeploymentDraftPersistence` → part of `Ran 70 tests in 14.238s … OK` above.
- [x] 1.6 Rebase on whichever of `spec-doc-alignment` and `acceptance-evidence-integrity` has landed, and state in this change which quoted totals were updated and that every new assertion is falsifiable. Verify: the catalog counts quoted by the pages equal `tests/cases/catalog.yaml`, and each new assertion is shown red when its property is removed.
  - Done: `acceptance-evidence-integrity` is the one that landed (11/11, archived); `spec-doc-alignment` is still at
    0/39, so this change needs no rebase and sits on `spec/review-remediation` on top of it. Totals updated
    and re-rendered from the catalog in 7.3: 266 → 269 entries, `container` 252 → 255, Podman-first
    141 → 144, and the traceability declared-count fixture 7 → 8 panel-only cases.
    `tests.test_podman_docs` asserts those numbers against `tests/cases/catalog.yaml` and is green
    (`Ran 89 … OK (skipped=5)`), and `python3 -m tools.podman_e2e.catalog check` prints `CATALOG: PASS`.
    Every assertion this change adds has a documented red form: the client cases were shown red by
    removing the `countryCode` write (3 of 5) and the rerun fill (2); the shell cases by restoring the old
    identifier regex (6 subtests), the old registration guard (1), the inventory-ignoring suggestion (2),
    the missing collision re-suggestion (2), the removed flag adoption (1), the unfiltered name list (2) and
    the dropped unreadable message (1); the draft cases by reverting `SCHEMA_VERSION`, disabling the
    outdated branch and removing the all-in-one topology mapping; the probe case by disabling the
    `rc == 5` branch and the budget entry; and the three Podman cases by their own damage fixtures
    (a proposal ignoring the inventory, a collision naming no holder, a country not read back, a leftover
    fixture, a failed reader, a two-answer menu, a scan after the decision, a host-key question, a changed
    inventory).
- [x] 1.7 Re-check the Independent changes (`secret-and-destructive-paths`, `release-integrity`, `transactional-install-rollback`) after rebase for accidental overlap. Verify: `git diff --name-only` against their branches lists no file this change does not own.- [x] 1.7 Re-check the Independent changes (`secret-and-destructive-paths`, `release-integrity`, `transactional-install-rollback`) after rebase for accidental overlap. Verify: `git diff --name-only` against their branches lists no file this change does not own.
  - Done: all three branches exist now and every one of them is merged into `spec/review-remediation`
    (`secret-and-destructive-paths` `3801d95`, `release-integrity` `467dff2`,
    `transactional-install-rollback` `0bc474f`), so the comparison is a real one. Per branch:
    `git diff --name-only 0069c19..secret-and-destructive-paths` touches 17 product paths and its
    intersection with this change is `tools/podman_e2e/aio.py`, `tools/podman_e2e/panel_surface.py` and
    `tests/run_ci.py` — this change's own files for 7.1/7.2 (the AIO/panel-only cases and their classes);
    `…release-integrity` touches 14 and intersects on `gowave-auto.sh` (this change's local-node identity,
    5.4), `tools/podman_e2e/aio.py` (7.1's pinned-installer case) and `tests/run_ci.py`;
    `…transactional-install-rollback` intersects on `modules/recovery.sh` (this change's label-array
    truncation in 5.1) and `tests/run_ci.py`. No file appears in any of the three diffs that this change
    touches without a task of its own naming it, and the merges were clean apart from `aio.py`, where the
    two changes edit different regions (the pinned-installer facts and the unreachable-address case) and
    both survived.

## 2. Preconditions

- [x] 2.1 Record the post-`remove-remote-panel-path` signatures of `wizard_read_panel_worker_name`, `_wizard_onboard_record` and `wizard_panel_inventory_names`, and plan the call sites against them. Verify: the three signatures are quoted in this task and every call site in the change matches them.
  - Done: the three signatures as they stand at `531bf31` and now:
    `wizard_panel_inventory_names()` — `"$@"` goes to `association_args`, prints one `name<TAB>uuid` row per
    node (read by `awk -F'\t'` in `wizard_read_panel_worker_name`);
    `wizard_read_panel_worker_name(panel_address)` — prints the validated name, nothing else;
    `_wizard_onboard_record()` — `(record_out nameref, host, camouflage, vision, label, node_ip,
    panel_address, identity_key)`. Call sites that this change will extend: `gowave-auto.sh:2625` reads the
    add-node name, `:2639` and `wizard.sh:1601`/`:1999` call the record with eight arguments, and the
    inventory is called at `wizard.sh:1443`, `:1487`, `:1495`, `:1791`, `:1951`, `gowave-auto.sh:1204` and
    `:1225` — the two-argument form at `:1791`/`:1225` is the association check (`state path`, `uuid`), so a
    country filter belongs on the no-argument form the name prompt uses, not on the check.
- [x] 2.2 Confirm the Panel version this project pins answers `GET /api/nodes` with `countryCode` and accepts it on `POST /api/nodes` and `PATCH /api/nodes/{uuid}`. Verify: a probe against the container Panel records the field in both directions, or the task is blocked and the mismatch is reported.
  - Done: confirmed twice, from the source the release is built from and from a running container.
    `aaaSaZaN/gowave` at `b7ff06c`: `internal/database/models.go:161`
    `Name string gorm:"uniqueIndex;type:varchar(64)"`, `:166`
    `CountryCode string gorm:"type:varchar(8);default:'XX'"`; `internal/nodes/service.go`
    `CreateNodeDTO.CountryCode string \`json:"countryCode"\`` defaults to `XX`; `handler.go:455`
    writes `updates["country_code"]` from `UpdateNodeDTO.CountryCode *string` on `PATCH`. In a container,
    `MN-NODE-NAME` on `podman-multi-node-20261201T180816-9370f5da` created a record through
    `POST /api/nodes` (country `XX`), filled `NL` through the client's `PATCH /api/nodes/{uuid}`, read
    `NL` back from `GET /api/nodes`, restored `XX` and deleted the record — the evidence dict in that
    case's result is `country_written NL / country_read_back NL / country_restored XX`. The Panel-only and
    All-in-One cells read the same field through `panel_surface` (`countries`, added in 7.1).

## 3. Node identity in the Panel

- [x] 3.1 Replace `PROFILE_LABELS` with the transport tokens `VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC` and change `host_label` to `<flag> <node name> <token>`. Verify: `tests/test_api_client.py::TestHostLabels` states the five labels literally, its damage proof fails when a token or the flag is dropped, and `python3 -m unittest tests.test_api_client` is green.
  - Done: `PROFILE_LABELS` is the five transport tokens (`VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`,
    `VLESS-WS`, `TROJAN-GRPC`) and `host_label` renders `<flag> <node name> <token>` — `🇳🇱 ams-01
    VLESS-REALITY`, `ams-01 TROJAN-GRPC` without a country.
    `TestHostLabels.test_the_five_tokens_are_literal_and_transport_only` states the table and both
    renderings literally; swapping the order back fails 5 of that class's 8 cases. The old prose form was
    renamed at its consumers too — 5 lines in `docs/SETUP_WIZARD.md`, 11 in `tests/test_api_client.py`, 30 in
    `tests/test_podman_subscriptions.py` and 1 in `tests/test_podman_redaction.py` — and two tests that pinned
    the name at the end of the label now name its middle. Verified: `tests.test_api_client` `Ran 98 … OK`,
    `tests.test_podman_subscriptions`+`tests.test_podman_redaction` `Ran 200 … OK`, `tests.test_podman_docs`
    `Ran 89 … OK (skipped=5)` (the 34 `api_client.py` citations were recomputed from the calls they name and
    two stale rows corrected), `tests.test_install_mode`+`tests.test_wizard` `Ran 229 … OK`.
- [x] 3.2 Add `country_code` to `associate_node` and send it on create and update; keep the country argument on `host_projection`/`provision_hosts` as the only label source, preserving the B07-01 uniqueness guard on `PATCH`. Verify: tests assert the request body carries `countryCode`, that no name submitted contains a flag, that the label still carries it, and that a `PATCH` colliding with another node's remarks is still refused; `python3 -m unittest tests.test_api_client tests.test_install_mode` green.
  - Done: `associate_node(..., country_code="")` sends `countryCode` on `POST` and on both `PATCH` paths
    (explicit uuid and name reconciliation) and adds it to the rollback snapshot when the record holds it;
    an unconfirmed or malformed code writes nothing, so the Panel keeps its own unset value.
    `TestNodeCountryIsARecordedField` (5 cases) pins the body, the plain name, the flag in the label and
    the rollback value; removing the write turns 3 of its 5 red. The shell now passes the confirmed code —
    `GOWAVE_LOCAL_COUNTRY` in the local registration and `node_country` in `node add` — and
    `tests/test_install_mode.py::TestInstallProvisioning.test_the_confirmed_country_reaches_the_node_record_not_its_name`
    goes red when that argument is dropped. The B07-01 guard on `PATCH` is still
    `TestHostReconciliation.test_a_claimed_host_cannot_take_a_remark_another_host_holds` (green).
    `python3 -m unittest tests.test_api_client tests.test_install_mode` → `Ran 141 tests in 21.409s … OK`;
    `tests.test_podman_docs` → `Ran 89 … OK (skipped=5)` after recomputing all 26 `api_client.py` citations
    from the call each row names and correcting two rows that pointed at a different function's call;
    `tests.test_podman_subscriptions tests.test_podman_redaction tests.test_podman_matrix` → `Ran 218 … OK`;
    `bash -n gowave-auto.sh` and `shellcheck --severity=error gowave-auto.sh` clean.
- [x] 3.3 On a repeated run, fill `countryCode` for a registered node from `state.json` or the confirmed answer without touching name, address, port, profile or Host identity. Verify: a test seeds `nodes[].country = DE`, runs the rerun path and asserts one `PATCH` carrying `countryCode` DE and no change to the other fields.
  - Done: `associate_node` hands an unchanged node to `_fill_node_country`, which patches only
    `{"countryCode": <code>}` when the stored code differs and journals the previous value; the name,
    address, port and profile are not re-sent, so a rerun does not rewrite the node configuration.
    `TestNodeCountryIsARecordedField.test_a_rerun_fills_the_country_without_rewriting_the_node` asserts
    exactly that body and the rollback snapshot, and
    `…test_a_rerun_that_confirms_the_stored_country_writes_nothing` keeps an unchanged country from
    producing a write; removing the call turns the first red, removing the comparison turns the second
    red. `TestInstallProvisioning.test_a_recorded_country_fills_the_record_when_the_rerun_asks_nothing`
    seeds `nodes[].country = DE`, runs the install heredoc with no country in the environment, and sees
    `associate_node(country_code='DE')` and DE kept in `state.json`.
    `python3 -m unittest tests.test_api_client tests.test_install_mode` → `Ran 144 tests in 22.714s … OK`;
    `tests.test_podman_docs` → `Ran 89 … OK (skipped=5)` (23 `api_client.py` citations recomputed again);
    `bash -n gowave-auto.sh` and `shellcheck --severity=error gowave-auto.sh` clean (unchanged shell).

## 4. Name reader

- [x] 4.1 Relax `wizard_validate_label` to non-blank after trimming, no control characters, and a maximum taken from the Panel's stored length. Verify: `tests/test_wizard.py` accepts `NL 1`, refuses blank and control characters, and `bash -n modules/wizard.sh` plus `shellcheck --severity=error modules/wizard.sh` are clean.
  - Done: the maximum is read from the Panel's own model — `internal/database/models.go:161`
    `Name string gorm:"uniqueIndex;type:varchar(64)"` in `aaaSaZaN/gowave` at `b7ff06c` — so
    `WIZARD_LABEL_MAX=64` and the validator trims, refuses blank, refuses `[[:cntrl:]]` and counts
    characters (64 Cyrillic letters fit, 65 do not). The registration guard in the `node add` heredoc
    (`gowave-auto.sh`) applies the same rule, so a name the wizard accepts is not refused an SSH session
    later; `wizard.name.label_charset` says it in both catalogs and `docs/SETUP_WIZARD.md` matches.
    `TestNodeNameValidation` (3 cases) accepts `NL 1`, `DE 12`, `ams 01`, `The Hague edge`, `узел` and
    64 chars, refuses six blank/control/over-long inputs; restoring the old identifier regex turns 6
    subtests red, and restoring the old registration regex turns
    `TestNodeSquadProvisioning.test_a_name_with_a_space_is_registered_as_typed` red.
    `python3 -m unittest tests.test_wizard tests.test_install_mode` → `Ran 236 tests in 100.085s … OK`;
    `bash -n` and `shellcheck --severity=error` clean on `modules/wizard.sh` and `gowave-auto.sh`.
- [x] 4.2 Compute the default `<ISO code> <N>` as one more than the highest trailing number among matching names in the Panel inventory and the pending plan, and offer the same computation on a collision so `Enter` accepts the proposal. Verify: tests cover first node `NL 1`, second `NL 2`, a typed duplicate answered with the next number, `Enter` accepting it, and a fully rewritten name stored as typed.
  - Done: `wizard_node_name_suggestion <base> <inventory>` counts names reading `<base> N` case-insensitively
    across `_wizard_known_node_names` (the Panel inventory plus `_wizard_label_pairs`), and
    `wizard_read_node_name <country>` asks once with that suggestion as the Enter default, re-suggests
    `wizard_node_name_suggestion <typed name>` on a collision, and returns the typed name untouched
    otherwise. `wizard_node_name_owner` names the plan holder or the Panel. `TestNodeNameReader` (7 cases)
    covers `NL 1`, `NL 2` from the inventory, `NL 2` from a name accepted this run, a typed duplicate
    answered `ams-01 1` and accepted with Enter, the Panel named as the holder, `Hague edge` stored as
    typed, and `NL 4` when the highest recorded number is 3. Ignoring the inventory turns 2 cases red;
    not re-suggesting on a collision turns 2 cases red.
    `python3 -m unittest tests.test_wizard` → `Ran 203 tests in 95.347s … OK` (EN/RU catalogue parity
    included); `bash -n` and `shellcheck --severity=error modules/wizard.sh` clean.
- [x] 4.3 Strip a leading regional-indicator pair from a typed name and use it as the country when none is known, so a pasted `🇳🇱 NL 1` cannot produce two flags. Verify: a test types a flagged name and asserts the stored name is plain and `countryCode` is NL.
  - Done: `wizard_split_name_flag` decodes the pair from its UTF-8 bytes (`F0 9F 87 A6`-`BF` per letter,
    locale-independent), removes that exact pair and returns the assigned code; `wizard_read_node_name`
    keeps the confirmed country and adopts the pair's code only when none is known, leaving it in
    `GOWAVE_NODE_NAME_COUNTRY` for the caller that writes `countryCode`. `TestNodeNameReader` grew three
    cases: a pasted `🇳🇱 NL 1` with no country yields the name `NL 1` and the country NL, the same paste
    with DE confirmed keeps DE, and an unflagged name is untouched. Never adopting the pair's code turns
    1 case red; not stripping the pair turns 2 red.
    `python3 -m unittest tests.test_wizard` → `Ran 206 tests in 92.780s … OK`;
    `bash -n` and `shellcheck --severity=error modules/wizard.sh` clean.
- [x] 4.4 Print the occupied names on demand from the same name prompt, filtered by country from `countryCode` and by address, and state when the Panel inventory could not be read. Verify: a test drives the list request, the country filter and the unreadable-inventory message, and asserts the number is computed from the pending plan in that last case.
  - Done: the inventory row now carries the node's `countryCode` as a fifth column (its three readers were
    widened to keep the uuid whole — `wizard_verify_node_registration`, `_retry_held_registration` and the
    resume check in `gowave-auto.sh`). `wizard_read_node_name <country> <address>` accepts `list` or `?`,
    prints `wizard_node_name_list` (Panel rows whose country or address matches, plus the names this run
    accepted) and asks again; an unreadable inventory prints
    `wizard.name.inventory_unreadable` once and the suggestion is then counted from the plan alone.
    `TestNodeNameReader` is 14 cases: the filtered list (NL 1 and DE 1 shown, FR 1 not), the `?` alias, the
    names accepted this run, and an unreadable inventory that states itself while still proposing `NL 2`
    from the plan. Removing the filters turns 2 cases red; dropping the unreadable message turns 1 red.
    `python3 -m unittest tests.test_wizard tests.test_install_mode` → `Ran 250 tests in 100.474s … OK`;
    `tests.test_geoip tests.test_node_integration` → `Ran 169 tests in 11.121s … OK`;
    `bash -n` and `shellcheck --severity=error` clean on `modules/wizard.sh` and `gowave-auto.sh`.

## 5. One onboarding order

- [x] 5.1 Remove node display names from the plan: collection, summary, review fields and draft persistence, and bump the draft schema version so an older draft is refused with its reason while the legacy-identity rule still resumes. Verify: `tests/test_wizard.py` shows a plan that asks no names, a draft file containing no label key, and an older-version draft refused; `grep -rn "GOWAVE_PLAN_NODE_LABELS\|local_node_label" gowave-auto.sh modules` matches only the onboarding path.
  - Done: collection asks no name, the summary prints `Panel:`/`node N:` by role plus
    `wizard.plan.names_pending`, and the review's panel group is nine rows with no name row; `name`
    left `ANSWER_FIELDS`, so a draft carrying one is refused as an unexpected field. `SCHEMA_VERSION`
    is 2, `StateOutdated` is raised before any other field check and the CLI answers `EXIT_OUTDATED=5`;
    `draft_offer_resume` names the refused file, prints its domains through `draft_legacy_summary`,
    abandons it and collects a new plan, while the `d-` revision rule still resumes a digest-signed
    draft. The registered name moved to the checkpoint (`node_name`, any printable text ≤64), read back
    by `wizard_onboard_nodes` for the recheck; `draft_checkpoint` JSON-encodes it.
    The grep now matches only the onboarding path:
    `modules/recovery.sh:1000,1005` (keeps the runtime label array aligned when a stopped node is
    excluded), `modules/wizard.sh:49,71` (declaration/reset), `:222,223` (`_wizard_label_pairs`), `:465`
    (`wizard_register_label`), `:1733` (onboarding loop), `:2100` (retry), `:2154` (rerun) — no plan,
    review, summary, draft or install site.
    A pre-existing draft defect was found and fixed here because this task owns draft persistence: the
    menu word `all-in-one` is not the schema topology `aio`, so every all-in-one plan had been refused
    as an invalid topology and no draft written; `draft_plan_document` and `draft_restore` now map both
    ways. Removing that mapping turns `test_an_all_in_one_plan_is_saved_and_restored` red; reverting
    `SCHEMA_VERSION` turns the draft-version assertion and the outdated-draft case red; disabling the
    `rc == 5` branch turns the refusal red.
    `python3 -m unittest tests.test_wizard tests.test_deployment_state tests.test_install_mode` →
    `Ran 297 tests in 104.866s … OK`; `tests.test_wizard tests.test_deployment_state
    tests.test_install_mode tests.test_root` → `Ran 319 tests in 101.827s … OK (skipped=23)`;
    `tests.test_node_integration tests.test_podman_docs tests.test_readme tests.test_geoip` →
    `Ran 276 tests in 40.351s … OK (skipped=5)`; `bash -n` and `shellcheck --severity=error` clean on
    `modules/wizard.sh`, `modules/draft.sh` and `gowave-auto.sh`.
- [x] 5.2 Run the reachability check per node with one consent and one users' country per run, offering continue, skip or stop on an unreachable address. Verify: tests prove two nodes produce one consent question, one country question and two probes; `declined`, `GOWAVE_REACHABILITY=never` and a non-terminal run each produce zero probes.
  - Done: `reachability_prepare` asks the consent (naming every host the run may send) and the users' country
    once, guarded by `GOWAVE_REACHABILITY_PREPARED`, and stores `GOWAVE_REACHABILITY_STATE`/`_COUNTRY`;
    `reachability_probe <stage> <domain> <ip>` sends one client call per node only when that state is `on`;
    `reachability_decide` prints the three-way menu and returns 0/2/3, and keeps the node without a terminal.
    `reachability_offer` now prepares with the Panel domain plus the planned node names and then probes, so
    the install's two Panel checks and every node share one consent. `modules/reachability.py` gained
    `EXIT_UNREACHABLE=4` and `_reached`: a DNS answer does not count as reachability, a ping that lost every
    packet does not, and an HTTPS probe without a status code does not.
    `TestReachabilityPrompt` drives a real pty (`_run_terminal`), because `[[ -t 0 ]]` makes a piped run
    refuse by construction: two `prepare` calls (the Panel and two nodes) produce one consent line, one
    country prompt and exactly two `--country DE` client calls; a declined answer, `never` and a run
    without a terminal produce none, with `never` also printing no consent at all. Removing the
    `GOWAVE_REACHABILITY_PREPARED` guard turns the once-per-run case red (it asks twice and waits on a
    prompt nobody answers); removing the `never` guard turns the `never` case red because the consent
    text reappears. Three client cases pin `EXIT_UNREACHABLE` on full packet loss, on a DNS answer beside
    lost pings, and `EXIT_MEASURED` on a partial loss.
    `python3 -m unittest tests.test_reachability` → `Ran 21 tests in 10.176s … OK`;
    `tests.test_install_mode tests.test_wizard tests.test_ssh_bootstrap` → `Ran 293 tests in 100.709s … OK`;
    `bash -n` and `shellcheck --severity=error` clean on `modules/wizard.sh` and `gowave-auto.sh`.
- [x] 5.3 In remote onboarding, place the probe after the address is resolved and before any key is authorised, then the country over the open session, then the name, then `node add`. Verify: `tests/test_ssh_bootstrap.py` asserts that order from the phase markers, that an unreachable address authorises no key, and that `node add` receives the name answered after the country.
  - Done: `ssh_bootstrap_onboard_one` now runs `prepare_key → resolve_ip → reachability → scan → … →
    authorise → start_agent → country → name → add_node → revoke → stop_agent`; the address moved ahead of
    the node contact, the reachability probe sits between them (only `EXIT_UNREACHABLE` asks the operator,
    and `skip` returns 2 / `stop` returns 3 before any key or host-key question), and the name is read with
    `wizard_read_node_name <country> <ip>` after the country, with `GOWAVE_NODE_NAME_COUNTRY` feeding the
    adopted code back. A resumed run that already holds the registered name is not asked again.
    `_wizard_onboard_record` maps skip to a `SKIPPED` row (no checkpoint, no retry) and stop to a `STOPPED`
    row plus `GOWAVE_ONBOARD_STOP`, which ends the batch before the retry offer; the tally keeps a skipped
    node out of the success path and the summary prints both rows. `wizard.phase.reachability` and
    `wizard.phase.name` exist in both catalogs.
    `TestOnboardingOrder` (5 cases) reads the `PHASE:` markers and asserts the order, that
    `PROBE:worker.example.com:203.0.113.7` precedes `AUTHORISE`, that a stop and a skip each leave no
    `AUTHORISE` and no `NODE add` (and a stop never reaches `scan`), that the reader is called as
    `NAME:DE:203.0.113.7`, and that `NODE add … NL 9 203.0.113.7` carries the answered name. Making the
    name step unreachable turns 2 cases red; moving the probe below `authorise` turns 3 red.
    `TestOnboardingOutcomes.test_a_stop_answer_ends_the_run_and_onboards_no_later_node` drives the same
    stop at the batch level: `RC=3`, the first node logged, the second never onboarded, no retry offer;
    removing the loop's stop branch turns it red.
    `python3 -m unittest tests.test_ssh_bootstrap` → `Ran 50 tests in 4.211s … OK`;
    `tests.test_wizard tests.test_install_mode tests.test_reachability` → `Ran 269 tests in 109.313s … OK`;
    `bash -n` and `shellcheck --severity=error` clean on `modules/ssh_bootstrap.sh`, `modules/wizard.sh`
    and `modules/i18n.sh`.
- [x] 5.4 Put the local node through the same order, using the Panel's own address for the probe and reading the name after the country: `GOWAVE_LOCAL_NODE_NAME` is produced by that reader, not by the plan. Verify: `tests/test_install_mode.py` asserts the probe precedes the local node's registration, that the country prompt precedes the name prompt, and that the two empty-fallback behaviours ("country unknown", "name empty") do not abort the install.
  - Done: `wizard_local_node_identity <address> [known-name]` asks the exit country and then the name, prints
    `<country><TAB><name>`, and `cmd_install` reads it after the node serves and before the registration
    heredoc, which consumes `GOWAVE_LOCAL_NODE_NAME`/`GOWAVE_LOCAL_COUNTRY`; `local_node_name` now starts
    from `GOWAVE_LOCAL_NODE_NAME` with no plan-label fallback. The Panel's own address is probed by the
    pre-mutation `reachability_offer pre` that already ran there, which is the documented asymmetry.
    A failed country lookup keeps `country=""` and the name is still asked; an empty name falls back to
    `local-node`; both return 0. A name `state.json` recorded for `127.0.0.1` is passed in and not asked
    again, because a second name would be a second node. The reader runs in this shell with its name on a
    temporary file rather than in a command substitution, so the country a pasted flag supplies is not
    lost with the subshell.
    `TestLocalNodeOrder` (6 cases) drives the function with stubs: country before name (and the name asked
    with `DE`), an unknown country that still asks and does not abort, an empty name that keeps
    `local-node`, a non-interactive run that asks only the country, a pasted flag that supplies the
    country, and a recorded name that is not asked again. `TestLocalNodeStepOrder` asserts in
    `cmd_install` that the probe precedes `install_local_node`, which precedes the identity step, which
    precedes the registration. Asking the name first turns 2 cases red; making an unknown country abort
    turns 2 cases red with errors.
    `python3 -m unittest tests.test_install_mode tests.test_wizard tests.test_ssh_bootstrap
    tests.test_reachability` → `Ran 329 tests in 114.724s … OK`; `bash -n` and
    `shellcheck --severity=error` clean on `modules/wizard.sh` and `gowave-auto.sh`.
- [x] 5.5 Give the interactive add-node menu the same order: address, probe, onboarding, country, name, registration. Verify: `tests/test_wizard.py` drives the menu and asserts no name question appears before the probe, and that a skipped node registers nothing.
  - Done: `wizard_add_node_to_panel` now collects the address, the node domain and the camouflage domain
    and calls `_wizard_onboard_record` with no name, so the onboarding resolves and probes the address
    before any key is authorised and asks the name after the country; `_wizard_onboard_record` publishes
    the registered name in `GOWAVE_ONBOARDED_NODE_NAME` (read from the `NODE-IDENTITY` marker the
    onboarding writes) and the menu reports it. A `SKIPPED` result prints
    `wizard.add_node.result_skipped` and returns 0 without reading the Panel back; a `STOPPED` result
    returns 3. `TestPanelApiVerification` drives the menu with three answers: the onboarding receives
    `name=[] ip=10.1.2.3` (no name asked before the probe) and the Panel message names the name from the
    marker (`NL 9`); the skip case prints `Nothing was registered for node.example.com`, reads back
    nothing and exits 0. Restoring the name prompt before the address turns the first case red; dropping
    the `SKIPPED` branch turns the second red.
    `python3 -m unittest tests.test_wizard tests.test_geoip tests.test_install_mode
    tests.test_ssh_bootstrap` → `Ran 334 tests in 103.020s … OK`; `bash -n` and
    `shellcheck --severity=error` clean on `modules/wizard.sh`, `modules/i18n.sh` and `gowave-auto.sh`.

## 6. Text, labels and documents

- [x] 6.1 Replace the removed label and plan-name keys and add the new prompts in both `modules/i18n.sh` blocks. Verify: the EN/RU parity check in `tests/test_wizard.py` is green and `grep -c "wizard.name.node_label" modules/i18n.sh` reports the expected count.
  - Done: the four plan-name keys (`wizard.name.local_node_label`, `wizard.name.node_label`,
    `plan_review.field.local_node_label`, `plan_review.field.node_label`) are gone from both blocks, so
    `grep -c "wizard.name.node_label" modules/i18n.sh` → `0` and
    `grep -c "wizard.name.local_node_label\|plan_review.field.node_label" modules/i18n.sh` → `0`. The new
    prompts exist in both blocks: `wizard.name.node_prompt`, `wizard.name.node_prompt_plain`,
    `wizard.name.list_heading`, `wizard.name.inventory_unreadable`, `wizard.reachability.consent_plan`,
    `wizard.reachability.unreachable`, `.continue`, `.skip`, `.stop`, `.invalid`, `wizard.ssh.skipped`,
    `wizard.ssh.stopped`, `wizard.summary.skipped`, `wizard.summary.stopped`,
    `wizard.add_node.result_skipped`, `wizard.phase.reachability`, `wizard.phase.name`. Every remaining
    name-related key is still referenced: `label_empty` (1), `owner.node_label` (1), `label_duplicate` (2),
    `plan.country_pending` (1).
    `python3 -m unittest tests.test_wizard.TestWizardCatalog` → `test_both_catalogs_declare_the_same_keys`
    and `test_menu_catalog_has_ru_en_parity` both `ok`.
- [x] 6.2 Rewrite "What a client sees" in `docs/SETUP_WIZARD.md` for the new label, the flag rendered from `countryCode`, and the one-time client reselect; state the per-node reachability and one-consent rule in `README.md` and `README.ru.md`. Verify: `python3 -m unittest tests.test_podman_docs tests.test_readme` green and the quoted label in the page matches `host_label` output.
  - Done: the page's `### What a client sees` block keeps the five tokens and now states that the flag comes
    from the node record's `countryCode`, that the name is stored plain, that the remark renders the
    same code, and that a client may need to reselect its proxy once after the labels change. Both READMEs
    state the one-consent-per-run rule, that each planned node's address is probed without a second
    question, and the continue/skip/stop answer to an address no probe reached.
    `python3 -m unittest tests.test_podman_docs tests.test_readme` → `Ran 107 tests in 28.651s …
    OK (skipped=5)`; the page-versus-`host_label` claim is
    `tests.test_api_client.TestHostLabels.test_the_operator_page_shows_the_names_a_client_reads`, which
    asserts each of the five `host_label` outputs appears on the page.

## 7. Acceptance coverage

- [x] 7.1 Add the multi-node acceptance case for a default name, its increment on a collision and `countryCode` on the Panel record, and declare it in the catalog and traceability tables. Verify: `python3 -m unittest tests.test_podman_multi_node tests.test_podman_catalog tests.test_podman_behaviors` green.
  - Done: `MN-NODE-NAME` is declared in `multi_node.cases()` and driven by `case_node_name`: the shipped
    reader runs against the live inventory (`NL 1`, then `NL 2` once the throwaway record exists), a typed
    taken name is refused with the Panel named and re-proposed as `NL 1 1`, and the country is written
    through `GoWaveClient.associate_node` — the repeated-onboarding fill — read back from `GET /api/nodes`
    and restored to `XX`, with the throwaway record deleted and its absence asserted on a fresh Panel
    read. `tests.test_podman_multi_node.TestNodeNameCase` (7 cases) pins the evidence and every refusal:
    a proposal that ignores the inventory, a collision that does not name the Panel, one that is not
    re-proposed, a country not read back, a fixture left in the inventory, and a failed reader each raise.
    `catalog generate`/`check` and `trace --strict` accept the new entry (`CATALOG: PASS`,
    `67 scenarios, 67 rows, 0 gaps`); `tests.test_podman_multi_node` → `Ran 547 … OK`,
    `tests.test_podman_behaviors` → part of `Ran 472 … OK`. No container run of MN-NODE-NAME yet: its
    execution evidence is 8.2.
- [x] 7.2 Add the panel-only and all-in-one cases for the unreachable-address decision, starting in the container suite, and update the subscription fixtures to the five new labels. Verify: `python3 -m unittest tests.test_podman_subscriptions tests.test_podman_panel_only tests.test_podman_aio` green, with the fixture labels compared against `host_projection` rather than hand-copied.
  - Done: `tools/podman_e2e/unreachable.py` holds one driver declared as `PO-UNREACHABLE` (panel-only) and
    `AIO-UNREACHABLE` (aio). It runs the shipped add-node menu on a real pty — the decision is gated on
    `[[ -t 0 ]]`, so a pipe would refuse by construction — with only the measurement's verdict replaced
    (`reachability_probe` returns `EXIT_UNREACHABLE`), answers `2) skip this node`, and reads back
    `PROBE-UNREACHABLE`, all three answers, the skip line, `SCAN=NEVER`, `FINGERPRINT=NEVER`, `RC=0` and an
    unchanged Panel inventory. `tests.test_podman_panel_only.TestUnreachableDecisionCase` (5 cases) pins
    that evidence and refuses a menu without three answers, a decision that contacted the node, a host-key
    question after it, and a changed inventory. Both entries are declared in the catalog and mapped in
    `behaviors.yaml` (`error_paths` of the panel-only and All-in-One install behaviours, whose gates the
    matrix dictates) and in `traceability.yaml` under each requirement. The five-label subscription
    fixtures were already compared against `host_projection` in 3.1 and are green here.
    `tests.test_podman_panel_only` → `Ran 70 … OK`; `tests.test_podman_aio tests.test_podman_behaviors` →
    `Ran 472 … OK`; `tests.test_podman_subscriptions tests.test_podman_redaction` → `Ran 200 … OK`. No
    container run yet; 8.2 owns that evidence.
- [x] 7.3 Update every total these additions move in the pages that quote them, and make each new assertion fail when the property it claims is removed. Verify: the quoted counts equal the catalog, and each new assertion is shown red on a damaged build.
  - Done: the three new cases move the catalog from 266 to 269 entries and `container` from 252 to 255;
    `docs/PODMAN_E2E_DISCOVERY.md` states 269, 255 and 144 Podman-first, and
    `tests.test_podman_docs.TestContourBoundary` pins the total and the environment split (both were
    updated in the same change, and `catalog check` re-renders PARITY and the behaviours page).
    `tests.test_podman_traceability`'s declared-count fixture moved from 7 to 8 cases now that
    `PO-UNREACHABLE` is declared. Every new assertion is shown red by its own damage case: the
    `MN-NODE-NAME` static cases feed a proposal that ignores the inventory, a collision naming no holder,
    a reply that is not the next number, a country not read back, a leftover fixture and a failed reader;
    the unreachable case feeds a two-answer menu, a scan, a fingerprint question and a changed inventory.
    `python3 -m unittest tests.test_podman_docs` → `Ran 89 … OK (skipped=5)`;
    `tests.test_podman_traceability` → `Ran 62 … OK`; `python3 -m tools.podman_e2e.catalog check` →
    `CATALOG: PASS`.

## 8. Integration verification

- [x] 8.1 Run `python3 tests/run_ci.py --suite nonroot` and quote its own `Ran N tests … OK` line in this change. Verify: the quoted line names the run and the suite exits 0.
  - Done: `python3 tests/run_ci.py --suite nonroot` → `Ran 4021 tests in 3764.066s`, `OK (skipped=6)`, `rc=0`
    (log `/tmp/nonroot-suite-3.log`). The run started at `0069c19` with one uncommitted, already-written
    one-line fixture change in `tests/test_podman_multi_node.py`; that content is `7fc3550`, so the tree
    measured equals HEAD. Two earlier attempts were red for reasons this change owns and fixed: the first
    run failed the two Podman-catalog count fixtures (fixed in `937f42f`) and the second failed
    `TestStageBudgetsAreMeasured.test_the_reachability_stage_has_its_own_budget_and_notice` on
    `401 seconds elapsed` against an exact `400` — a test-side race, repaired in `0069c19` by asserting the
    reported seconds is at least the seeded elapsed instead of a literal. No other failure appeared in the
    final run.
- [x] 8.2 Run the aio, multi-node and panel-only Podman cells and record each run directory with its commit and verdict. Verify: the recorded commit is an ancestor of the reviewed tree, and each cell's verdict is read from its own `result.json`.
  - Done: three cells on debian-13, each verdict read from its own `result.json`:
    `artifacts/podman-e2e/podman-panel-only-20261201T143148-51c5a0b5` at `6ff5ad7` — `overall: PASS`,
    8 cases, including `PO-UNREACHABLE: PASS`;
    `artifacts/podman-e2e/podman-multi-node-20261201T180816-9370f5da` at `27935c8` — `overall: PASS`,
    136 cases, including `MN-NODE-NAME: PASS`
    (`proposals ['NL 1','NL 2']`, `collision_reply 'NL 1 1'`, `holder 'already used by the Panel'`,
    `country_written NL`, `country_read_back NL`, `country_restored XX`, `fixture_removed True`) and
    `MN-LOCK-CLI: PASS`;
    `artifacts/podman-e2e/podman-aio-20261201T193018-8884321f` at `27935c8` — `overall: PASS`, 124 cases,
    including `AIO-UNREACHABLE: PASS` (`probe unreachable`, `answer skip`, `scan never`,
    `fingerprint never`, `inventory_unchanged True`). Both commits are ancestors of the reviewed tree.
    Two red runs came first and each exposed a real defect rather than a flake: the first panel-only run
    found the pty runner reading an empty script name (`6ff5ad7` fixed it), and the first multi-node run
    found (a) a zero-argument `node add`/`rollback`/`reapply` answering usage before the pair-wide lock —
    which also failed `MN-LOCK-CLI` and had been red since `a9313db` moved the usage hint ahead of the
    lock — and (b) this case writing the country on the Worker, leaving it reporting
    `Request already in progress` to `WRK-05`; `bf34759` and `27935c8` fixed both. A third run was needed
    because the same case's throwaway record had also broken five later cases by lingering in the
    inventory when an assertion raised.
- [x] 8.3 Run `openspec validate node-onboarding-identity --strict` after every artifact edit in the apply phase. Verify: `summary.totals.failed` is 0.
  - Done: run after each `tasks.md` edit and after the last one; the JSON summary is
    `{"totals": {"items": 1, "passed": 1, "failed": 0}, "byType": {"change": {"items": 1, "passed": 1,
    "failed": 0}}}`, and the text form prints `Change 'node-onboarding-identity' is valid`.

## Workflow follow-up

- Archive this change after the project's review requirements are satisfied.
- Re-check the quoted test and acceptance totals after archive, since merging deltas moves the tree-wide counts.
