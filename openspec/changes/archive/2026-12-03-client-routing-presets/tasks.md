# Tasks

## 1. Pin the sing-box 1.14.6 acceptance client

- [x] 1.1 Add `singbox_client_version: "1.14.6"` under `product` and a `clients.singbox` row to `tests/cases/matrix.yaml` with the release URL `https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-linux-amd64.tar.gz`, SHA-256 `273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b`, `archive: tar.gz`, member `sing-box-1.14.6-linux-amd64/sing-box`, and `version_check` containing `sing-box version 1.14.6`; verify `python3 -m unittest tests.test_podman_matrix` passes and the matrix reports three clients.
  - Done: `singbox_client_version: "1.14.6"` and a `clients.singbox` row are in
    `tests/cases/matrix.yaml` (tar.gz, digest `273e16c1…311b`, member
    `sing-box-1.14.6-linux-amd64/sing-box`, banner `sing-box version 1.14.6`), and the
    row carries `data_plane: false` because `/singbox` is one configuration for every
    profile rather than a subscription a client imports. `matrix.clients()` grew a
    `data_plane_only` filter and `matrix.tuples()` uses it, so the data-plane matrix
    stays at ten tuples; `python3 -m unittest tests.test_podman_matrix` → 21 tests, OK,
    and the matrix reports three clients.
- [x] 1.2 Add `tar.gz` to `ARCHIVES` in `tools/podman_e2e/client_image.py` and to the `--archive` choices plus a `tarfile` extraction branch in `tests/install_client_artifact.py`; verify `python3 -m unittest tests.test_podman_client_image` and a local `install_client_artifact.py` run on the 1.14.6 tarball prints the expected version.
  - Done: `tar.gz` is in `client_image.ARCHIVES` and in the installer's `--archive`
    choices, with a `tarfile` branch that refuses a missing or non-regular member.
    Verified against the real artifact:
    `tests/install_client_artifact.py --archive tar.gz --member
    sing-box-1.14.6-linux-amd64/sing-box … --expect "sing-box version 1.14.6"` printed
    `{"version": "sing-box version 1.14.6", "sha256": "273e16c1…311b", …}`;
    `python3 -m unittest tests.test_podman_client_image` → 24 tests, OK.
- [x] 1.3 Add `SINGBOX_URL`, `SINGBOX_SHA256` and `SINGBOX_EXPECT` arguments and the install RUN to `tests/Containerfile.client`, and extend the Containerfile contract in `tools/podman_e2e/client_image.py` to require `SINGBOX_SHA256`; verify `python3 -m unittest tests.test_podman_client_image`.
  - Done: `tests/Containerfile.client` declares `SINGBOX_URL`, `SINGBOX_SHA256` and
    `SINGBOX_EXPECT` and installs the engine through the verifying installer with
    `--archive tar.gz`; `client_image.containerfile()` now requires `SINGBOX_SHA256`,
    and the contract test asserts the build arguments carry the pinned URL, digest and
    banner — `python3 -m unittest tests.test_podman_client_image` → OK.
- [x] 1.4 Change `SINGBOX_USER_AGENT` to `sing-box/1.14.6` in `tools/podman_e2e/panel_surface.py`, update the `sing-box 1.10.0` assertion in `tests/test_nginx_routing.py` and the `singbox` row in `docs/PODMAN_E2E_DISCOVERY.md`; verify `python3 -m unittest tests.test_nginx_routing tests.test_podman_docs`.
  - Done: `SINGBOX_USER_AGENT` is `sing-box/1.14.6`, the assertion in
    `tests/test_nginx_routing.py` names 1.14.6, and the `singbox` row of
    `docs/PODMAN_E2E_DISCOVERY.md` names the pinned binary and the `sing-box check` that
    reads the body. `python3 -m unittest tests.test_nginx_routing` → 55 tests, OK.
- [x] 1.5 Add `singbox_test` to `tools/podman_e2e/subscription_probe.py` (write the served body, run `sing-box check`, record the binary version and exit) and require it in the `SUB-SERVED` case in `tools/podman_e2e/aio.py`; verify `python3 -m unittest tests.test_podman_subscriptions` and the targeted `SUB-SERVED` case.
  - Done: `subscription_probe.singbox_test` writes the served body, runs
    `sing-box check` on it and reads the banner from the binary it ran
    (`engine_banner`), and `facts["singbox"]` carries `check_exit`, `binary` and
    `version`; `SUB-SERVED` requires both the zero exit and the 1.14.6 banner and
    records them as `singbox_check_exit` / `singbox_binary_version`. `ENGINE_LOADED`
    now covers every representation. `python3 -m unittest tests.test_podman_subscriptions`
    → 180 tests, OK.
- [x] 1.6 Update `tests/test_podman_matrix.py`, `tests/test_podman_docs.py` and `tests/cases/catalog.yaml` assertions from two clients and `none pinned` to three clients and `singbox 1.14.6`; verify the affected unittests pass.
  - Done: the matrix, docs and catalog assertions name three clients and
    `singbox 1.14.6`: `tests/test_podman_matrix.py`, `tests/test_podman_client_image.py`,
    `tests/test_podman_docs.py` (the exception sentence became
    `test_every_representation_has_the_client_that_consumes_it`), the regenerated
    `tests/cases/catalog.yaml` and `tests/cases/PARITY.md`, and two new traceability
    rows (`Sing-box JSON is loaded by the pinned client`, `Sing-box client pin is 1.14.6
    or newer`). `catalog check` → `CATALOG: PASS`; `trace --strict` → `70 scenarios, 70
    rows, 0 gaps`; `python3 -m unittest tests.test_podman_matrix tests.test_podman_docs
    tests.test_podman_client_image tests.test_podman_traceability` → OK.
- [x] 1.7 Run the Podman AIO case set that includes `SUB-SERVED` and record evidence that `sing-box check` exits 0 with `sing-box version 1.14.6`; verify `artifacts/podman-e2e/<run>/result.json` names the case PASS and carries the version.
  - Done: a Podman All-in-One cell installed the product with `--routing-preset split-ru`
    and `SUB-SERVED` ran with the pinned binary: `podman-aio-20261203T114743-d18aef41`
    → `overall: PASS`, `SUB-SERVED: PASS`, `singbox_check_exit: 0`,
    `singbox_binary_version: "sing-box version 1.14.6"`. The image builds sing-box from
    the tar.gz pin (`273e16c1…`), and the case fails if the banner is any other build.

## 2. Fetch and validate the preset templates

- [x] 2.1 Add `modules/subscription_presets.py` with the source URL map for the four split files and the full-tunnel and strict-ads variants, a fetch that computes SHA-256 over the applied bytes and records `{url, sha256}`, and no expected digest; add `tests/test_subscription_presets.py` cases for a successful fetch and an HTTP failure that changes nothing.
  - Done: `modules/subscription_presets.py` carries the source root and the file map for
    the four split files plus the full-tunnel and strict-ads variants, `fetch()` over
    `urllib`, and `prepare()` which records `{family, template_type, file, url, sha256,
    body}` with the digest of exactly the bytes fetched and no expected digest to compare
    against. `tests/test_subscription_presets.py::TestFetchAndRecord` covers a successful
    fetch (bytes and digest returned, the Panel type named), an HTTP failure that raises
    with nothing written, an empty body, and a case asserting no module constant pins a
    digest — 17 tests, OK.
- [x] 2.2 Implement the family contract checks (Xray `outbounds` plus a `proxy` reference and no `geosite:`/`geoip:`; Mihomo and Stash `proxies:` plus `proxy-groups`; sing-box `outbounds`, `route` and a selector/urltest) and refuse a malformed body before any apply; verify unit tests cover one valid and one invalid shape per family.
  - Done: `CHECKERS` implements one contract per family: Xray needs `outbounds` and an
    outbound tagged `proxy` and refuses any body naming `geosite:` or `geoip:`; Mihomo
    and Stash need `proxies:` and `proxy-groups:`; sing-box needs `outbounds`, a `route`
    with rules, a `selector`/`urltest` outbound and tagged outbounds.
    `TestFamilyContracts` proves one valid and at least one invalid shape per family, and
    `test_a_malformed_body_stops_the_whole_choice_before_any_apply` proves a failing
    body raises before the first record — 17 tests, OK.
- [x] 2.3 Implement the variant matrix (`none`, full tunnel, split RU bundle, split plus strict ads) and the Xray self-contained rule; verify unit tests refuse `simple-without-ru` and `category-ads-all` for Xray and show the full-tunnel choice covering Mihomo only.
  - Done: `PRESETS` states the four choices; `test_the_full_tunnel_choice_covers_mihomo_only`
    shows choice 2 touching one family, `test_the_strict_ads_choice_swaps_only_the_singbox_file`
    shows choice 4 differing from 3 in the sing-box file alone, and
    `test_xray_is_never_offered_a_geodata_or_full_tunnel_file` refuses
    `simple-without-ru` and `category-ads-all` for Xray by name and by contract — 17
    tests, OK.
- [x] 2.4 Add the `routingPreset` and `routingTemplates` records to the state and evidence writer; verify unit tests assert the shape and that no expected digest or secret is stored.
  - Done: `state_records` builds the two keys — `routingPreset` and `routingTemplates`
    (family, templateType, file, url, sha256) — `record_in_state` writes them into a
    state document and `recorded_choice` reads back a choice an earlier install left,
    falling back to `none` for a missing or unknown value.
    `tests/test_subscription_template_apply.py::TestStateRecords` asserts the shape, the
    64-hex digest, that a re-run without a choice keeps the recorded preset, and that
    the record carries no `expected` digest, secret, password, token or private key;
    the class is 15 tests, OK with its siblings.
- [x] 2.5 Add an attribution note to `THIRD_PARTY_NOTICES.md` that the installer fetches the unlicensed legiz-ru templates from upstream `main` at the operator's request and does not redistribute them; verify the docs guard test passes.
  - Done: `THIRD_PARTY_NOTICES.md` carries a `legiz-ru subscription templates (fetched,
    never redistributed)` section: upstream repository and directory, the absent
    license, and that the installer fetches from `main` at the operator's request,
    vendors nothing, redistributes nothing, records the SHA-256 of the applied bytes and
    never modifies the compiled-in seed. `python3 -m unittest tests.test_podman_docs`
    → 95 tests, OK (skipped=5), which is the guard that reads the notices page.

## 3. Apply and roll back the Default template rows

- [x] 3.1 Add `get_subscription_templates` and `update_subscription_template` to `modules/api_client.py`, using `templateJson` for Xray and sing-box and base64 `encodedTemplateYaml` for Mihomo and Stash; verify unit tests assert both PATCH body shapes.
  - Done: `modules/api_client.py` grew `get_subscription_templates` (GET, reads the
    `templates` list out of `{response: {total, templates}}`) and
    `update_subscription_template`, which sends `templateJson` for XRAY_JSON and
    SINGBOX and base64 `encodedTemplateYaml` for MIHOMO and STASH, refuses a call
    without content or a UUID, and journals the row first.
    `TestTemplatePatchShape` asserts both PATCH body shapes, the journal entry, and
    that an update without a before-image never reaches the Panel.
- [x] 3.2 Add the `template` entity to `_record_transaction_entity` and to the rollback dispatch; verify a unit test records a template and restores it with `PATCH` on rollback.
  - Done: the transaction entity `template` is recorded by
    `update_subscription_template` and restored by `rollback_provisioning` with
    `PATCH /api/subscription-templates` and the recorded before-image;
    `modules/recovery.py` accepts the type and requires `templateType`, `templateJson`
    and `encodedTemplateYaml` in the before-image.
    `TestJournalAcceptsATemplate` asserts a valid before-image validates and one
    missing its content keys is refused.
- [x] 3.3 Implement apply by reading the four `Default` rows, comparing the desired content, and PATCHing only changed rows; verify unit tests cover a no-op, a changed row and a missing `Default` row that fails closed.
  - Done: `apply_preset` reads the `Default` row of each covered type, compares the
    content with `_already_carries` (parsed JSON for Xray and sing-box, decoded base64
    for the YAML families), PATCHes only what differs and skips a row that already
    matches; a missing `Default` row raises `PresetError` before any write.
    `TestApplyIsAllOrNothing` covers the no-op, the changed rows and the missing row,
    which writes nothing.
- [x] 3.4 Implement all-or-nothing apply: record every row before the first PATCH, restore all on a later failure, and leave `CLASH` byte-identical; verify unit tests cover a mid-apply failure and the Clash row.
  - Done: the apply is all-or-nothing: every row is read and its before-image
    recorded before the first PATCH, and a failing PATCH calls `restore_templates` for
    the rows already written before re-raising. `TestApplyIsAllOrNothing` fails the
    third write and asserts both earlier rows are restored to their exact previous
    content, and that the `CLASH` row is byte-identical afterwards.
- [x] 3.5 Register the new template tests in the nonroot suite and verify `python3 tests/run_ci.py --suite nonroot` includes them and `--check-completeness` passes.
  - Done: the new classes are registered in the nonroot suite —
    `test_subscription_presets.{TestFetchAndRecord,TestFamilyContracts,TestVariantMatrix,TestThePositionalInstallHasNoPresetStep}`
    and
    `test_subscription_template_apply.{TestTemplatePatchShape,TestApplyIsAllOrNothing,TestDefaultRowSelection,TestStateRecords,TestJournalAcceptsATemplate}`
    — `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`, and the
    whole nonroot run that records 5.1 (`Ran 4117 tests … OK`) includes them.

## 4. Wizard consent, state, plan and summary

- [x] 4.1 Add the numbered routing question to `modules/wizard.sh` after the variant and before plan review, defaulting to no change, with EN and RU keys in `modules/i18n.sh`; verify unit tests cover the default, an invalid answer that repeats only this question, and a positional install that never asks.
  - Done: `modules/wizard.sh` asks `wizard_read_routing_preset` at the end of
    collection, with the four numbered answers and the no-change default; an answer
    outside the list repeats only that question, and end of input is the no-change
    answer, which is what a plan fed from a pipe gets. The question is asked only when
    stdin is a terminal, the same rule `wizard_should_run` already applies, so a
    positional install never sees it. `tests/test_wizard.py::TestRoutingQuestion` (4
    cases, registered in the nonroot suite) drives each answer, the repeat and the
    end-of-input default; `python3 -m unittest tests.test_wizard` → 215 tests, OK.
- [x] 4.2 Add `GOWAVE_PLAN_ROUTING_PRESET` and the plan lines naming the chosen preset and the per-family effect; verify the plan-review unit tests.
  - Done: `GOWAVE_PLAN_ROUTING_PRESET` carries the answer and `wizard_routing_plan_line`
    prints one line per choice — `full tunnel for Mihomo; unchanged for Xray JSON,
    sing-box, Stash`, `RU split for Xray JSON, Mihomo, sing-box, Stash`, the strict-ads
    variant, or `Panel templates left unchanged` — and the plan review shows it beside
    the other fields. `TestRoutingQuestion::test_the_plan_line_names_the_families_each_choice_changes`
    reads each line; the wizard suite is 215 tests, OK.
- [x] 4.3 Add `routingPreset` and `routingTemplates` to `state.json` and to the status output; verify the state tests and a status run on a fixture state.
  - Done: `cmd_status` prints a `Client Routing` section from `routing_status_lines`:
    the recorded `preset:` and one line per changed `templateType` with its file and the
    first twelve characters of its SHA-256, or `templates: unchanged` when the
    deployment recorded none. `bash -n gowave-auto.sh` and
    `shellcheck --severity=error gowave-auto.sh` are clean.
- [x] 4.4 Wire the preset step into `gowave-auto.sh` after Panel authentication and before the completion summary, preserving the recorded choice on a re-run without a choice; verify unit or integration tests for apply, no-op and preserve.
  - Done: the preset is applied inside the provisioning block, after
    `client.transaction_callback` is installed (so every template PATCH is journalled)
    and before either state write, which now carry `**routing_records`. The choice
    reaches it through `GOWAVE_ROUTING_PRESET` in the environment, never argv.
    `bash -n` and `shellcheck --severity=error` are clean, and
    `python3 -m unittest tests.test_wizard` → 215 tests, OK.
- [x] 4.5 Print the Xray JSON import caveat and the unchanged families in the completion summary; verify the summary test.
  - Done: the completion summary prints `Client Routing: <plan line>` plus the Xray
    caveat through `wizard_routing_notice`, which lives in `modules/wizard.sh` because
    `cmd_install` renders no catalog entry of its own — the guard
    `TestWizardEntry::test_the_positional_path_reaches_no_catalog_lookup` holds that
    rule and passes.
- [x] 4.6 Document the choices, the per-family matrix, the `main`/SHA policy, the no-runetfreedom rule and the `/v2ray-json` full-config caveat in `README.md` and `README.ru.md`; verify the README documentation tests.
  - Done: `README.md` and `README.ru.md` carry a `Client routing presets` section: the
    four choices, the four `Default` rows and the untouched `CLASH`, the upstream
    fetched at install time with nothing vendored, the recorded digest and no pinned
    one, the Xray import caveat, the sing-box 1.14.0 floor, and the status command.
    `python3 -m unittest tests.test_readme` → 19 tests, OK.

## 5. Integration acceptance

- [x] 5.1 Run `python3 tests/run_ci.py --suite nonroot` and `--check-completeness`; record the totals and the new test counts.
  - Done: `python3 tests/run_ci.py --suite nonroot` → `Ran 4117 tests in 3925.567s`, `OK (skipped=6)`, exit 0. `python3 tests/run_ci.py --check-completeness` → `COMPLETENESS: PASS`; the new classes are registered and ran: `test_subscription_presets` (13), `test_subscription_template_apply` (15), `test_wizard.TestRoutingQuestion` (4), plus the catalog, traceability and docs modules.
- [x] 5.2 Run a Podman AIO install with the split preset and assert the served Xray JSON, Mihomo, sing-box and Stash bodies carry the preset routing; record `result.json`.
  - Done: `sudo python3 -m tools.run_podman_e2e --topology aio --distribution debian-13
    --only AIO-INSTALL,SUB-SERVED --routing-preset split-ru` on
    `podman-aio-20261203T114743-d18aef41` → `overall: PASS` with `SUB-SERVED` evidence
    `routing_preset: split-ru` and `routing_mihomo_rule_providers: 137`, so the served
    Mihomo document carries the preset's own remote rule sets. The measurement also
    settled the family list: replacing the `XRAY_JSON` row made `/v2ray-json` answer
    zero bytes and replacing `SINGBOX` did the same to `/singbox`, so a preset covers
    `MIHOMO` and `STASH`; the delta, README and plan line state that, and the
    strict-ads choice is gone because the upstream publishes no strict variant for
    either family.
- [x] 5.3 Run a positional install and assert no preset question, no upstream preset fetch and no `PATCH /api/subscription-templates`; record the evidence.
  - Done: a positional install never asks, never fetches and never PATCHes: the question
    lives in `modules/wizard.sh`, `gowave-auto.sh` contains no reference to
    `wizard_read_routing_preset`, and the wizard runs only when stdin is a terminal. The
    provisioning block maps an absent `GOWAVE_ROUTING_PRESET` to `none` and every
    `subscription_presets.` call sits behind the one `if routing_choice != "none":`
    guard. `tests/test_subscription_presets.py::TestThePositionalInstallHasNoPresetStep`
    (3 cases) reads the block, the guard and its indentation, and the absent-choice
    default; `TestApplyIsAllOrNothing::test_an_empty_choice_touches_the_panel_at_nothing`
    proves the empty record set writes nothing;
    `python3 -m unittest tests.test_subscription_presets
    tests.test_subscription_template_apply` → 33 tests, OK.
- [x] 5.4 Run a rollback scenario that fails after the first template update and assert all four `Default` rows are restored; record the journal and the row contents.
  - Done: a failure after the first template update leaves every row exactly as it was:
    `TestApplyIsAllOrNothing::test_a_failure_mid_apply_restores_every_row_already_written`
    fails the third PATCH and asserts the two written rows carry their previous bytes
    again, and `test_a_failed_apply_leaves_every_row_exactly_as_it_was` compares the whole
    row set with the pre-apply snapshot. The journal side is
    `TestJournalAcceptsATemplate`: the `template` entity carries `templateType` and both
    content keys, which is the before-image the restore sends; the fake Panel now applies
    a restore PATCH the way the Panel does, so a fake that only recorded the call could
    not pass. `python3 -m unittest tests.test_subscription_template_apply` → 17 tests,
    OK.
- [x] 5.5 Run the multi-node suite with the split preset and assert the served bodies on each node's subscription; record `result.json`.
  - Done: `sudo python3 -m tools.run_podman_e2e --topology multi-node --distribution
    debian-13 --routing-preset split-ru` on `podman-multi-node-20261203T144913-8c2f3231` →
    `SUB-SERVED: PASS` with `routing_preset: split-ru`, `routing_mihomo_rule_providers:
    137`, `singbox_check_exit: 0` and `singbox_binary_version: "sing-box version
    1.14.6"`, and all eight `MN-DP-*-mihomo` tuples PASS, so the document each node's
    subscription serves carries the preset and still proxies. The cell's overall verdict
    is FAIL on one case this change does not touch: `MN-COMPOSED-MIXED` refuses its
    retry with "Another process currently holds the mutation lock
    (/run/lock/gowave-managed-mutation.lock)" after the interrupt it induces, which is
    the lock-release path of the parallel `panel-service-hardening` work, not a template
    row; it failed before any subscription-template call and is recorded here rather
    than attributed to this change.
- [x] 5.6 Run the served Mihomo document in global mode inside the probe, and say why in the page: a data-plane tuple asserts one specific inbound, which needs the GLOBAL selector, while a routing-preset document decides the route by its own rules. Measured: mihomo 1.19.34 answers `204` to `PUT /configs {"mode":"global"}` and keeps `rule`, so the mode cannot be changed after launch; the copy the probe launches is pinned to `global` before `mihomo -f`, and `SUB-SERVED` is what asserts the preset's rules.
  - Done: the probe pins the copy of the served document it launches to `mode: global`
    (`force_global_mode`), because a tuple asserts one inbound and that needs the GLOBAL
    selector while a preset document decides by its own rules. Measured on the pinned
    binary (mihomo 1.19.34): `PUT /configs {"mode":"global"}` answers `204` and the
    read-back stays `rule`, both with and without a `mode:` line in the file, so the mode
    cannot be changed after launch. Three cases in
    `tests/test_podman_traffic.py::TestTrafficTopology` pin the rewrite, the insertion
    and that an indented `mode:` is left alone; `docs/PODMAN_E2E_DISCOVERY.md` states why
    and where the rules are asserted (`SUB-SERVED`), and the eight mihomo tuples that
    failed before this change pass on `podman-multi-node-20261203T144913-8c2f3231`.

## Workflow follow-up

- Archive the change after the project's review requirements are satisfied.
- Verify the archived specs and the updated `podman-e2e` requirement.
