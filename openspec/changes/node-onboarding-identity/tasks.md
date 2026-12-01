# Tasks

## 1. Coordination with in-flight changes

- [x] 1.1 Land `remove-remote-panel-path` first and rebase this change on it. Verify: the three precondition tasks below pass against its result, and `grep -rn "panel_is_local" --include=*.sh modules gowave-auto.sh` returns nothing.
  - Done: `remove-remote-panel-path` landed at `531bf31` and this change is built on it;
    `grep -rn "panel_is_local" --include=*.sh modules gowave-auto.sh` prints **0** matches, so every precondition
    below is written against the two-exit flow (no Panel here / service stopped) rather than a locality flag.
- [ ] 1.2 Land `product-hardening-residual` first and keep its B07-01 duplicate-remark guard and B11-03 `ssh-add` abort intact while `provision_hosts` labels and the onboarding phase are rewritten. Verify: `python3 -m unittest tests.test_api_client` still covers remark uniqueness on `PATCH`, and a test keeps an `ssh-add` failure aborting that node before the probe.
- [ ] 1.3 Land `operator-verdict-fidelity` first, then make the new reachability phase use its repaired per-stage timing. Verify: `tests/test_ssh_bootstrap.py` shows the probe phase recording its own start time and its timeout notice firing.
- [ ] 1.4 Land `harness-hygiene` first, then re-point every line citation it records for `tests/test_api_client.py`, `tests/test_podman_subscriptions.py` and `tests/test_wizard.py` to the rewritten files. Verify: `grep -rn "test_api_client.py:[0-9]" openspec/changes/harness-hygiene/tasks.md` resolves to the cited line's subject, and its catalog divergence guard still passes with the added cases.
- [ ] 1.5 Land `draft-installer-identity` first, then move the draft schema version and drop the label fields without weakening its legacy-identity rule. Verify: a draft carrying a legacy identity value still resumes after the schema change, and a draft carrying label fields is refused for its shape with the reason stated.
- [ ] 1.6 Rebase on whichever of `spec-doc-alignment` and `acceptance-evidence-integrity` has landed, and state in this change which quoted totals were updated and that every new assertion is falsifiable. Verify: the catalog counts quoted by the pages equal `tests/cases/catalog.yaml`, and each new assertion is shown red when its property is removed.
- [ ] 1.7 Re-check the Independent changes (`secret-and-destructive-paths`, `release-integrity`, `transactional-install-rollback`) after rebase for accidental overlap. Verify: `git diff --name-only` against their branches lists no file this change does not own.

## 2. Preconditions

- [ ] 2.1 Record the post-`remove-remote-panel-path` signatures of `wizard_read_panel_worker_name`, `_wizard_onboard_record` and `wizard_panel_inventory_names`, and plan the call sites against them. Verify: the three signatures are quoted in this task and every call site in the change matches them.
- [ ] 2.2 Confirm the Panel version this project pins answers `GET /api/nodes` with `countryCode` and accepts it on `POST /api/nodes` and `PATCH /api/nodes/{uuid}`. Verify: a probe against the container Panel records the field in both directions, or the task is blocked and the mismatch is reported.

## 3. Node identity in the Panel

- [x] 3.1 Replace `PROFILE_LABELS` with the transport tokens `VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`, `VLESS-WS`, `TROJAN-GRPC` and change `host_label` to `<flag> <node name> <token>`. Verify: `tests/test_api_client.py::TestHostLabels` states the five labels literally, its damage proof fails when a token or the flag is dropped, and `python3 -m unittest tests.test_api_client` is green.
  - Done: `PROFILE_LABELS` is the five transport tokens (`VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`,
    `VLESS-WS`, `TROJAN-GRPC`) and `host_label` renders `<flag> <node name> <token>` — `🇳🇱 ams-01 VLESS-REALITY`,
    `ams-01 TROJAN-GRPC` without a country. `TestHostLabels.test_the_five_tokens_are_literal_and_transport_only`
    states the table and both renderings literally; swapping the order back fails 5 of that class's 8 cases.
    The old prose form was renamed at its consumers too — 5 lines in `docs/SETUP_WIZARD.md`, 11 in
    `tests/test_api_client.py`, 30 in `tests/test_podman_subscriptions.py` and 1 in `tests/test_podman_redaction.py`
    — and two tests that pinned the name at the end of the label now name its middle. Verified:
    `tests.test_api_client` `Ran 98 … OK`, `tests.test_podman_subscriptions`+`tests.test_podman_redaction`
    `Ran 200 … OK`, `tests.test_podman_docs` `Ran 89 … OK (skipped=5)` (the 34 `api_client.py` citations were
    recomputed from the calls they name and two stale rows corrected), `tests.test_install_mode`+`tests.test_wizard`
    `Ran 229 … OK`.
