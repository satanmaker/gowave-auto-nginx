# Proposal

## Why

The node's display name is asked in the deployment plan, before the server has been probed and before the node's exit country is known. The country then reaches only the subscription label, while the Panel node record keeps its default `countryCode = XX` and therefore draws no flag; the five subscription entries carry long protocol prose in front of the node name. As a result an unreachable server is discovered only after the operator has named it, the country is a late afterthought that cannot filter an inventory, and every client list repeats `VLESS · REALITY · Vision` five times per node.

## What Changes

- **One onboarding order for both node types.** Local and remote nodes are taken through the same steps: address → reachability from the operator's users' country → the node answers → exit country → name → registration. The local node's address is the Panel's own, so its step is the same step, not a parallel one.
- **Per-node reachability replaces the Panel-only probe.** The opt-in Globalping check runs against each node's own address before its name is asked. Consent is asked once per run and covers every node; the country of the users is asked once. An unreachable address asks whether to continue, skip that node, or stop.
- **BREAKING** (prompt surface): node display names leave the plan. The plan, its summary, its review screen and the saved draft keep hosts and domains only; each display name is asked once, during that node's onboarding, after its country is confirmed.
- **BREAKING** (naming): a name defaults to `<ISO code> <N>` — `NL 1`, `NL 2` — with the number continuing the names that country already holds. The operator may erase the suggestion entirely and write any name, and an occupied name is answered with the next free number as a new suggestion the operator may accept or edit.
- **BREAKING** (country storage): the confirmed country is written to the Panel node record as `countryCode`; the stored name carries no emoji. The Panel already renders that code as a flag immediately before the name in its cards, table, search, charts and host tree, so one field produces the flag everywhere without a second one.
- **BREAKING** (subscription labels): an entry reads `<flag> <node name> <TRANSPORT>`, with the transport as `VLESS-REALITY`, `VLESS-XTLS`, `VLESS-XHTTP`, `VLESS-WS` and `TROJAN-GRPC`. The flag comes from the confirmed country, and the five entries of one node stay distinguishable, so the Panel's duplicate-remark suffix ` ^~N~^` never appears.
- Existing nodes are not renamed: they keep their names and receive `countryCode` wherever the country is already known, so their Panel cards gain the flag without touching address, port, profile or Hosts.

Out of scope: renaming a node that is already registered, any Panel UI change, the removal of the remote-Panel path (owned by `remove-remote-panel-path`), and per-language name patterns beyond the ISO code.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `setup-wizard`: "Node names are operator-selected and unique" is rewritten for names asked during onboarding, the `<CODE> <N>` default, the increment proposal and the accepted full rewrite; a new requirement states the one onboarding order shared by local and remote nodes.
- `interactive-deployment`: "Durable secret-free deployment draft" no longer carries node display names, so a saved plan stores domains only and its schema version moves.
- `panel-node-integration`: a new requirement states that the node's country is a Panel attribute written as `countryCode`, never a part of the node name.
- `subscription-labels`: both requirements change — the country reaches the node record instead of the name, and a label reads the node name first with a single transport token after it.

## Impact

`modules/wizard.sh` (plan collection, name and country readers, onboarding order, review and summary fields), `modules/geoip.sh` and `modules/reachability.py` (per-node probes and the single consent), `modules/ssh_bootstrap.sh` (probe position and country step), `modules/draft.sh` and `modules/recovery.sh` (draft schema without labels), `modules/api_client.py` (`host_label`, `host_projection`, `provision_hosts`, `associate_node`), `modules/i18n.sh` (both language blocks), `gowave-auto.sh` (install flow and the add-node menu), `tools/podman_e2e/{aio,multi_node,panel_only}.py`, `tests/` (`test_wizard`, `test_geoip`, `test_api_client`, `test_podman_subscriptions`, `test_podman_multi_node`, `test_podman_panel_only`, `test_cases`), `tests/cases/catalog.yaml` and the traceability tables, `docs/SETUP_WIZARD.md`, `README.md` and `README.ru.md`. No state migration: an existing `state.json` keeps its node entries and gains no field.
