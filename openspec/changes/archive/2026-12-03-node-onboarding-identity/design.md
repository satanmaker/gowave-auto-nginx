# Design

## Context

See `proposal.md` - Why. The current state that shapes the approach:

- The plan collects node display names in `wizard_collect_plan` (`modules/wizard.sh`) through `wizard_read_label`, and stores them in `GOWAVE_PLAN_LOCAL_LABEL` / `GOWAVE_PLAN_NODE_LABELS`; the draft (`modules/draft.sh`) and the recovery ledger (`modules/recovery.sh`) persist them, and the review screen edits them as `local_node_label` / `node_label_*`.
- The exit country is asked only after a node serves: `wizard_local_exit_country` for the local node (`gowave-auto.sh` calls it after `verify_node_mtls_health`), `ssh_bootstrap_country` for a remote one (after the temporary key is authorised, before `node add`).
- The Panel node record already has `countryCode` (`varchar(8)`, default `XX`), returned by `GET /api/nodes` and accepted by `PATCH /api/nodes/{uuid}`; `associate_node` sends only `name`, `address`, `port` and `configProfile`, so the field stays unset.
- The Panel renders `countryCode` as a flag immediately before the node name in its card, nodes table, spotlight search, host tree, accessible-node trees and charts, and draws nothing when the code is unset.
- The only label a client sees is a Host `remark`; today it is `🇳🇱 VLESS · REALITY · Vision — ams-01`. The Panel turns a duplicate remark into `<remark> ^~2~^`, and `provision_hosts` refuses a remark held by a Host it cannot prove it owns.
- `wizard_validate_label` accepts `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, so a space is currently refused even though the Panel accepts one.
- `remove-remote-panel-path` rewrites `wizard_read_panel_worker_name`, `_wizard_onboard_record` and the `panel_is_local` argument threading. This change builds on those signatures and does not plan against the current ones.

## Goals / Non-Goals

**Goals:**

- One encoded onboarding order used by both node types, with a single place that asks the country and the name.
- One source of the country: the Panel node record; one source of the visible flag in a subscription: the Host remark.
- A name that reads well in the Panel (`NL 1` under its own flag) and in a client list (`🇳🇱 NL 1 VLESS-REALITY`).

**Non-Goals:**

- Renaming a registered node, or migrating names that exist today.
- Changing how the Panel renders flags, or depending on any new Panel API.
- Any behaviour for a Panel that is not on this host.

## Decisions

### Names move to onboarding because the country precedes them

The country of a remote node can only be read from the node itself, which requires the access established during onboarding; therefore the name cannot be collected in the plan. The alternative - geolocating the node's public address before onboarding - was rejected: the operator's own note that a server may sit on a border address or be handed to another country shows that the address says less than the node's own outbound route.

The plan therefore keeps topology, hosts and domains; a node's name is asked once, after its country, by the same function for both types. `wizard_review_*` and the summary lose their label fields, `draft_save_plan` stops writing them, and the draft schema version moves so a draft written by an older build is refused rather than half-read.

### One order, two implementations of one step

The order is: address → reachability from the users' country → the node answers → exit country → name → registration. It is encoded once:

| Step | Local node | Remote node |
|---|---|---|
| address | the Panel's own domain and address | the planned domain, resolved to an address |
| reachability | the same probe the install already runs before mutation | a probe after the address is known and before any key is authorised |
| node answers | local service plus mTLS handshake | temporary key authorised over SSH |
| country | lookup from this host | lookup executed on the node over the open session |
| name | one reader | the same reader |
| registration | Panel API on loopback | `node add` |

The local node's reachability step is the existing pre-mutation probe of the Panel domain, because for the local node that address *is* the Panel's. Asking for the same address twice would be a second consent and a second third-party request for one fact. This is the single documented asymmetry; the order of the steps is identical.

`node add <name> …` keeps its argument contract: the name is now known by the time it is called, not earlier, and nothing about the positional signature changes.

### Country lives in the node record, not in the name

`associate_node` gains a `country_code` keyword and sends it on `POST` and on `PATCH`. The name is stored plain. Rendering the flag is the Panel's job, and it already does it in every place it lists nodes, so one field produces the flag everywhere; encoding the flag in the name would produce two flags in all of those places, and a second place to keep in step.

`country` keeps its meaning in `state.json` (`nodes[].country`), so a rerun can fill `countryCode` without asking again, and `confirmed_country` keeps an earlier answer when a run asks nothing.

### Labels: flag, node name, transport

`host_label` becomes `f"{flag} {node_name} {TOKEN}"`, and `PROFILE_LABELS` becomes a token table:

| profile key | label |
|---|---|
| `vless-reality` | `VLESS-REALITY` |
| `vless-vision` | `VLESS-XTLS` |
| `vless-xhttp` | `VLESS-XHTTP` |
| `vless-ws` | `VLESS-WS` |
| `trojan-grpc` | `TROJAN-GRPC` |

The five labels of one node differ, so the Panel's duplicate suffix never appears and `provision_hosts` keeps its ownership refusal for other nodes' labels. The country argument stays on `host_label` and `host_projection`; it is the only place the flag is written.

### Default name and duplicate increment

An empty answer yields `<ISO code> <N>`. `N` is one more than the highest trailing number among the names that already match `^<code> [0-9]+$` in the Panel inventory and in the pending plan, or `1` when none matches. When the typed name is occupied, the same rule runs against the typed name as the base and the result is offered as the new suggestion - `Enter` accepts it, anything else is the operator's answer. A name the operator rewrites completely is stored exactly as typed, with any leading regional-indicator pair removed and, when no country is known yet, used as the country.

`wizard_validate_label` becomes "non-blank after trimming, no control characters, within the Panel's stored length"; the identifier regex is what currently makes `NL 1` impossible.

### Consent and country are asked once per run

The first node check asks consent and the users' country; both are held for the run in shell variables and reused by later nodes. A refusal, or `GOWAVE_REACHABILITY=never`, sends no address for any node. A non-interactive run asks nothing and probes nothing, as today.

### Existing nodes are not renamed

A registered node keeps its name. A rerun fills its `countryCode` from `state.json` or from an answer confirmed in that run, then relabels its own Hosts by the recorded UUID - the relabel already happens through `provision_hosts`, because the label format changes for every deployment. Address, port, profile and Host identity are untouched, and no `PATCH` is issued for a name. `PATCH /api/nodes` writes the node configuration, which the Panel answers by restarting Xray, so a rename of a live node is not an operation this change takes on.

## Risks / Trade-offs

- **A relabel changes what every existing client shows** → the labels change for any deployment because of the format itself; `docs/SETUP_WIZARD.md` tells the operator a client may need to reselect a proxy once, and Host identity is preserved so no entry duplicates.
- **Writing `countryCode` may restart Xray** → the write happens at registration, where the configuration is written anyway; no write is made against a node that is not being registered.
- **The default number depends on a readable inventory** → when the Panel inventory cannot be read, the number is computed from the pending plan only and the operator is told the Panel was not consulted; the name collision is still refused by registration.
- **Two representations of the country (code in the name text, `countryCode` in the record)** → if an operator rewrites the name without the code, the Panel still shows the flag from `countryCode`; `countryCode` is the authority and the test suite asserts the name is never used to derive it.
- **The reachability check adds one third-party request per node** → one consent per run names every address to be sent, and a refusal stops all of them.
- **The plan no longer shows node names** → the summary and review say names are asked per node during onboarding, so the operator is not left thinking a node was planned without a name.
- **`remove-remote-panel-path` edits the same functions** → that change lands first; this one is planned against its signatures, and a rebase conflict there is a signature conflict, not a behavioural one.

## Migration Plan

- No `state.json` migration: node entries keep their fields, and `country` already exists for All-in-One deployments.
- A saved draft from an older build is refused by the new schema version and offers a new plan; its domains can be re-entered from the refusal text.
- Rollback is a normal downgrade: labels and `countryCode` are additive data, nothing new is required to read the deployment, and an older build relabels Hosts with its own format on its next run.

## Order against in-flight changes

Eight changes are planned but unimplemented. Five of them touch the same code this change rewrites, so they land first and this one is rebased on their result; two can land in either order with a rebase duty on whichever is second; three are independent.

| Change | Coupling | Order |
|---|---|---|
| `remove-remote-panel-path` | Rewrites `wizard_read_panel_worker_name`, `_wizard_onboard_record` and the `panel_is_local` threading; rewrites the add-node refusal case and its coverage in the multi-node and panel-only suites, which are the suites this change adds cases to. | **First**, and a hard blocker. |
| `product-hardening-residual` | B07-01 fixes the duplicate-remark guard in `provision_hosts`, the function whose labels this change rewrites; B11-03 aborts onboarding when `ssh-add` fails, inside `ssh_bootstrap_onboard_one`, where this change inserts the probe and asks the name. | **First**, and a hard blocker. |
| `operator-verdict-fidelity` | B11-01 repairs the per-stage timing in `_ssh_phase`, the mechanism a new reachability phase must use. | **First**, and a hard blocker. |
| `harness-hygiene` | Its tasks cite line numbers inside `tests/test_api_client.py`, `tests/test_podman_subscriptions.py` and `tests/test_wizard.py` — the files whose label expectations this change rewrites — and it repairs the catalog divergence guard that new cases exercise. | **First**, and a hard blocker. |
| `draft-installer-identity` | Adds the planner identity to the same draft document whose schema version this change moves and whose label fields it removes; its fixtures describe today's plan shape. | **First**; no requirement text is shared, since its delta is ADDED. |
| `spec-doc-alignment` | Repairs the catalog counts and the pages that quote them; this change adds cases, which moves those counts again. | Either order; the second one updates the quoted totals. |
| `acceptance-evidence-integrity` | Sets the falsifiability rule every new acceptance assertion must satisfy; this change adds assertions. | Either order; this change follows its rule regardless of which lands first. |
| `secret-and-destructive-paths`, `release-integrity`, `transactional-install-rollback` | Different files and requirements (cleanup, release artifacts, Worker transaction recovery). | No constraint. |

No other change modifies a requirement this change modifies: the deltas touch disjoint requirement blocks, and `draft-installer-identity` adds a new requirement rather than editing "Durable secret-free deployment draft". The coupling is code and test citations, not spec text.

## Open Questions

None that change the approach. The Panel's stored length limit for a node name is checked during implementation and only bounds the validator's maximum.
