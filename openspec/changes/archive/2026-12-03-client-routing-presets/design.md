# Design

## Context

The Panel ships one seeded row named `Default` per subscription type, and a subscription request falls back to `("Default", type)` when no external squad overrides the template (`sources/gowave/backend-go/internal/subscription/data.go`). The installer does not manage these rows today: it provisions the config profile, squads, hosts and the default user, then prints the subscription links. The server config profile carries only a fixed routing block (`BLOCK` private and bittorrent) and two outbounds, so server-side geo routing on a single-exit node has no second outbound and would not change behaviour.

The legiz-ru templates are complete client configurations, not fragments. They are published under `remnawave/templates` branch `main` and have no declared license, so they must be fetched at install time rather than vendored. Xray has no `rule-provider` mechanism: a `geosite:`/`geoip:` rule needs local geodata files that the installer cannot place on a client, while Mihomo, sing-box and Stash carry URLs that their clients download at runtime.

## Goals / Non-Goals

**Goals:**

- Offer the operator a small, explained set of ready-made client routing policies during the interactive install.
- Apply the chosen policy to the Panel's `Default` rows for the four covered families without changing server routing.
- Make the choice opt-in, idempotent, journaled and reported, and leave every non-interactive install untouched.
- Raise the acceptance client matrix to a real sing-box 1.14.6 binary so the sing-box preset is proven by the engine that consumes it.

**Non-Goals:**

- Server-side routing presets, relay chains, or a second outbound.
- A per-user or per-squad routing override; the change covers the Panel-wide `Default` rows only.
- Supplying `geoip.dat`/`geosite.dat`, downloading runetfreedom, or offering Xray templates that reference them.
- A post-install `routing reset` command; reverting to the stock template stays a Panel-side edit.
- Running a sing-box data-plane payload through every inbound tuple; the change validates the served `/singbox` representation with `sing-box check`.

## Decisions

### 1. Apply a preset by replacing the `Default` row, not by creating a new template

`GET /api/subscription-templates` returns `{response: {total, templates}}`; each entry carries `uuid`, `name`, `templateType`, `templateJson` and base64 `encodedTemplateYaml`. A subscription without an external-squad override reads the row named `Default` for its type, so a new row with another name would never be selected. `PATCH /api/subscription-templates` accepts `uuid`, optional `name`, `templateJson` and `encodedTemplateYaml`, and updates only the addressed row.

The preset step therefore reads the four `Default` rows, records their current content, and PATCHes each covered row in place. `CLASH` is not touched because legiz publishes no Clash preset. The compiled-in seed is not modified: a future `SeedDefaults` call only runs when a type has no row at all.

*Alternative considered:* create a named preset and point an external squad at it. Rejected: the installer owns internal squads, which have no template override, and switching users to external squads is a different change.

### 2. Fetch from upstream `main`, record the applied hash, never pin

The four source files are:

```
raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/xray-json-ru-bundle.json
raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/mihomo-ru-bundle.yaml
raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/singbox-ru-bundle.json
raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/stash-ru-bundle.yaml
```

The full-tunnel choice adds `mihomo-simple-without-ru.yaml`. Measured on an All-in-One host, only the YAML rows render a replaced template: `/v2ray-json` and `/singbox` answered zero bytes, so the split choice covers `MIHOMO` and `STASH` and the strict-ads choice is gone — the upstream publishes no strict variant for either of them. The installer fetches at install time, computes SHA-256 over the exact bytes it applies, and writes the source URL and digest to `state.json` and the install evidence. There is no expected digest, so `fetch_verified_artifact` in `modules/artifact.sh` is not the right primitive: its contract treats a digest mismatch as terminal. A separate fetch path records the hash instead of comparing it.

*Alternatives considered:* vendor the files (the upstream declares no license); pin a commit (the operator rejected it because the rules grow daily). Both are recorded in the proposal's why.

### 3. Offer only the self-contained Xray preset

The Xray choices are limited to `xray-json-ru-bundle.json`, whose 2 121 domains are inlined. `xray-json-simple-without-ru.json` and `xray-json-ru-bundle-category-ads-all.json` reference `geosite:`/`geoip:` and fail with `failed to open geosite.dat` when only the binary is present. Since the operator rejected runetfreedom and the installer has no other geodata source, those templates are not offered. The Xray JSON representation remains an array of complete per-profile configs: five profiles of roughly 115 KB each produce a ~600 KB body that a full-config importer consumes, not a mobile subscription link.

*Consequence:* the full-tunnel and strict-ads choices cannot change the Xray family. They change Mihomo only, or Mihomo/sing-box/Stash, respectively, and the plan and summary say so.

### 4. Variant matrix

| Choice | Xray JSON | Mihomo | sing-box | Stash |
|---|---|---|---|---|
| Leave unchanged | default | default | default | default |
| Full tunnel | unchanged | `mihomo-simple-without-ru.yaml` | unchanged | unchanged |
| Split RU bundle | `xray-json-ru-bundle.json` | `mihomo-ru-bundle.yaml` | `singbox-ru-bundle.json` | `stash-ru-bundle.yaml` |
| Split + strict ads | `xray-json-ru-bundle.json` | `mihomo-ru-bundle.yaml` | `singbox-ru-bundle-oisd-big.json` | `stash-ru-bundle.yaml` |

The matrix is the only combination legiz actually publishes. The wizard names the per-family effect instead of promising a policy the family cannot receive.

### 5. Validate the family contract before the first PATCH

The VPS has no client engines, so the preset step validates structure and the injection contract, not the full engine:

- Xray JSON: parses as an object, has an `outbounds` array, references `proxy`, and contains no `geosite:`/`geoip:` rule.
- Mihomo and Stash: parses as YAML, has a `proxies:` key (the injection anchor) and a `proxy-groups` list.
- sing-box JSON: parses as an object, has `outbounds`, `route` and a selector/urltest outbound the renderer fills.

A body that fails its contract aborts the whole preset step before any PATCH, so the four families never end up half-applied. The real `xray run -test`, `mihomo -t` and `sing-box check` runs belong to the Podman acceptance, where the pinned engines exist.

### 6. Journal template updates as a first-class transaction entity

`modules/api_client.py` journals `profile`, `node`, `squad`, `host`, `user` and `token`; rollback dispatches on the entity type. The preset step adds a `template` entity whose `before` snapshot carries the `uuid`, `name`, `templateType` and the current `templateJson` or decoded YAML. Rollback PATCHes the snapshot back. This keeps the existing install transaction safe when a later step fails, instead of leaving the Panel on a preset whose install never completed.

*Alternative considered:* rely on the Panel's own template history. Rejected: the Panel keeps no usable per-row undo that the installer can invoke, and the install journal already owns the rollback contract.

### 7. Consent, idempotency and state

The wizard adds one numbered question after the deployment variant and before the plan review. The default is to leave the templates unchanged. A positional install never asks. The choice is stored as `routingPreset` in `state.json`, together with a `routingTemplates` map of `{type: {url, sha256}}`.

On a re-run:

- the same recorded choice and identical content produce no PATCH and no new digest;
- a different explicit choice applies the new preset and updates the state;
- no explicit choice preserves the recorded preset instead of silently resetting it;
- `none` on the first install applies nothing and records no preset.

The plan and the completion summary name the preset, the families that change, the families that stay on the Panel default, and the Xray JSON import caveat.

### 8. Raise sing-box to 1.14.6 as a real pinned client

The legiz sing-box template uses the newer DNS server object and route actions; `sing-box check` on 1.10.0 dies with `dns.servers[0].type: unknown field "type"`, while 1.14.6 accepts both templates. The harness currently only sends a `sing-box/1.10.0` User-Agent and parses the JSON, so the version is a label rather than a consumer.

The change pins `sing-box 1.14.6` in `tests/cases/matrix.yaml`, adds the `tar.gz` archive kind to `tools/podman_e2e/client_image.py` and `tests/install_client_artifact.py`, builds it into `tests/Containerfile.client`, and runs `sing-box check` on the served `/singbox` body in `tools/podman_e2e/subscription_probe.py`. The data-plane matrix stays Xray + Mihomo: a routing preset is proven by the config the engine accepts, and adding a third data-plane engine to every tuple would enlarge the case counts without adding evidence about the preset.

*Alternative considered:* bump only the User-Agent string and the documentation. Rejected: the change would then claim a client consumed a template that no client ran.

## Risks / Trade-offs

- **Upstream `main` drifts or breaks the contract** → the preset step validates anchors and aborts before any PATCH; the recorded SHA names the exact bytes that were accepted, and a future install fails closed until the validation is updated.
- **The Xray JSON body is ~600 KB** → it stays a full-config import for desktop Xray/NekoBox/Happ; the summary and docs say it is not a v2rayNG subscription, and mobile users are pointed at the base64 or Mihomo/sing-box endpoints.
- **sing-box 1.14.6 enlarges the harness work** → the pin, tar.gz support, image build and representation check are one task group; the data-plane counts stay unchanged.
- **`Default` is shared by every user of the Panel** → the choice is the operator's, named in the plan and summary; per-user overrides are out of scope.
- **The install needs GitHub access at install time** → the installer already fetches Panel, Node and core releases from GitHub; a failed preset fetch fails closed and changes no template.
- **The same policy name means different content per family** → the Xray preset is self-contained while Mihomo/sing-box/Stash download rule sets at runtime; the design and summary state that difference instead of implying byte-identical lists.

## Migration Plan

1. Land the sing-box 1.14.6 pin and the `sing-box check` representation test first, so the sing-box family has a real consumer before a preset can target it.
2. Add the preset fetch/validate/apply module and the `template` journal entity; no database migration is needed because the change updates existing rows.
3. Add the wizard question, i18n keys, state fields, plan and summary lines.
4. New installs choose a preset explicitly; positional installs behave exactly as before.
5. An existing install re-runs the installer with an explicit choice to adopt a preset. A failed install rolls the rows back; a post-install revert is a Panel-side template edit, not an installer command.

## Open Questions

None. The variant matrix, the Xray-only self-contained rule, the no-pin source policy and the sing-box data-plane boundary are recorded decisions, not deferred questions.
