# Proposal

## Why

The Panel seeds one generic `Default` subscription template per client type, so every user receives the same routing regardless of where the deployment exits or what the operator wants to send through the tunnel. Operators who need a ready-made Russia-oriented split — local resources direct, selected resources through the node — currently edit the Panel templates by hand after every install, and there is no supported way to choose that behaviour during deployment.

The legiz-ru collection publishes curated, complete routing templates for Xray JSON, Mihomo, sing-box and Stash. This change lets the interactive installer offer those presets as an explicit, optional choice and apply the chosen one to the Panel's `Default` templates. Server-side routing is out of scope: on a single-exit node a "RU direct, everything else proxy" rule has no second outbound, so it would not change behaviour.

## What Changes

- Add an optional client-routing preset choice to the interactive wizard: leave the Panel templates unchanged (default), full tunnel (Mihomo only), or the split RU bundle (Mihomo and Stash). `/v2ray-json` and `/singbox` are rendered from the Panel's own profile blocks, so those two rows keep the Panel's templates; measured on an All-in-One host, a replaced row made both endpoints answer zero bytes.
- Apply a chosen preset by replacing the content of the subscription-template row named `Default` for `XRAY_JSON`, `MIHOMO`, `SINGBOX` and `STASH` through `PATCH /api/subscription-templates`; leave `CLASH` and every other row untouched.
- Fetch the chosen legiz-ru files from the upstream `main` branch at install time, never vendor or pin them, and record the SHA-256 of the bytes applied in `state.json` and the install evidence.
- Offer only the self-contained Xray JSON preset (`ru-bundle`, lists inlined); do not offer templates that name `geosite:` or `geoip:` because the installer supplies no geodata and the geo source is not under our control.
- Journal every template update with its previous content and restore it when the install transaction rolls back; make a repeated install with the same choice a no-op and preserve a recorded choice when a re-run does not name one.
- **BREAKING (harness):** raise the pinned sing-box client from 1.10.0 to 1.14.6 and execute `sing-box check` on the served `/singbox` representation; the old version cannot decode the legiz template's DNS server object.
- Print the preset and its per-family effect in the plan and the completion summary, including that `/v2ray-json` remains a full-config array rather than a mobile subscription link.

## Capabilities

### New Capabilities

- `subscription-routing`: optional, operator-selected client routing presets applied to the Panel's Default subscription templates for Xray JSON, Mihomo, sing-box and Stash.

### Modified Capabilities

- `podman-e2e`: the client matrix pins sing-box 1.14.6 and validates the served `/singbox` representation with that binary.

## Impact

- **Product code:** `modules/wizard.sh`, `modules/i18n.sh`, `modules/api_client.py`, a new subscription-preset module, `gowave-auto.sh`, and the install/status summary.
- **Panel API:** `GET/PATCH /api/subscription-templates`; the `Default` row of four template types; no config-profile or NGINX change.
- **State and recovery:** `state.json` gains the preset identifier and per-template SHA-256; the transaction journal gains a `template` entity with a before snapshot.
- **Acceptance:** `tests/cases/matrix.yaml`, `tools/podman_e2e/client_image.py`, `tools/podman_e2e/panel_surface.py`, `tools/podman_e2e/subscription_probe.py`, `tools/podman_e2e/aio.py`, `tests/Containerfile.client`, `tests/install_client_artifact.py`, `tests/test_podman_*.py`, `docs/PODMAN_E2E_DISCOVERY.md`.
- **External source:** `raw.githubusercontent.com/remnawave/templates/main/by-legiz/subscription-templates/` at install time; no checked-in copy and no expected digest.
- **Not changed:** server config profiles, `CLASH` templates, geo files or runetfreedom, and any non-interactive install.
