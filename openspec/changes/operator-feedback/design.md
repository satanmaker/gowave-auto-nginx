# Design

## Context

See [proposal.md](proposal.md). The current README already explains independent Worker key verification, but the shared bootstrap prompt does not. The preflight spec already defines consent, served-port checks and distinct network outcomes. The current NGINX forwards the dashboard and API without rewriting their paths; the upstream GoWave v1.3.2 release supports `PANEL_BASE_PATH` for the SPA only.

## Goals / Non-Goals

Keep administration browser-only from any device, keep API and subscription consumers compatible, and avoid changes to upstream binaries. A dashboard prefix reduces discovery by casual scans; it is not an authentication boundary or a mechanism to hide the API.

## Decisions

1. **Bilingual operator guidance.** Put the as-is, educational-use and applicable-law/provider-terms notice near Quick start in both READMEs with a `LICENSE` link. Link reachability instructions from the same area: before deployment check DNS and a port already listening from a representative user network; afterwards check TLS and a real client session. Do not equate a working website with usable client traffic. Avoid adding a mandatory connectivity step.
2. **Trust guidance at the SSH prompt.** Use the shared onboarding/retry prompt and the existing RU/EN message catalog. Name the Worker and show the network observation, the command to run on the Worker via the provider console or trusted SSH, and the comparison, input and cancellation instructions. Keep matching, trusted noninteractive fingerprints and temporary authorization ordering unchanged.
3. **Native dashboard mount.** Use `PANEL_BASE_PATH`, verified in [upstream v1.3.2](https://github.com/aaaSaZaN/gowave/blob/v1.3.2/.env.sample#L20-L29), not an NGINX rewrite, SSH forwarding or SSO. Generate one segment with a cryptographic random source and persist it in the protected Panel `.env` before enabling the public route. Use a supported release; verify channel artifacts before applying to a new installation or changing the version of a prefixed Panel. Do not silently expose the default path if a candidate does not support the mount. Leave a legacy deployment with no configured prefix unchanged. Keep `PANEL_URL` as the API origin and derive `PANEL_LOGIN_URL` from the active domain and stored prefix for both credential writers. Do not write that link to shared logs or public artifacts.
4. **Separate opt-in country diagnostics.** Use a replaceable measurement provider only after explicit disclosure and consent, or report unavailable without making a request if no provider is enabled. Offer `RU`, `CN`, `IR` and a validated ISO country code. Request DNS for the FQDN and bounded TCP checks for the operator's own declared IP/FQDN and already served ports; no sweep, arbitrary port list, credential submission or administrator URL. Preserve distinct results for probe failure, absent coverage and service unavailable. Report available vantage and network context and enable cancellation or continuing without a diagnostic.

## Risks / Trade-offs

- A reachable vantage point does not represent an entire country. Show measured endpoints and probe context; do not enable a provider merely because its API is reachable.
- Legacy credentials and old backups may have no login URL field. Do not infer that those installations should gain a prefix. Verify with the real browser and existing API and subscription consumers on prefixed installs.
- The prefix may be shared between administrators or exposed by browser history. Keep existing application authentication and do not present obscurity as an access control.

## Migration Plan

Deliver documentation and prompt first, dashboard mount second, and optional country diagnostics last. Keep the first two phases independent of provider coverage. Preserve the stored prefix on repeat installation, update, channel switch and rollback; carry it through backup/restore. During domain changes recompute only the hostname component of the login URL and restore both fields if the operation rolls back. Leave existing public URLs untouched unless the operator separately requests a migration.
