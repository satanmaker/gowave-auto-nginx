# Proposal

## Why

Operators need clearer instructions for checking client reachability and trusting a Worker SSH key. They also need an unguessable-by-default dashboard path that remains convenient for multiple administrators, and a clear explanation of the project's warranty and legal limits.

## What Changes

- Add bilingual README guidance for checking VPS reachability from the intended client network, and an as-is and lawful-use notice that does not amend the GPL.
- Explain the independent fingerprint check in both languages at the point the wizard asks for input, for onboarding and for a retry. Preserve the existing trust checks.
- Give new managed Panels a persistent random dashboard path using GoWave's native `PANEL_BASE_PATH`. Keep existing deployments and public API and subscription URLs unchanged, and make the completion output name the real login URL.
- Deliver optional country-based DNS, ICMP and HTTPS reachability diagnostics as a separate phase. Reuse the existing preflight consent, country helpers and non-blocking behavior; probe with ICMP before installation and with HTTPS on 443 once that listener serves, never with a raw TCP connect to an arbitrary port; report individual vantage points, not country-wide availability.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `setup-wizard`: Explain where the independently verified Worker fingerprint comes from during onboarding.
- `interactive-deployment`: Require the same explanation when a retry establishes access.
- `traffic-routing`: Serve the dashboard of new deployments under a persistent native prefix and publish its login URL separately from the API origin.
- `install-preflight`: Define country selection and separate IP and FQDN evidence for checking a target.

## Impact

Both READMEs, the shared Worker SSH prompt and language catalog, Panel provisioning and lifecycle, both credential writers, the completion banner, the pre-update snapshot, the acceptance redaction registry, and focused tests. No upstream patches, mandatory external provider, SSH tunnel, SSO, license change, or automatic migration of existing Panels.
