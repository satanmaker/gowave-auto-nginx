# Proposal

## Why

Operators need clearer instructions for checking client reachability and trusting a Worker SSH key. They also need an unguessable-by-default dashboard path that remains convenient for multiple administrators, and a clear explanation of the project's warranty and legal limits.

## What Changes

- Add bilingual README guidance for checking VPS reachability from the intended client network, and an as-is and lawful-use notice that does not amend the GPL.
- Explain the independent fingerprint check in both languages at the point the wizard asks for input. Preserve the existing trust checks.
- Give new managed Panels a persistent random dashboard path using GoWave's native setting. Keep existing deployments and public API and subscription URLs unchanged.
- Deliver optional country-based DNS and TCP reachability diagnostics as a separate phase. Reuse the existing preflight consent and non-blocking behavior; report individual vantage points, not country-wide availability.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `interactive-deployment`: Explain where the independently verified Worker fingerprint comes from.
- `traffic-routing`: Serve the dashboard of new deployments under a persistent native prefix and publish its login URL separately from the API origin.
- `install-preflight`: Define country selection and evidence for checking a target IP and FQDN.

## Impact

Both READMEs, the SSH bootstrap prompt, Panel provisioning and lifecycle, credential writers, and focused tests. No upstream patches, mandatory external provider, SSH tunnel, SSO, license change, or automatic migration of existing Panels.
