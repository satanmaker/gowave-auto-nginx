# Proposal

## Why

Panel and Worker installations verify each managed certificate lineage in a separate non-interactive Certbot invocation. Certbot can add up to eight minutes of random delay per invocation, holding up installation without strengthening the renewal check.

## What Changes

- Remove Certbot's random delay from installation-time renewal dry runs on both roles, without skipping any owned lineage or moving verification ahead of the production NGINX reload.
- Keep checks on the Let's Encrypt staging service or the existing validated local ACME fixture, independent of production issuance settings.
- Preserve failure handling, certificate ownership, certificate issuance and scheduled renewal. No certificate consolidation, new CA integration or parallel Worker onboarding is in scope.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `traffic-routing`: require installation-time renewal checks to run without Certbot's random delay while preserving their scope, failure behavior and separation from production renewal.

## Impact

Panel TLS bootstrap and the Worker's SSH-streamed TLS bootstrap, existing Certbot invocation tests, and Podman ACME acceptance evidence. No new dependency, option or change to the host's renewal schedule.
