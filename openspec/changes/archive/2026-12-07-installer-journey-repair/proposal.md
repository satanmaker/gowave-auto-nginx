# Proposal

## Why

A clean Debian 13 run of v0.2.0 lost DNS while installing dependencies, then exposed an ACME contact error only as a generic rollback. The live add-node menu also accepted a hostname and a display name with a space that its own registration command rejected after granting temporary SSH access.

## What Changes

- Require one reviewed cover apex in the new-Panel wizard. Preselect a conflict-free `www` alias only when DNS verifies the same host, and redirect it to the apex; no second mandatory question or change to existing ownership.
- Preserve working DNS across resolver package installation; report resolver failures separately from wrong records and preserve plan answers.
- Return an ACME contact rejection to the contact field with a specific explanation instead of changing deployment domains or retrying unchanged input.
- Use one remote-node card and onboarding sequence for initial deployment and adding to an existing Panel. Verify authenticated Panel readiness before touching a Worker; align address and display-name contracts with registration.
- Print the verified-by-operator SSH fingerprint on its own copyable line. Keep host trust and temporary access cleanup intact.
- Introduce the mode as VLESS + XTLS Vision, then use XTLS consistently in operator-facing text without renaming machine identifiers. Keep the current XTLS selection on retry; disable it only by explicit choice. Preserve routing and shared-domain answers and reuse certificate consent only when its scope remains unchanged.
- Keep three routing choices. Extend RU split to Xray JSON, Mihomo, sing-box and Stash, gated on valid Panel output and real-client routing evidence for each family.

- Require both real interactive journeys as release gates: fresh Panel with local and remote nodes, and standalone add-node with an SSH hostname and a display name containing a space. Verify registration and temporary SSH cleanup independently.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `vps-security`: preserve DNS through the resolver package transition on both roles.
- `install-preflight`: distinguish resolver and ACME contact failures from domain failures.
- `interactive-deployment`: require authenticated Panel readiness, trusted copyable fingerprints and retry-safe answers.
- `setup-wizard`: use shared fields and validation for remote nodes and explicit, consistently named XTLS editing.
- `subscription-routing`: deliver and verify RU split for all four client families without changing ordinary share links.

## Impact

Installer and Worker prerequisite flow, Bash wizard and CLI validation, translations, documentation and regression coverage. No new transport, server routing, authentication bypass or upstream API change. No test host addresses, credentials or public contact values belong in these artifacts.
