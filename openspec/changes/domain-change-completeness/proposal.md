# Proposal

## Why

The 2026-11-29 whole-tree review (B05-01) found that `gowave-auto.sh domain-change` rewrites NGINX vhosts, `.env`, the ownership record and the saved login URL, then prints `Domain change completed and verified successfully` while `state.json` keeps the old `panelDomain` and `realityDomain`, the Panel Host records and the compiled REALITY profile still name the old domains. `user links` reads the domain from `state.json`, so subscriptions keep handing out the old address, and a client that uses the new SNI reaches an inbound whose `serverNames` is still the old camouflage domain. Traffic fails silently under a green verdict.

## What Changes

- After the certificate phase succeeds, the rename updates every persisted reference: top-level state identity, node entries bound to the renamed REALITY domain, owned Panel Host records, and the compiled profile.
- Each dependent update is read back before the success message; any failure stops the command and runs the existing rollback.
- Rollback restores the identity records it changed, not only `/etc/nginx` and `/etc/letsencrypt`.
- Remote edge nodes whose domains are distinct are left untouched and named in the command output.
- A rename interrupted before completion is completed or rolled back by recovery, never left silently partial.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: a domain change must rewrite persisted identity and Panel records before it reports success.

## Impact

`gowave-auto.sh` (`cmd_domain_change`, `rollback_domain_change`, snapshot preparation), `modules/api_client.py` (Host read/write and ownership pairing), the state writer, `modules/nginx.sh` (ownership record), and focused tests. No upstream change and no new runtime dependency.
