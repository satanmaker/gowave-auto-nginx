# Proposal

## Why

A real client transferred traffic through a Panel-served Hysteria2 subscription on the local node before and after the operator's update. Make this transport part of normal provisioning rather than requiring operators to edit profiles and firewall rules by hand.

## What Changes

- Provision one native Hysteria2 inbound and associated Host by default on new local and Worker nodes, independently of optional Vision.
- Reuse the node's existing primary hostname and valid certificate lineage on public UDP/443; keep TCP routing and Node API isolation unchanged. Panel-only hosts do not open UDP/443 for this feature.
- Publish Hysteria2 to eligible users in supported subscription formats and prove actual client transfer. Upgrading binaries alone does not enable it on an existing node.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `protocol-profiles`: add default Hysteria2 and remove its explicit exclusion.
- `traffic-routing`: specify the UDP listener, TLS identity and renewal.
- `vps-security`: restrict the new firewall allowance to traffic-bearing roles.
- `subscription-labels`: include HYSTERIA2 in the existing label policy.
- `setup-wizard`: describe the five default transports without requiring Vision.
- `panel-node-integration`: update the expected managed inbound inventory.
- `podman-e2e`: cover default UDP traffic, isolation and failure compensation.
- `live-vps-e2e`: align subscription and topology inventory expectations.
- `backup-recovery`: restore the saved Hysteria2 state without making older Format v1 archives invalid.
- `lifecycle-management`: include the managed local UDP listener in `health` without changing binary-only update behavior.

## Impact

Installer and Worker payload, GoWave profiles, Host and squad associations, firewall policy, renewal, operator docs and acceptance inventory. No new daemon, domain, DNS provider, upstream modifications or live server changes in this proposal.
