# Proposal

## Why

On an All-in-One host the local Node is started by the upstream installer before
this project's ingress policy exists, so the Node API is reachable from every
source for the whole installation:

- `install_local_node` runs the upstream installer (`modules/node.sh:332-346`),
  which starts `gowave-node`; the node binds the wildcard address — measured
  `LISTEN 0 4096 *:3002 *:*` in
  `artifacts/live-vps/run-20261120-101135-8f3261/result.json:55`.
- The `ufw deny <port>` that follows (`modules/node.sh:380`) is inert: UFW is
  still inactive, and `ufw --force enable` first runs inside `configure_ufw`
  (`modules/security.sh:192`) from step 9 (`gowave-auto.sh:702`), after the
  Panel, NGINX and the local Node have already been installed.
- The Worker path already does the opposite: `configure_firewall`
  (`gowave-node-auto.sh:6104`) applies and enables the role policy before
  `run_upstream_node_installer` (`:6107`). The two roles therefore disagree, and
  the product's claim that the local node port is externally inaccessible holds
  only for the final state — not at any point during the run.

The Node API is mTLS-protected, so this is not an authentication bypass. It is
the isolation the product already promises for the installed host: a fresh host
advertises the Node port and its role for the length of the install, a run that
dies mid-install leaves that state behind, and any future endpoint added without
mTLS would be exposed by the same ordering.

## What Changes

- The role ingress policy is applied and enabled before any step that can start
  `gowave-node`, on All-in-One and Worker alike.
- `install_local_node` verifies that the policy is in force and refuses before
  running the installer when it is not; its own `ufw deny` becomes a read-back of
  the already-applied rule rather than the first isolation.
- Step 9 keeps a read-back so later drift is still caught, but it is no longer
  the first activation of the firewall.
- Panel-only continues to start no Node and to create no Node rule, now pinned by
  a test rather than by reading the branch.
- A new acceptance case stalls the upstream installer after the service starts and
  probes the Node port from a second source while the install is still running.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `panel-node-integration`: adds the fail-closed pre-start isolation contract for
  the Node API port. The existing final-state scenario keeps its meaning and its
  heading.

## Impact

`gowave-auto.sh` (install order), `modules/node.sh` (assert instead of isolate),
`modules/security.sh` and `modules/firewall.sh` (one activation, idempotent
re-apply, unchanged baseline and rollback), `tools/podman_e2e/aio.py`,
`tools/podman_e2e/ingress_matrix.py`, the five case artifacts under
`tests/cases/`, and focused unit tests. **Open decision:** reuse the existing UFW
role policy (chosen) instead of upstream's dedicated nftables pre-start table —
see `design.md`.
