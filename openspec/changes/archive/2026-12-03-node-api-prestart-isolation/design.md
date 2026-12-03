# Design

## Context

The install order today (`gowave-auto.sh`):

```
:451  preflight
:466  prerequisites              (installs the ufw package, does not enable it)
:470  host security              (discovers SSH ports, fail2ban, DoT)
:483  firewall_prepare_install   (derives the role policy, runs the conflict preflight)
:484  firewall_begin_transaction (captures the before-image; no rule is written yet)
:487  ACME
:611  nginx
:639  panel                      (starts gowave.service on 127.0.0.1:3000)
:671  install_local_node         (upstream installer starts gowave-node on *:3002)
:702  configure_ufw              (first `ufw --force enable`; the role policy is applied here)
```

`configure_ufw` (`modules/security.sh:136-199`) is one policy document used twice:
it re-derives the policy only when the role or port differs, applies it verbatim,
enables UFW and verifies the running ruleset. `firewall_begin_transaction` is
already idempotent per run, so a second call does not capture a second baseline.

The role policy for All-in-One already denies the Node port to every source and
allows SSH and 80/443 (`firewall_policy_json`, `modules/firewall.sh:10-20`;
`vps-security` — "Atomic UFW activation"). The Worker calls the same function
before its installer. Only the All-in-One calls the installer first.

Three existing artifacts read the *final* state and must keep their meaning:
`AIO-04` (`tools/podman_e2e/aio.py:2370-2429`), `FW-05`
(`tools/podman_e2e/ingress_matrix.py:611-631`) and the `vps-security` scenarios
for persistence across reboot.

## Goals / Non-Goals

**Goals:**

- No `gowave-node` listener exists on a non-loopback address before the role
  policy that restricts it is in force and verified.
- A host that cannot establish or verify the policy stops before the installer
  runs, leaving no listener behind.
- The Worker ordering stays what it is; the change makes both roles obey one rule
  and pins it at the call site.
- The acceptance suite can observe the window itself, not only its absence at the
  end.

**Non-Goals:**

- The Panel systemd sandbox and the SNI/Host guard (separate items of the same
  issue).
- Changing what address `gowave-node` binds. The node's wildcard bind is upstream
  behaviour and the Worker needs it.
- A second firewall mechanism.
- Changing the role policy's contents, its preflight or its before-image.

## Decisions

### D0. Reuse the UFW role policy; do not add a second firewall

Upstream's extended installer applies an `inet gowave_node_local` nftables table
with a drop rule and re-applies it from `ExecStartPre`. It is a good pattern and
the wrong mechanism here: it would be a second source of truth for the same
decision, with its own lifecycle, cleanup, inventory and rollback, and it would
have to be reconciled with UFW's own tables on a host where UFW is active.

Alternatives rejected:

- **Bind the node to loopback.** Removes the window by construction, but the
  Worker's Master must reach the port remotely, and the product would then carry
  two bind modes. Upstream's node exposes one address; the isolation belongs to
  the firewall.
- **Move only the existing `ufw deny` earlier.** It is inert while UFW is off, so
  it changes nothing on a fresh host.

### D1. Activate the full role policy before the first listener, not just the Node deny

`ufw --force enable` with only a deny for 3002 would cut SSH. The policy already
carries the discovered SSH ports, 80 and 443, so the safe point is right after
`firewall_begin_transaction` (`gowave-auto.sh:484`) — before ACME, NGINX, the
Panel and the Node. ACME then runs behind an active firewall whose policy allows
port 80, which is what the persistence scenario already promises for the
installed host.

### D2. Step 9 becomes a read-back, not the first activation

`configure_ufw` keeps its single implementation. The early call applies and
enables; the call at `:702` re-applies (idempotent `ufw` commands) and verifies,
so a rule removed between the two points is still caught. `firewall_verify`
already answers from the running ruleset, not from the files.

### D3. `install_local_node` refuses when the policy is not in force

Before invoking the installer, the function asserts that UFW is active and that
the port's effective rule is the one the role requires. A host whose policy is
missing stops with no installer invocation. The existing `ufw deny` block
(`modules/node.sh:374-395`) becomes that verification; a second `deny` would
paper over a missing enable and is not kept.

### D4. The acceptance case stalls the real installer instead of instrumenting it

The harness writes `ExecStartPost=/bin/sleep <n>` into a drop-in on
`gowave-node.service` before the install. The service's process is already
listening while `ExecStartPost` runs, and the upstream installer has not returned
— exactly the window. A second container probes the Node port from a foreign
source during the sleep and reads the kernel policy from its own tables. No PATH
shim, no product test hook and no bypass of the installer digest: the case drives
the product's own order.

### D5. Baseline and rollback are unchanged

The before-image is still captured once, before the first mutation, and
`firewall_restore_once` still restores it once. Moving the activation earlier
moves it *after* the baseline, never before, so a failed install still returns the
host to its pre-install firewall.

## Risks / Trade-offs

- **ACME behind an active firewall** → the role policy allows 80/443 and the
  four-distribution cell proves the issuance path; the renewal dry run runs after
  activation too.
- **A rule removed between activation and step 9** → step 9 verifies the running
  ruleset instead of trusting the earlier call.
- **Loopback access to the node** → UFW's `ufw-before-input -i lo -j ACCEPT`
  precedes user rules, and live runs already show the Panel reaching
  `127.0.0.1:3002` with UFW active. The new case asserts the loopback health check
  after the reorder rather than assuming it.
- **A pre-existing conflicting rule** → the conflict preflight still refuses
  before the first mutation, so the reorder does not create a new refusal path.
- **UFW absent** → `install_prerequisites` installs it; the new assertion fails
  closed if it is missing instead of skipping the isolation.
- **A rerun on a serving node** → `local_node_is_serving` returns early and the
  installer does not run; the policy is still verified first, so a drifted
  firewall is repaired before the check rather than after it.

## Migration Plan

No data migration. Install, upgrade and rerun all pass through the same order;
`uninstall` already removes managed rules through the role policy. A failed run
restores the before-image as today.
