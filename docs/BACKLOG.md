# Backlog

Deferred work with the measurement that justifies it. Each entry says what is
slow or missing, how it was measured, and what would count as done. A change
picked up from here gets its own OpenSpec change; this file is the queue, not a
second tracker.

---

## 1. Make `node reapply` re-render the edge instead of re-provisioning the host

**Measured on 2026-11-27.** `tools/podman_e2e/multi_node.py` runs **23** steps
whose command is `node add`, `node reapply` or `gowave-auto.sh install`. In the
mandatory four-distribution matrix those 23 steps execute **92 times**, and every
`node reapply` is a full Worker provision — apt, certificates, NGINX, Xray — which
takes 10–20 minutes on its own and rather longer when four cells share the apt
mirrors and network.

Consequence: a suite of 135 cases takes 62–70 minutes for one cell and 85–105
minutes for four, and the longest single case (`MN-COMPOSED-MIXED`) spends most of
its 1800 s ceiling inside two re-applies. The `multi-node` deadline had to be
raised to 6300 s to accommodate this.

**What the spec already says.** The migration requirement describes re-apply as
rewriting the edge: stream map, vhosts and cover site return to the digests the
product rendered. It does not promise a package install, a certificate reissue or
a service reinstall on a host that already serves the same identity.

**Done when**

- a confirmed `node reapply` on a Worker that is already provisioned changes only
  the edge files it owns, reloads NGINX and leaves package versions, certificates
  and the service PID untouched, and a case asserts each of those three;
- the same re-apply finishes in a couple of minutes rather than ten, so
  `WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS` can come back down;
- a first provision (no prior install) still does the full work, and the case
  that covers it still passes.

**Why it is deferred.** It changes the product's re-apply path, which the current
acceptance matrix is the evidence for; taking it means a new change, a spec
delta, and a full four-cell re-run afterwards.

---

## 2. One install pass in `case_env_contract`

**Measured on 2026-11-27.** `case_env_contract` runs four heavy steps by itself —
the largest single contributor to the 23 counted above — because each environment
variable it checks is exercised through a separate `install` invocation.

**Done when** the variables are checked against one install pass plus targeted
reads of the artifacts that pass wrote, with the same assertions per variable, and
the case's own tests still fail if any variable stops being honoured.

---

## 3. Keep the four-distribution matrix off the pre-push path

**Measured on 2026-11-27.** Four cells buy coverage, not latency: each cell runs the
whole suite, and in the set each is 20–35 % slower than alone. A pre-push run that
waits for all four therefore costs ~100 minutes to answer a question one
distribution answers in ~65.

**Done when** the pre-push tier runs one distribution (the one the change targets),
the four-cell matrix runs on the nightly tier and on demand through
`--all-distributions`, and `gates.yaml` still publishes the same required check
names with the same aggregate semantics.

---

## 4. `wizard.sh` Worker batch: read the live security report during resume

**Measured on 2026-11-27.** Task 6.4 added the identity classifier for the Panel and
the local node; the remote Worker batch was outside that change's scope, so it
still relies on its own TLS and SSH readback without comparing the recorded
security identity first.

**Done when** a Worker whose recorded security report belongs to another machine is
classified and stopped before the batch reads it as evidence, and the case that
covers a resumed Worker still passes.

---

## 5. Serve the pinned NGINX repository from the test bed

**Measured on 2026-11-28.** The four-cell multi-node matrix fetches
`https://nginx.org/packages/…` from the runner's own network on every install and
every re-apply. In `matrix-09d56bf449ed4f67ac998142bcb6b17c` one cell lost that
connection during the retry inside `MN-COMPOSED-MIXED`
(`E: Failed to fetch …/dists/trixie/InRelease  Unable to connect to nginx.org:https`)
and the case failed for the runner's network, not for the product. The bounded apt
retry added in the same change absorbs a single drop; it cannot absorb a real
outage, and the suite then reports a product failure it did not observe.

**Done when** the acceptance bed answers for `nginx.org` itself — a fixture that
serves the pinned `.deb` and its signed `InRelease` over the pinned fingerprint, the
way the ACME and DNS fixtures already answer for their services — and the matrix
passes with the runner's outbound access to the vendor blocked. The product keeps
verifying the vendor signature; only the transport the suite depends on changes.

**Why it is deferred.** It is test-bed infrastructure, not product behaviour, and it
needs its own change: a fixture container, a certificate the `signed-by` fingerprint
accepts, and a case proving the fixture is what the install actually read.


---

## 6. Measure the endpoint-propagation window `AIO-IDEMPOTENT` probes through

**Measured on 2026-11-28.** In GitHub Actions run `46114497205` the All-in-One
cell on debian-13 failed `AIO-IDEMPOTENT` with `the xray transfer through tcp
returned HTTP 503 without an endpoint report` — the Panel answering before the
reinstalled node had registered an endpoint. The same case passed on the same
distribution twice the same day (local `podman-aio-20261128T054644-8c6d8beb`
and GitHub run `46111515705`), so the failure is a window, not a configuration.

**Closed 2026-11-28:** the case now calls `wait_tunnel_ready` before its traffic
probe, so the window is waited out instead of read as a verdict. Kept as the
record of the measurement. **Done when** the case waits for the endpoint the way every other data-plane case
already does (`wait_tunnel_ready`), and a run that hits the window reports the
wait it performed instead of reading a 503 as a product verdict — or the case
proves that the Panel publishes the endpoint before the install returns, and the
window is closed in the product instead.

---

## 7. Panel systemd hardening at installation (GitHub issue #7, item 1)

**Measured on 2026-12-02.** `configure_panel_systemd` (`modules/panel.sh:453-485`)
writes a base unit with no sandbox directive at all; `ProtectSystem`,
`PrivateTmp`, `NoNewPrivileges` and `CapabilityBoundingSet` do not appear anywhere
in the product code. The upstream `90-unprivileged.conf` is installed only by
`gowave-server service install`, which this project deliberately does not run, so
a fresh install serves the Panel unsandboxed and the first in-panel update turns
the drop-in on. `AIO-04` (`tools/podman_e2e/aio.py:2425`) asserts the drop-in is
absent and `tests/test_podman_aio.py:562` pins that refusal, so the current
contract is the opposite of the one this entry wants.

**What the sandbox does and does not buy.** The Panel already runs as the
dedicated `gowave` user in a `1770 root:gowave` directory
(`modules/panel.sh:592-598`). The upstream set adds post-exploitation limits
(`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectKernel*`, `RestrictSUIDSGID`,
W^X). It does not close the dominant path — `ReadWritePaths=$install_dir` keeps
the SQLite database writable and `127.0.0.1:3002` reachable — so a Panel RCE can
still push a config to the local Node.

**Probed on 2026-12-02** in `gowave-testbed:ubuntu-24.04` with the released
`gowave v1.4.0` binary, same directory, one variable: without the policy the
database is created `-rw-r--r--` (0644) and `systemd-analyze security` scores 9.2
UNSAFE; with upstream's set the database is `-rw-------` (0600) and the score is
4.9 OK. `/run/gowave` stays writable under `ProtectSystem=strict`, while `/etc`,
`/usr/local/bin` and `/var/lib` become read-only, and the Panel's own
`UpdateHelperInstalled()` — a `stat` of `/etc/systemd/system/gowave-update.path` —
still reports the helper as installed. `MemoryDenyWriteExecute` is safe because
the release binary is statically linked (`CGO_ENABLED=0`).

**Now planned** as `openspec/changes/panel-service-hardening`: upstream's exact
directives go into the base unit this project authors, so every "no drop-in"
statement stays true and a future upstream tightening still wins; `UMask=0077` is
accepted rather than fought; and the backup manifest measures the mode instead of
asserting `0640`. The security-report control was rejected — `CONTROLS` is a
closed set, so a fifth entry costs a schema change and six test sites for a score
`systemd-analyze security` already prints; the acceptance case reads
`systemctl show` directly instead.

---

## 8. Decide whether an SNI/Host mismatch guard is needed (GitHub issue #7, item 3)

**Measured on 2026-12-02.** No `421`/`Misdirected` handling exists anywhere in the
tree. The stream map (`modules/nginx.sh:299-305`) sends the Panel name to
`127.0.0.1:7443`, REALITY to `8443`, Vision to `8444`, cover aliases to `9443` and
every unknown name to `9443`. The Panel vhost is the only server block on `7443`
and the `9443` vhost serves a static cover site, so a client cannot present a
cover SNI and reach the Panel through the decoy. What remains unmeasured is
whether the Panel itself trusts the HTTP `Host` header (absolute links, base
path, CORS).

**Done when** a probe varies SNI and HTTP authority independently over real TLS
for the Panel, cover, Vision and Worker endpoints on HTTP/1.1 and HTTP/2, and the
result is either a reproduced mismatch effect closed by an explicit per-vhost
allowlist, or a test that pins the mismatch as a non-issue. ACME HTTP-01,
subscription aliases and the transport endpoints must keep working either way.

**Why it is deferred.** The benefit is unproven and the failure mode is the
traffic plane: a blanket `421` would break an alias or a client before it broke
an attacker. The cheap step is the probe, not the guard.

---

## 9. Optional subscription portal (GitHub issue #7, item 4)

**Measured on 2026-12-02.** No portal code exists. The prerequisites are half
built: `modules/api_client.py:1035-1056` already issues a scoped token with
exactly the upstream subpage scopes (`subscription-page-configs:list/get`,
`subscriptions:subpage-config`, `system:metadata`, `users:by-username`) and stores
it in `/root/gowave-credentials.txt`, and `SUB_PUBLIC_DOMAIN` is
`<panel>/api/sub` (`modules/panel.sh:421`). The upstream extended installer runs
`remnawave/subscription-page:8.0.1@sha256:ba8445…` under Docker Compose, bound to
`127.0.0.1:3010`.

**Done when** a spike has answered whether that image's data endpoints exist on a
supported GoWave Panel. If they do, an opt-in change ships it with a dedicated
subdomain preflight, a loopback-only backend, a pinned digest, token rotation and
revocation, a full lifecycle, and no container runtime on the default path. If
they do not, the entry becomes a documented manual recipe and no code.

**Why it is deferred.** It adds an internet-facing component holding a long-lived
Panel token, a second runtime and an external image whose API contract is
unverified — a net increase in attack surface for a presentation feature, and the
largest maintenance cost of the four issue-7 items.

---

## 10. Give the live runner a phase that performs the `Panel API Cluster Structure Audit`

**Measured on 2026-12-02.** `tools/live_vps` snapshots nodes, config profiles,
Internal Squads and Host records only inside `NEG-14`, where it reads them to
prove a duplicate claim mutated nothing. No phase of the live run performs that
requirement of `openspec/specs/live-vps-e2e/spec.md`: it compares node count,
inbound count, config-profile correctness, Internal Squad membership by set
equality and every Host record field, on a clean pair, against the real Panel. The
container contour proves all three scenarios (`CLUS-01`, `CLUS-02`, `CLUS-03`),
which is why the requirement is `container` rather than `partial` in
`tests/cases/PARITY.md`, and why nothing goes red today.

**What the spec already says.** The requirement is the live capability's own, and
the archived `2026-11-12-live-vps-e2e-testing` task 6.2 recorded the live runner
as verifying "exact 4/5 inbounds and hosts per node and matching UUID
associations" — a claim the code has never carried.

**Done when** a `verify` phase reads `GET /api/nodes`, `GET /api/config-profiles`,
`GET /api/internal-squads` and `GET /api/hosts` on a freshly installed pair,
compares them with the configuration the run was given, and reports a failure that
names the object and the field, with `CLUS-01`..`CLUS-03` reclassified `partial`
in `tests/cases/PARITY.md` once the live half exists.

**Why it is deferred.** The audit needs a live pair whose Vision combination the
run controls, which is the wizard's decision rather than the runner's, and the
container contour already answers the same three questions on a pair it builds
itself.
