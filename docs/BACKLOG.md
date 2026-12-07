# Backlog

Re-ranked on 2026-12-03 against `95cf181` after four independent source reviews. This is the queue for new OpenSpec changes, not a second task tracker. Numbers identify the original entries; suffixes identify work split out of an otherwise closed proposal. Source observations below are not new acceptance runs or timing measurements. Line anchors below were taken at that baseline and GitHub resolves them against the current HEAD, so a drifted line means "start at the named function", not "follow the number".

## Implementation order

| Rank | Entry | Take next because |
|---:|---|---|
| 1 | [#1 Edge-only `node reapply`](#1-edge-only-node-reapply) | Repair managed NGINX files without reinstalling or restarting a serving Node. |
| 2 | [#7a Panel handoff after an upstream update](#7a-panel-handoff-after-an-upstream-update) | Check a concrete compatibility issue before changing the hardened unit or its verifier. |
| 3 | [#10 Live cluster audit](#10-live-panel-api-cluster-structure-audit) | Close a specified live verification gap using the existing `verify` phase. |
| 4 | [#9a Scoped token lifecycle](#9a-make-the-integration-token-purpose-explicit) | The default install issues a long-lived credential with no in-tree request consumer identified. Change the contract before changing issuance. |
| 5 | [#2 Environment contract evidence](#2-strengthen-the-single-environment-contract-run) | One install is already in place; improve what it actually proves. |
| 6 | [#8 Panel HTTP authority contract](#8-define-the-panel-http-authority-contract) | Confirm the expected behaviour before adding any restriction; no production defect established. |
| 7 | [#18 Parallel Worker provisioning](#18-parallel-worker-provisioning) | Overlap setup on different VPSs without racing shared state. |
| 8 | [#20 Raise the AIO acceptance runtime budget](#20-raise-the-aio-acceptance-runtime-budget) | Keep a slow install from exhausting the suite budget before later cases run. |
| 9 | [#22 Check new upstream releases before changing pins](#22-check-new-upstream-releases-before-changing-pins) | Catch Panel and Node compatibility regressions without changing production pins or weakening required checks. |

**Conditional, not scheduled:** #5 after measuring #1; #12 if recovery cannot reproduce the chosen core; #11 if port 80 blocks a real deployment; #14 if a real worker cannot use the current management route; optional local OS selection or scheduled CI under #3 only with a separate need. #13, the original #9, #16, and #17 are not implementation candidates as proposed.

**Outside this queue:** `node-api-prestart-isolation` was archived on 2026-12-03 and closed by `95cf181`; `aio-idempotent-readiness-evidence` (#6), `fast-acme-renewal-checks`, and `default-hysteria2` (#21) were archived on 2026-12-07.

## 4. Worker resume identity

**Status.** Shipped as `worker-resume-identity`, archived 2026-12-05 (`31f5cfa`). The paragraphs below are the state this entry was written against.

**Current.** The pre-batch reconciliation can repair or queue recreation of Panel records with no Worker security report in the classifier ([recovery](../modules/recovery.sh#L948)). The wizard later reads a fresh report using pinned SSH trust but reduces it to readiness; the checkpoint does not retain the report's host identity ([wizard](../modules/wizard.sh#L2064), [readback](../modules/security.sh#L97), [checkpoint schema](../modules/deployment_state.py#L56)). Independently, [filtering stopped Workers](../modules/recovery.sh#L1013) compacts the arrays, then the [wizard derives `node-N` from the new index](../modules/wizard.sh#L1835). Removing the first Worker can therefore assign its checkpoint key to the second. `MN-WORKER-RESUME` reads the installed product but does not drive wizard resume ([case](../tools/podman_e2e/multi_node.py#L9117)).

**Done when.** Keep stable plan keys through filtering. Check the recorded host identity against current evidence over trusted SSH before changing that Worker's Panel objects. Distinguish a replacement machine, unreadable evidence, and a legacy checkpoint without an identity; none silently becomes verified or triggers re-registration. Exercise real wizard resume with matching, different and missing identities, and with the **first** of two Workers stopped: the second keeps its own key and registration. Report reasons without publishing raw machine identifiers.

## 15. Safe HTTP logs, not a cookie gate

**Status.** Shipped as `safe-http-logs`, archived 2026-12-06 (`5f77586`): managed listeners now write only fixed refusal events plus the cover audit and the Stream record, and `SUB-EDGE-BAD` requires the rejected target to be **absent** from the log. The paragraphs below describe the state this entry was written against.

**Current.** The Panel already sets `server_tokens off`. Successful subscription paths disable access logging, but the UI and ordinary API inherit the surrounding policy ([vhost](../modules/nginx.sh#L552)). `SUB-EDGE-BAD` also requires the rejected request targets to appear in the HTTP log ([case](../tools/podman_e2e/aio.py#L6908)). Simply disabling `location /` misses the API and early refusals; disabling everything removes the evidence the test currently uses. `PANEL_BASE_PATH` is a private address hint, not authentication, and a legacy installation need not have a generated path ([generator and reuse](../modules/panel.sh#L282)).

**Done when.** Reconcile the [routing log contract](../openspec/specs/traffic-routing/spec.md#L145) and the refusal case: successful and rejected requests leave no raw target, query, referrer, auth header, cookie, dashboard prefix or subscription identifier in access/error logs or gathered diagnostics. Preserve the refusal signal and Stream connection diagnostics. Build collected reports from [allowlisted fields](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/tests/fresh/diagnostics.py) such as service state, protocol, port and probe outcome; do not export raw logs and rely on redaction alone. Verify actual emitted records and collected reports with synthetic identifiers. Do not add a secret cookie or change unknown-SNI routing as part of this work.

## 1. Edge-only `node reapply`

**Current.** It reuses Panel registration but streams the full provisioning payload ([command](../gowave-auto.sh#L2087)). That path calls package and security setup, HTTP-01 checks, the upstream installer and a Node restart ([payload](../gowave-node-auto.sh#L6097), [restart](../gowave-node-auto.sh#L5702)); a matching NGINX package can skip reinstall yet still downloads the key, index and package. The 2026-11-27 baseline counted 23 heavy steps across the suite and reported 85–105 minutes for four cells. Those are historical observations, not current timings. First provisioning is `node add`; `reapply` already refuses an unregistered Worker.

**Done when.** Keep confirmation, host trust, locks and journal checks. With a healthy existing Worker and suitable owned certificate lineages, an unchanged reapply neither writes managed edge files nor reloads NGINX. Drift repair writes only the owned edge, checks `nginx -t`, and reloads if needed; no APT, Certbot, upstream installer or Node restart. Missing prerequisites produce an explicit refusal or separate recovery path, never a silent reinstall. Prove unchanged package versions and Node `MainPID`/start time on the Worker, and the same served TLS identity and working HTTP-01/client routes from outside. Preserve adopted lineages (including `-0001`), verify rollback after a late failure and interruption at a known stage, and keep fresh `node add` covered. Re-measure all four supported OS cells before reducing migration budgets; update the timeout guard as part of any budget change.

## 7a. Panel handoff after an upstream update

**Current.** #7 itself is shipped. The [archive records](../openspec/changes/archive/2026-12-03-panel-service-hardening/design.md) a real Panel update whose upstream drop-in added the installation path a second time. The [policy verifier](../modules/panel.sh#L613) currently compares `ReadWritePaths` as a literal string, so it can reject an equivalent setting if systemd reports both entries. The successful update itself does not prove subsequent resume accepts it.

**Done when.** Read the properties from an updated disposable instance and confirm the mismatch before changing the comparison. Accept only the equivalent duplicate/normalized approved path, still reject any additional writable path, leave the upstream drop-in alone, and preserve the healthy invocation on resume. Keep fresh install and post-update evidence separate.

## 10. Live Panel API Cluster Structure Audit

**Current.** The live requirement exists ([spec](../openspec/specs/live-vps-e2e/spec.md#L419)). The [existing `verify` phase](../tools/test_live_vps.py#L625) already requires a passing install and authenticates to Panel; `NEG-14` reads inventories for a different purpose. Master and Worker Vision inputs are independent in [runner configuration](../tools/live_vps/config.py#L257). `CLUS-01…03` are [container-only](../tests/cases/PARITY.md#L100).

**Done when.** Extend that phase with strict read-only checks of nodes, profiles and computed configs, Internal Squad membership and all applicable Host fields. Compare with the recorded install inputs, not with one API list used as the expectation for another. Check each node's API address separately from its client domains, four or five inbounds per node, exactly one Host per published inbound and the exact Squad UUID set without duplicates. Do not count Panel-only plus one Worker as the two-node scenario. Distinguish observed mismatch (`FAIL`, object and field) from unreadable or unknown response shape (`INCOMPLETE`); never retain raw computed configs or credentials. Update the catalog source and regenerate parity after live evidence exists.

## 6. Record and bound `AIO-IDEMPOTENT` readiness

**Status.** Shipped as `aio-idempotent-readiness-evidence`, archived 2026-12-07: `AIO-IDEMPOTENT` now bounds readiness with a single monotonic deadline clamped to remaining case/run budgets, validates expected client/transport/security tuples with receiver confirmation, distinguishes conclusive `FAIL` from measurement/budget `INCOMPLETE`, and persists sanitized `evidence/AIO-IDEMPOTENT-readiness.json` on all outcomes. The paragraphs below describe the state this entry was written against.

**Current.** The 2026-11-28 503 in run `46114497205` motivated a [wait before the transfer](../tools/podman_e2e/aio.py#L3698), which is already shipped. The case discards the wait's returned facts. The [readiness loop](../tools/podman_e2e/aio.py#L2272) and probe timeout do not together guarantee a hard end-to-end wait limit.

**Done when.** Persist elapsed time, attempts and last unconfirmed transports on success and exhaustion. Bound each observation by the remaining budget, include it in the case budget, and distinguish product not ready from an unavailable measuring tool. Test delayed readiness and exhausted budget with controlled time. This does not change when the install command returns.

## 9a. Make the integration token purpose explicit
**Current.** Panel-only and All-in-One both issue and store a [365-day scoped token](../modules/api_client.py#L1069) in the protected credentials file. No in-tree request uses it as a bearer token; reinstallation reuses its saved value. Standard subscription delivery does not require the integration token. External consumers are unknown, and default issuance is a [current requirement](../openspec/specs/protocol-profiles/spec.md#L159).

**Done when.** Confirm the supported external use, then document and amend the issuance contract and associated acceptance cases together. If retained, make the purpose explicit and define minimum scopes, expiry, replacement and revocation. Do not silently revoke existing tokens or change their access. The optional portal (#9) remains out of scope.

## 2. Strengthen the single environment-contract run

**Current.** `MN-ENV-CONTRACT` already performs [one `node add`](../tools/podman_e2e/multi_node.py#L2875). The [inputs](../tools/podman_e2e/multi_node.py#L2728) include default `root`/`22` and an empty Vision name, and the case reads a global Host count instead of proving each new Host belongs to this Worker.

**Done when.** Retain one installation; use distinguishable SSH settings and a unique non-empty Vision name. Read back the exact Worker→profile→Host associations and the expected TLS names; verify the SSH settings were used. Cover parser defaults and precedence in cheap tests, and assert cleanup even when the case fails. Do not restore four heavy installs.

## 8. Define the Panel HTTP authority contract

**Current.** Unknown SNI defaults to `8443` on [All-in-One](../modules/nginx.sh#L265) and [Worker](../gowave-node-auto.sh#L5248), but to `9443` on Panel-only. A Worker has partial isolation and fallback coverage ([case](../tools/podman_e2e/multi_node.py#L8319)). The [Panel vhost](../modules/nginx.sh#L574) forwards `$host`; the implications for canonical links and other HTTP behaviour are not established by the Stream map.

**Done when.** Document owned names and the canonical authority the Panel and trusted proxies use; check the supported upstream contract and preserve normal UI, aliases, subscriptions and transports with HTTP/1.1 and HTTP/2 where applicable. Only propose a per-vhost change if the contract requires it. No blanket `421` and no unknown-SNI rejection: the Stream router does not terminate TLS, and fallback is intentional.

## 18. Parallel Worker provisioning

**Current.** The [wizard batch](../modules/wizard.sh#L1835) completes one Worker before starting the next. The [SSH onboarding](../modules/ssh_bootstrap.sh#L689) asks for country and name before calling `cmd_node add`; that call combines Panel registration, shared deployment state and the [remote install](../gowave-auto.sh#L1847). Running several complete `node add` commands in the background is not a safe shortcut.

**Done when.** After [#4](#4-worker-resume-identity), overlap host-local setup on distinct Workers in one batch, starting with a limit of two. Keep all operator prompts sequential and names in per-node onboarding, not in the plan: address and reachability first, then bring up the node, determine or confirm its exit country, ask for a unique name, and register it. Check duplicate targets, DNS ownership and the batch certificate budget before scheduling remote installs; HTTP-01 remains supported and DNS-01 is not a dependency. Serialize changes to Panel records and shared state; use stable per-Worker checkpoints, isolated temporary SSH access and independently recoverable transactions. Do not remove the existing mutation guard to gain concurrency.

**Acceptance.** On disposable hosts, show overlapping install intervals and report elapsed time against the same sequential batch. Verify both registered nodes and their served TLS/client traffic. Inject a failure on one Worker and interrupt a separate batch: a healthy sibling stays registered and serving, no temporary access is left usable beyond its allowed lifetime, and resume neither duplicates nor reinstalls an already verified node. Preserve the existing single-Worker path.

## 19. Adapt the applied-config cases to `gowave-node` 1.1.7 — closed

**What happened.** The suite read the config a node applied from
`/run/gowave-node/xray.json`. On 2026-12-03 upstream released `1.1.7`; between the
14:49 and 23:13 runs of this suite the installed node moved from `1.1.6` to
`1.1.7`, the applied config stopped appearing at that path, and all eight
multi-node cells failed on `WRK-06` and `MN-VISION` with no change of ours. The
pin was part of the review remediation, where the same class of drift had already
broken the installer and the Xray core.

**What the 1.1.7 node actually does.** With no custom s6 run script it hands the
Panel's config to Xray over its runtime socket and keeps no copy on disk
(`internal/xray/process.go`, `internal/xray/config.go`). It does publish the path
to what it activated: `<runtime>/connection.json`, mode 0600, names the socket and
the internal REST token, and `GET /internal/get-config?token=…` returns the config
object the node handed to the core — the same object, including the API inbound,
the `StatsService` entry and the Panel-sent inbounds with their users.

**What changed.** `WRK-06` and `MN-VISION` read the applied configuration through
that route, name the side that answered in their evidence, and keep the runtime
file as the fallback for a release that writes one; when neither exists the case
fails naming both places it looked. The claims are the ones the cases already
made — declared inbound set, API inbound, stats service, outbounds — and the
private-state claim moved to the two files that exist on 1.1.7: the runtime
directory at 0700 and the discovery record at 0600, which is exactly as sensitive
as the config it can be exchanged for. The product and the matrix now pin the
Panel at `1.4.1` and the Node at `1.1.7`, with `latest` as the explicit opt-out,
and both READMEs say that the pin moves with a script release and that a manual
version change is unsupported.

**Evidence.** `tests/test_podman_worker_state.py` runs the probe's own reader
against a stub that answers the way the node's internal listener does, and
against the file fallback, the 403 and the neither-exists paths, so the read
path is exercised without a node in the loop. The four-image acceptance run that
carries the pin is the measurement for this entry.

## 20. Raise the AIO acceptance runtime budget

**Status (2026-12-07).** Resolved in `optimize-github-ci`: `topologies.aio.runtime_budget_seconds` in [`tests/cases/matrix.yaml`](../tests/cases/matrix.yaml#L219) is raised from `2700 s` to `3600 s` with `timeout-minutes: 75` (`900 s` headroom preserved), `panel-only` is right-sized from `4500 s` / `90m` to `2700 s` / `60m`, `pre_push_total_seconds` is aligned to `10500 s`, and `pr_total_seconds` is aligned to `7200 s` for single-wave traffic-plane matrices (`--require-group recovery`) backed by artifact-verifying `recovery-audit` checks (`gate --verify-group recovery`). Case-level timeouts and `on_exhaustion: INCOMPLETE` remain strictly enforced.

**Measured on 2026-12-04.** In [GitHub Actions run `47269404461`](https://github.com/satanmaker/gowave-auto-nginx/actions/runs/47269404461), the AIO Ubuntu 24.04 cell took 2767 s against the 2700 s topology budget; its sibling cells took 1473–1866 s. The cell returned `INCOMPLETE`, and 73 later cases did not run because the suite budget was exhausted. Those unrun cases are not evidence of product failures.

**Done when.** Raise `topologies.aio.runtime_budget_seconds` in [`tests/cases/matrix.yaml`](../tests/cases/matrix.yaml#L219) to approximately 3600 s and record the measurement and rationale next to the setting. On a slow AIO run, verify that later cases actually execute and report their own verdicts. Keep case-level timeouts and failure criteria intact; genuine budget exhaustion must still report `INCOMPLETE`.

## 21. Add Hysteria2 to the supported profiles

**Status (2026-12-07).** Completed and archived in `openspec/changes/archive/2026-12-07-default-hysteria2/`. Native Hysteria2 on UDP/443 (using each traffic node's primary certificate identity) is now provisioned by default on new All-in-One and Worker nodes, excluded from Panel-only, integrated with UFW, preflight, `health`, domain-change, Format v1 backup/restore, and verified across AIO (with and without Vision), Multi-Node without Vision, and Panel-only Podman acceptance runs.

**Current.** The [MVP specification](../openspec/specs/protocol-profiles/spec.md#L168) explicitly defers Hysteria2. [3x-ui-auto-nginx](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/docs-site/guides/protocols.md) demonstrates native Xray Hysteria2 over QUIC/UDP alongside existing TCP listeners. The installed default Panel release `v1.4.1` has Hysteria2 rendering code for [links](https://github.com/aaaSaZaN/gowave/blob/v1.4.1/backend/internal/subtpl/gen_links.go#L76), [Mihomo](https://github.com/aaaSaZaN/gowave/blob/v1.4.1/backend/internal/subtpl/gen_mihomo.go#L335), [sing-box](https://github.com/aaaSaZaN/gowave/blob/v1.4.1/backend/internal/subtpl/gen_singbox.go#L152) and [Xray JSON](https://github.com/aaaSaZaN/gowave/blob/v1.4.1/backend/internal/subtpl/gen_xray_json.go#L139); this does not prove that the shipped Node applies the inbound, authenticates users or carries traffic.

**Done when.** Verify the shipped GoWave Panel, Node and Xray contract first; then add Hysteria2 as an opt-in managed profile on local and Worker nodes without changing the existing default profiles or adding a separate Xray supervisor. Publish the correct Host, squad membership and subscription entry only in verified formats. With real clients, consume the served subscription and transfer traffic; distinguish unsupported formats from broken output. Use the reference project's [independent transport checks](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/docs/HYSTERIA_INDEPENDENCE.md) as a model, not its full combination matrix: enable and disable Hysteria2 while verifying existing TCP transfers with real clients; verify UDP firewall/listener behaviour in both states and read the newly served certificate from the Hysteria2 listener after renewal. Cover repeated apply, rollback and supported recovery, and ensure the new endpoint does not expose Panel or management routes. Update the profile spec, client support matrix and acceptance evidence before marking Hysteria2 supported. No CDN support or performance improvement is implied.

## 22. Check new upstream releases before changing pins

**Why.** [The reference project's upstream canary](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/.github/workflows/upstream-canary.yml) checks candidate releases separately from required merge checks. GoWave's applied-config change in #19 is an example of a contract change worth catching before updating a pin.

**Done when.** A scheduled or manually triggered, non-required job tests exact stable GoWave Panel and Node candidates on a disposable testbed. Check one candidate component at a time against the pinned counterpart, then the intended pair before recommending a joint upgrade. Record exact versions, artifact digests, tested commit, platform and sanitized results for install/startup, Node registration and applied configuration, and a real transfer using a served subscription. Distinguish incompatibility from unavailable infrastructure. Do not deploy to production, update pins automatically or replace the required four-OS matrix with this signal.

## 24. Release-stage live VPS acceptance for both installer journeys

**Deferred 2026-12-07.** `installer-journey-repair` was archived with tasks 4.2–4.4 open and this entry as their owner: the disposable-VPS halves were not run, and the four-distribution Podman evidence recorded under task 4.1 is not a substitute for them.

**Current.** Both journeys (documented quick start, add-node) have passed in Podman on Ubuntu 24.04, Ubuntu 26.04, Debian 12 and Debian 13. No disposable VPS was provisioned, and `artifacts/live-vps/` carries no run for either journey.

**Done when.** After every other active change is complete, provision two disposable clean Debian 13 VPS instances and run both documented journeys through the real wizard on the same candidate revision. Quick start: provider-style system DNS with no `systemd-resolved`, the package transition and the next DNS-dependent download succeed without manual repair, and the live certificates, both registrations, usable subscriptions and Worker SSH cleanup are read back. Add-node: a DNS name in the SSH-address field and `NL 2` as the display name against a ready Panel, with the verified result, exact name and resolved IP visible in the Panel API and no wizard key markers or timers left on the Worker. Record topology, initial state, stage outcomes and sampled readbacks without credentials, host addresses or subscription URLs. A blocked route, `exit 0` from the menu, or missing cleanup is not a pass.

## Deferred: revisit only on evidence

| Entry | Current state and trigger | Acceptance if taken |
|---|---|---|
| **#5 Stop NGINX vendor outages breaking acceptance** | [APT](../modules/nginx_package.sh#L36) refreshes fresh vendor lists on each run; the CI cache covers base images only. The trixie `InRelease` failure of 2026-11-28 justifies measuring again after #1, not replacing production trust. | Either preserve the vendor key and the full signed `InRelease → Packages → .deb` chain with an explicit freshness policy, or separate a sealed test trust chain from a real vendor check. With direct vendor access blocked, prove the fixture supplied the bytes on clean Panel and Worker. Refuse tampered and expired metadata; TLS trust and APT signing are separate. |
| **#12 Reproduce the selected Xray core before adding `core swap`** | [`XRAY_SERVER_VERSION`](../modules/xray_core.sh#L140) already selects a version at deployment; `latest` opts out of the verified default (`26.11.9`). A reused local process need not match the binary on disk. [Worker restore](../assets/backup/gowave-backup.sh#L783) restores `.env` on a prepared host; it does not fetch or choose Xray. Pursue if a clean recovery drill or a required operational version change exposes a real gap. | Distinguish desired, on-disk and running versions. Reconcile a verified artifact per architecture and prove the running version and client traffic for local Node and Worker. Preserve old Format v1 archives; do not make an executable a mandatory member. Only if live swap is necessary, require healthy restart and rollback after failure following replacement. |
| **#11 Issue and renew without HTTP-01** | [HTTP-01](../gowave-auto.sh#L588) is implemented; cover apex/`www` can already share the REALITY line. DNS-01 solves domain validation, not CDN compatibility. Revisit when inbound 80 is unavailable on an actual target. | Start with one provider, separate host keys and explicit SAN ownership; a wildcard does not cover the apex. Give the issuing client responsibility for scheduling renewal, not a symlink to Certbot. Verify real served TLS including applicable Vision listeners, domain change, renewal, rollback and supported recovery; then independently verify any claimed client path. No shared fleet private key or tokens in logs or unprotected archives. |
| **#14 Private Panel-to-Worker management route, not NetBird by default** | [Firewall policy](../assets/security/managed.py#L99) restricts Node API to explicit Panel source addresses and mTLS remains in force. SSH and Node API currently share a Worker address; public client entry points are a separate concern. Revisit if one real deployment cannot meet the current route or source-address policy. | Define SSH, management and client endpoints separately, preserve mTLS and exact peer restrictions, verify management from the Panel and refusal from other sources, and keep public client traffic intact. Prefer an existing private route before adding a managed overlay. |
| **#3 Additional local OS selector or scheduled CI** | [Local pre-push](../tools/pre_push_e2e.py#L76) already runs one OS (default Debian 13) per gated topology. [GitHub merge checks](../tests/cases/gates.yaml) retain four OSes; the [workflow](../.github/workflows/podman-acceptance.yml#L14) has no nightly schedule. | Only add local selection for a demonstrated need. If scheduled runs are useful, record the tested commit and keep the four-OS merge gate and check names intact. A nightly run is supplementary, not equivalent evidence before merge. |
| **#23 Cache verified release archives for acceptance** | [The reference cache](https://github.com/xPROMSx/3x-ui-auto-nginx/blob/cecdcf9e3c4af49bab77fca07c6bbf4827fd790c/tests/artifact_cache.py) reuses verified downloads. Start only after measuring duplicate downloads and their share of runtime; this does not solve APT metadata outages (#5). | Key reusable archives by trusted expected digest, verify on every read, serialize writes for the same key and publish only verified bytes. Measure cold and warm runs; a corrupt entry must never be installed. Keep the cache test-only and out of paths that deliberately exercise live download or verification failures. |

## Closed or not selected

| Entry | Disposition |
|---|---|
| **#2 Remove repeated environment-contract installs** | Already done; only the narrower evidence task above remains. |
| **#3 Remove the multi-OS local pre-push matrix** | Already true for the local entrypoint. No merge-gate weakening. |
| **#6 Wait before `AIO-IDEMPOTENT` traffic** | Implemented by `0ef18e0`; only the evidence and time-bound work remains. |
| **#7 Harden Panel systemd at installation** | Archived in `a331b6f`. The base unit uses dedicated `gowave` with `DynamicUser=false` and `UMask=0077`; startup health and policy verification are separate. Restore enforces `0600 gowave:gowave`. Follow-up #7a does not reopen installation hardening. |
| **#9 Optional subscription portal** | Not selected. Adds an externally reachable service and credential with no unmet user scenario demonstrated. Revisit only with a concrete need not covered by standard subscriptions and compatibility evidence for the supported GoWave release. |
| **#13 Rotate the cover site** | Not selected. [Rendering](../modules/nginx.sh#L166) already personalizes a single template. No demonstrated benefit for a rotation CLI. The generated tree's absence from Format v1 is not proof of a recovery defect: first test regeneration in the normal recovery path. If recovery is broken, fix that separately. |
| **#15 Secret Cookie** | Not selected. Adds secret issuance, rotation and recovery without a demonstrated need. Safe logging shipped separately as `safe-http-logs` (archived 2026-12-06). |
| **#16 Universal balancing preset** | Not selected. A common template is not the same as identical per-user Hosts. [Presets](../modules/subscription_presets.py#L44) already distinguish their actual supported rendering by family. Revisit only a named client and use case, such as measured automatic failover for new connections across two eligible nodes; do not promise load distribution or continuity of existing sessions. |
| **#17 Download Worker modules at deployment time** | Rejected. [Local modules travel through pinned-host SSH](../gowave-node-auto.sh#L2211); a downloaded copy would add another source of project code, and a checksum from that same source would not authenticate provenance. The installer still needs packages, upstream artifacts and ACME: the current design is not an air-gapped install. If duplication becomes costly, use common local modules or a verified release bundle. |

## Reference repositories

External projects are prior art, not implementation dependencies. No reference code or unlicensed templates are vendored.

| Repository | What was studied |
|---|---|
| [eGamesAPI/remnawave-reverse-proxy](https://github.com/eGamesAPI/remnawave-reverse-proxy) | Reverse proxy and Unix sockets, static cover templates, secret-cookie entry, DNS-01, client balancing, NetBird, subscription pages and core version selection. Its template forks `remnawave/templates` and `legiz-ru/remnawave-templates` were recorded as having no declared license. |
| [aaaSaZaN/gowave](https://github.com/aaaSaZaN/gowave) | Panel and Node APIs, Compose and systemd, `PANEL_BASE_PATH`, and subscription rendering by client family. |
| [xPROMSx/3x-ui-auto-nginx](https://github.com/xPROMSx/3x-ui-auto-nginx) | Native Xray Hysteria2 alongside TCP transports, independent transport acceptance, and upstream release compatibility checks. |

## Completed / archived (for reference)

| Item | Archive Commit | Date |
|---|---|---|
| Bounded AIO readiness evidence (#6) | — | 2026-12-07 |
| Safe HTTP logs (#15) | 5f77586 | 2026-12-06 |
| Worker resume identity (#4) | 31f5cfa | 2026-12-05 |
| Panel service hardening (#7) | a331b6f | 2026-12-03 |
| Client routing presets (#9 related) | 0ced023 | 2026-12-03 |
| Readme quick start fix | — | 2026-12-03 |
| Domain change completeness | — | 2026-12-03 |
| Acceptance evidence integrity | — | 2026-12-03 |
| Remove remote panel path | — | 2026-12-03 |
| Harness hygiene | — | 2026-12-03 |
| Product hardening residual | — | 2026-12-03 |
| Operator verdict fidelity | — | 2026-12-03 |
| Draft installer identity | — | 2026-12-03 |
| Node onboarding identity | — | 2026-12-03 |
| Secret and destructive paths | — | 2026-12-03 |
| Transactional install rollback | — | 2026-12-03 |
| Release integrity | — | 2026-12-03 |
| Spec doc alignment | — | 2026-12-03 |
| Bare host bootstrap | — | 2026-12-03 |
| Node API prestart isolation | 95cf181 | 2026-12-03 |
| Bilingual user readme | 3e0292c | 2026-11-25 |
| Pinned xray core install | — | 2026-11-28 |
| Secure resumable deployment | — | 2026-11-28 |
| Interactive setup wizard | — | 2026-11-24 |
| Podman full e2e | — | 2026-11-19 |
| Live vps e2e testing | — | 2026-11-12 |
| Panel self-update helper | — | 2026-11-24 |
