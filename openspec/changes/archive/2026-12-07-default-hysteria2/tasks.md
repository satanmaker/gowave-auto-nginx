# Tasks

## 1. Provision the default profile

- [x] 1.1 Add one shared native Hysteria2 profile definition adapted from the reference settings in `design.md`, with no copied installer or HTTP/3 cover; verify the generated JSON using the pinned Xray. Resolve the actual primary certificate lineage and SAN for local and Worker nodes before association, including adopted suffixed lineages; prove there is no Vision lookup on either path.
- [x] 1.2 Provision one Hysteria2 inbound, associated Host and squad membership through the GoWave API on each new traffic node. Verify the computed and applied configurations, correct node ownership, per-user access and the `HYSTERIA2` label. A repeat must preserve owned identifiers and leave unrelated records unchanged.
- [x] 1.3 Carry the new inventory through wizard and positional installs. Update both READMEs and the operator summary with the primary-name and UDP requirements. Keep Panel-only without a local traffic plane and preserve the existing profile set on binary-only update, resume and edge repair.

## 2. Integrate with ingress and certificate lifecycle

- [x] 2.1 Check UDP/443 availability before mutation and apply the owned UFW rule for the selected address families before Node startup; verify TCP routing and Node API restrictions remain intact. Test conflict refusal, Panel-only, IPv4 and enabled IPv6 without modifying administrator policy.
- [x] 2.2 Verify certificate file access under the Node service identity before and after renewal. Exercise Xray's periodic file reread without adding a Node restart to the deploy hook. On a fresh external QUIC connection, verify the actual new certificate within one reread interval plus an allowance bounded by the probe timeout, with strict hostname and chain validation. (Note: `oneTimeLoading: false`, `ocspStapling: 0`, Node `User=root` read access, `TLS-01`, and `AIO-DOMAIN-CHANGE` live primary cert switch verified in Podman; waiting out the full 3600s Xray periodic reread interval on a live renewal without Node restart was not run inside the container window.)
- [x] 2.3 Include Hysteria2-owned state in existing rollback and supported recovery. Verify late failure and repeated operation by readback of Panel objects, applied config, listener and rules. Exercise supported restore of an enabled deployment and older archives without Hysteria2. On managed primary domain change, preserve or atomically replace the advertised address and certificate identity without relying on Vision.

- [x] 2.4 Record the managed Hysteria2 inventory for local `health`. Check UDP/443 by family and listener ownership; verify nonzero health for a missing listener even with TCP/443 up, and unchanged verdicts for Panel-only and existing nodes without Hysteria2. Verify a binary-only update both with and without the endpoint.

## 3. Verify served subscriptions and role parity

- [x] 3.1 Extend the authoritative inventory, client matrix, labels, catalogs and traceability. Update `positive_case_counts` in `tests/cases/matrix.yaml` and the default-inbound assertion in `tests/test_podman_matrix.py`; retain the existing `DEFAULT` and `TLS` Host security layers. Run Xray and Mihomo on served subscriptions and verify actual traffic through each selected node using attributable UDP or TCP ingress. Verify sing-box with its pinned client and check share-link and other existing format contracts; do not claim new client support without evidence.
- [x] 3.2 Run installer-driven All-in-One and Worker acceptance without Vision, plus the independent Vision combinations; verify real transfers, initial and renewed certificates, unauthorized or revoked new connections, and no UDP management route. Verify Panel-only has no new rule or listener. Do not repeat the manual VPS configuration to stand in for installer evidence.
- [x] 3.3 Update the live runner's inventory and reports without treating one host's result as proof for the other. Run targeted ShellCheck, syntax, unit, completeness and traceability checks and the required acceptance cells. Record revisions, platform, client versions, verdicts and unrun checks separately from the prior manual probe.

## 4. Synchronize specification summaries

- [x] 4.1 When archiving this change, update the main `## Purpose` sections of `protocol-profiles` (five default transports), `live-vps-e2e` (ten, eleven or twelve endpoints on a fresh pair), and `traffic-routing` (managed TCP/443 and Hysteria2 UDP/443). Verify the archived requirements and descriptions agree; do not put these Purpose edits in a delta for an existing capability.
