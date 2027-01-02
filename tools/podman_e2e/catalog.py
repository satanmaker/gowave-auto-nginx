"""Shared acceptance case catalog for the Podman and Live VPS suites.

The catalog is the single definition of every acceptance case: ID, owning
requirement, source scenario, assertion text, environment classification, gate
tier, and (once implemented) the suite driver. The Podman runner and the live
runner read the same file; a case is never defined twice.

Run this module as a script to regenerate the catalog from the live spec:

    python3 -m tools.podman_e2e.catalog generate
    python3 -m tools.podman_e2e.catalog check

``tests/cases/behaviors.yaml`` is the behaviour inventory beside the catalog:
every case belongs to exactly one behaviour, and each behaviour names the cases
that establish it, the cases that exercise its error paths, the topologies it
is proven in and the gate that blocks on it. ``check`` audits that inventory
and refuses a rendered report that is not the text the inventory renders to:

    python3 -m tools.podman_e2e.catalog behaviors --write
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import yaml

from . import matrix as matrix_data
from . import trace as trace_data

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
LIVE_SPEC = REPO_ROOT / "openspec" / "specs" / "live-vps-e2e" / "spec.md"
CATALOG_PATH = REPO_ROOT / "tests" / "cases" / "catalog.yaml"
PARITY_PATH = REPO_ROOT / "tests" / "cases" / "PARITY.md"
BEHAVIORS_PATH = REPO_ROOT / "tests" / "cases" / "behaviors.yaml"
BEHAVIOR_REPORT_PATH = REPO_ROOT / "docs" / "PODMAN_E2E_BEHAVIORS.md"
MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"

# The nine areas the delta spec's coverage requirement names, in its own order.
# The inventory declares them and every one of them has to carry a behaviour:
# an area the requirement names but no entry covers is a failure, not a gap.
BEHAVIOR_SCHEMA = "gowave-podman-behaviors/v1"
BEHAVIOR_AREAS: Tuple[str, ...] = (
    "installation",
    "provisioning",
    "subscription-representations",
    "data-plane",
    "cover",
    "tls-dns-acme",
    "network-policy",
    "lifecycle",
    "failure-injection",
)

PODMAN_CASES: Sequence[str] = ("aio", "multi-node")
ALL_CASES: Sequence[str] = ("podman", "live")

#: The catalog's stable journey/step contract. Each entry's `id` is the stable
#: journey ID; `steps` lists the ordered steps of that journey, each with the
#: IDs of earlier steps it depends on and the explicit matrix tuples it covers.
#: A result refers to `journey_id/step_id`, while a tuple is identified by its
#: matrix fields rather than by a class or function name.
CATALOG_VERSION = 2
CATALOG_SCHEMA = "gowave-case-catalog/v2"
STEP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
STEP_FIELDS: Sequence[str] = ("id", "depends_on", "matrix_tuples")
TUPLE_FIELDS: Sequence[str] = (
    "inbound", "node", "client", "transport", "path", "security", "control",
)
TUPLE_PATHS: Sequence[str] = ("direct", "cascade")
TUPLE_CONTROLS: Sequence[str] = ("positive", "negative")

# Where each live scenario is answered is a checked field, not a default: the
# table below is read by `build_catalog`, so a scenario the spec gains and the
# table does not classify stops the build instead of being claimed by a
# container that never ran it.
SCENARIOS_PATH = REPO_ROOT / "tests" / "cases" / "scenarios.yaml"
ENVIRONMENT_SCHEMA = "gowave-live-scenario-environments/v1"
ENVIRONMENTS: Sequence[str] = ("container", "partial", "live-only")

# The one-directional path a case walks: implemented here, stabilised here after
# the configured green-run count and a review, and finally asserted by a live
# driver that states the same outcome. `live-parity` is entered by the live spec
# gaining a scenario, never by editing the register, which is what keeps the
# direction one-way.
PROMOTIONS_PATH = REPO_ROOT / "tests" / "cases" / "promotions.yaml"
PROMOTION_SCHEMA = "gowave-case-promotions/v1"
PROMOTION_STATES: Sequence[str] = ("incubating", "podman-stable", "live-parity")

# The modules that build the Podman case list, keyed by the topology their
# `Case(...)` calls declare. Implementation facts are read from this code and
# written into the catalog, never the other way round: an entry cannot claim a
# driver no function implements, and a function cannot run a case the catalog
# does not declare implemented.
DRIVER_MODULES: Dict[str, Path] = {
    "aio": REPO_ROOT / "tools" / "podman_e2e" / "aio.py",
    "multi-node": REPO_ROOT / "tools" / "podman_e2e" / "multi_node.py",
    "panel-only": REPO_ROOT / "tools" / "podman_e2e" / "panel_only.py",
}

# Two drivers mint one `Case` per matrix tuple instead of writing each out, so
# their ids are computed rather than spelled. The exception is a closed list —
# the ids themselves are the ones `data_plane_cases()` puts in the catalog and
# the catalog/matrix audits check against the matrix — and a new builder
# appearing in the code is refused rather than silently escaping the catalog.
# Keyed by module file stem, because that is what the source names.
MATRIX_DRIVEN_BUILDERS: Set[Tuple[str, str]] = {
    ("aio", "_data_plane_case"),
    ("multi_node", "data_plane_case"),
}

DRIVER_STATUSES: Sequence[str] = ("implemented", "planned", "not-applicable")

# The tiers a topology can be gated at, earliest first. A case's gate is the
# earliest tier its own topology is gated at, read from the manifest rather than
# written into the entry: the behaviour audit compares the two, so a topology
# moved behind another tier cannot leave the catalog advertising the old one.
GATE_TIERS: Sequence[str] = ("pre-push", "pr")


def case_gate(topologies: Sequence[str], manifest: Dict[str, Any]) -> str:
    """The earliest tier every one of ``topologies`` is gated at (intersection of all topologies' gates)."""
    # Start with all tiers from the first topology, then intersect with each subsequent topology
    common_tiers: Optional[Set[str]] = None
    for topology in topologies:
        tiers = {
            str(tier)
            for tier in (((manifest.get("topologies") or {}).get(str(topology)) or {}).get("gate") or [])
        }
        if common_tiers is None:
            common_tiers = tiers
        else:
            common_tiers &= tiers
    if not common_tiers:
        raise CatalogError(
            f"no common tier runs all topologies {sorted(str(name) for name in topologies)}, so a case "
            "there would claim a gate no tier honours"
        )
    for tier in GATE_TIERS:
        if tier in common_tiers:
            return tier
    raise CatalogError(
        f"no tier in {GATE_TIERS} is common to all topologies {sorted(str(name) for name in topologies)}"
    )


class CatalogError(RuntimeError):
    """The catalog and the code that implements it disagree."""


REQUIREMENT_PREFIX = {
    "Disposable Environment Gate": "ENV",
    "Complete Mutation-Target Baseline and Resource Ownership": "OWN",
    "Preflight SSH Trust and DNS Verification": "PRE",
    "Target Address, Domain, and SSH Identity Safety": "ADDR",
    "Independent Optional Vision Domains": "VIS",
    "Pinned Version Fidelity": "VER",
    "All-in-One Panel VPS Installation Verification": "AIO",
    "Effective Panel service policy on the Panel": "AIO",
    "Distributed Node VPS Deployment Verification": "NODE",
    "Public mTLS Control Plane Verification (Panel → Node)": "MTLS",
    "TLS-aware Bounded Panel API Client": "APIC",
    "Panel API Cluster Structure Audit": "CLUS",
    "Real Subscription Delivery and User-Agent Policy": "SUB",
    "UFW Firewall Isolation Verification": "FW",
    "NGINX SNI Routing and REALITY Cover Verification": "NGX",
    "Data Plane E2E Traffic Through All VPN Endpoints": "DP",
    "Negative Scenario and Fault Injection Tests": "NEG",
    "Global Certbot Deploy Hook Ownership": "HOOK",
    "Signal-Safe and Verifiable Transaction Compensation": "TXN",
    "Teardown Policy Enforcement": "TD",
    "Pair-Wide Run Locking": "LOCK",
    "Shared Mutation Lock Across All Management Entry Points": "MLOCK",
    "Durable Run State for Partial CLI Modes": "STATE",
    "Redacted Diagnostic Artifact Collection": "RED",
    "Result Status Semantics": "RES",
    "Local Operator Credential Bootstrap and Cleanup": "BOOT",
    "Per-Case Data-Plane Packet Evidence": "PKT",
    "Local interactive operator entrypoint": "OP",
    "Out-of-band SSH host identity verification": "SSHID",
    "Temporary SSH access with remote expiry": "TSSH",
    "Immediate credential revocation gates overall status": "REV",
    "Local-only live VPS credential handling": "LOCAL",
    "Базовая пара проверяется дополнительно к полной матрице": "BASE",
    "Redaction writes never follow symlinks": "REDWRITE",
    "Prerequisite and verification failures report their real status": "LIVESTATUS",
    "Startup advisory for a run that cannot measure everything": "ADV",
    "Positive-control probe of the Hysteria2 UDP path": "PROBE",
    "Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups": "CAS",
}

MULTI_NODE_ONLY = {
    "Distributed Node VPS Deployment Verification",
    "Public mTLS Control Plane Verification (Panel → Node)",
    "Panel API Cluster Structure Audit",
    "UFW Firewall Isolation Verification",
    "Pair-Wide Run Locking",
    "Shared Mutation Lock Across All Management Entry Points",
    "Local-only live VPS credential handling",
    "Live VPS acceptance gate verifies real Cascade traffic across 2-server and optional 3-server setups",
}

PODMAN_FIRST_CASES: List[Dict[str, Any]] = [
    {
        "id": "AIO-INSTALL",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "The real operator runs its documented All-in-One install on a clean supported systemd host that offers only what a VPS offers, exits successfully, and needs no test-side product provisioning.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "DIST-RUNTIME",
        "requirement": "Trustworthy result and diagnostics",
        "assertion": "The installed container reads the exact runtime manifest and every payload digest from /repo, finds no development tree or product fallback in /harness, matches the recorded product identity, and refuses a missing-manifest mutation.",
        "topology": ["aio", "multi-node", "panel-only"],
        "promotion_target": "Trustworthy result and diagnostics",
    },
    {
        "id": "DIST-RUNTIME-REFUSED",
        "requirement": "Trustworthy result and diagnostics",
        "assertion": "A missing runtime manifest makes the container-side inventory probe fail for that missing path, while the unmodified inventory still verifies and no product filesystem is mutated.",
        "topology": ["aio", "multi-node", "panel-only"],
        "promotion_target": "Trustworthy result and diagnostics",
    },
    {
        "id": "AIO-INSTALL-WIZARD",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "On independent clean hosts, the verified runtime is delivered by the bootstrap and installed through a real terminal with Vision off and on. The issued administrator credentials and unmodified default-user subscriptions work; every enabled client and transport reaches the receiver.",
        "topology": ["aio"],
        "promotion_target": "Independent All-in-One acceptance topology",
    },
    {
        "id": "DIST-BOOTSTRAP",
        "requirement": "Trustworthy result and diagnostics",
        "assertion": "The unmodified bootstrap uses real curl through a trusted isolated HTTPS fixture, preserves input, literal arguments and product exit status, reuses the same version, refuses corrupt archive bytes without changing current, and reenters the exact version offline after current changes.",
        "topology": ["aio"],
        "promotion_target": "Trustworthy result and diagnostics",
    },
    {
        "id": "PO-UNREACHABLE",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": "On a Panel host that offers the add-node menu, an address no probe reaches is put to the operator as continue, skip or stop, and answering skip reports the node as skipped without contacting it, asking for a host key, or changing the Panel's inventory.",
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "AIO-UNREACHABLE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "On an All-in-One host that offers the add-node menu, an address no probe reaches is put to the operator as continue, skip or stop, and answering skip reports the node as skipped without contacting it, asking for a host key, or changing the Panel's inventory.",
        "topology": ["aio"],
        "promotion_target": "Independent All-in-One acceptance topology",
    },
    {
        "id": "MN-NODE-NAME",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "The shipped name reader proposes `<code> 1` when the Panel holds no node of that country, proposes `<code> 2` once one does, refuses a typed taken name by naming the Panel as its holder and re-proposing it on its own base, and the country written through the shipped client is read back from `GET /api/nodes` and restored.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-INSTALL",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "The real operator runs its documented All-in-One install on a clean Panel host while a second clean supported systemd host sits beside it untouched, and the Node stays unprovisioned until the operator registers it.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "AIO-PACKAGES",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "Every prerequisite the operator documents as its own responsibility is installed by that operator on a clean host, checked against a harness-owned package list rather than the product's own claim.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-AUTH",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "The documented admin login returns a bearer token that the real Panel API accepts while the same call is refused anonymously, and the authenticated read surface reports one local node, one config profile, the default squad, and one host per inbound that all describe the same five-inbound set for a Vision-less All-in-One install.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PANEL-ACCESS-LIFECYCLE",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "An independent installation changes its admin password and removes the initial note before reinstall, rollback, update and archive restore. Nodes carry real client traffic under the selected routing rules before and after restore. Multi-node registers a Node and manages a Cascade without the note.",
        "topology": ["aio", "panel-only", "multi-node"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-SERVICE-ACCESS",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "On the installed Panel, recovery and inventory work with the initial note out of reach, the controller sends no administrative login, and a redirected request never transmits service credentials to the second listener. Neither token is reissued.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PANEL-LOGIN-GUIDE",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "Both interactive and positional installs print a single first-login block with the prefixed Panel URL, menu item [i] displays initial credentials only on /dev/tty with single-input return, browser HTTPS login succeeds before and after password change via rescue, confirmed deletion removes only the verified note without altering service access, and Panel management continues without TXT.",
        "topology": ["aio", "panel-only"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PANEL-LOGIN-GUIDE-NEG",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "Menu item [i] validates all four note/menu language combinations without mutating the file, refuses non-root/non-TTY/redirected calls before opening the note, writes passwords exclusively to /dev/tty with zero standard-stream/argv/xtrace/report leaks, distinguishes legacy, incomplete, missing, corrupt and URL-mismatched notes with one explanation, and enforces all deletion guards including lock contention, mid-dialog substitution and unlink failure.",
        "topology": ["aio", "panel-only"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-CLIENT",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "A client is created through POST /api/users into the default squad, read back by username and by id with the same shortUuid, and deleted with DELETE /api/users/{id} returning 204 after which the username is no longer served.",
        "topology": ["aio"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-SERVED",
        "requirement": "Panel subscription representations",
        "assertion": "Every representation the Panel serves — the base64 share-link list, the Xray JSON profile list, the Mihomo and Clash YAML, and the sing-box JSON — is fetched with the User-Agent of the client that consumes it, and the pinned Xray and Mihomo binaries load what was served without the Panel-issued outbound being replaced. The Clash representation carries only the Trojan subset, so it holds one proxy per Trojan gRPC inbound and is empty when the selected protocol pack (1 or 2) has none; Mihomo refuses an empty select group, so that subset is checked structurally as zero proxies while the Mihomo representation itself is always loaded.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-COMPAT",
        "requirement": "Panel subscription representations",
        "assertion": "On a provisioned Panel, the Xray JSON, Mihomo, sing-box and Stash endpoints are read before and after the RU-split preset replaces their `Default` rows. Every family answers 200 with a nonempty body before the change, still answers with a body that parses and keeps a route to a non-direct outbound after it, and the probe classifies any failure as a baseline, Panel-render or client-load one instead of reporting a single error. Every touched row is restored and the four endpoints return to their baseline content, while the ordinary base64 share-link list is byte-identical before and after the preset.",
        "topology": ["aio"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-B64",
        "requirement": "Panel subscription representations",
        "assertion": "The base64 share-link list at /api/sub/<shortUuid> contains one link per proxy entry with the expected protocol, host, SNI and transport fingerprint, and an Xray-family client imports it while the raw JSON body imports nothing.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-UA-ABSENT",
        "requirement": "Real Panel subscription lifecycle",
        "assertion": "A subscription request that carries no User-Agent header at all is rejected with 403 for every representation, as a result separate from the blank-header case.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-UA-BLANK",
        "requirement": "Real Panel subscription lifecycle",
        "assertion": "An explicitly blank User-Agent header is rejected with 403 as a result separate from the absent-header case.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-EDGE",
        "requirement": "Panel subscription representations",
        "assertion": "A subscription read through the public edge answers a client with the bytes the Panel issued plus no-store and the X-Robots-Tag, answers every link-preview crawler with an empty 204 carrying the same headers, lets the Panel's own 403 through for an absent header, and closes the connection for a dot-segment or an encoded-separator target; the Panel's route counter does not move for the crawler sweep but moves for a control fetch, and the separate refusal case checks host-local audit events.",
        "topology": ["aio"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "SUB-EDGE-BAD",
        "requirement": "Panel subscription representations",
        "assertion": "A dot-segment or encoded-separator subscription target closes without response bytes; each refusal produces a fixed event in its own complete host-local audit window, without exporting the request target.",
        "topology": ["aio"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "NGX-HYGIENE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The panel vhost answers from the edge without naming its build in Server or in the error page NGINX writes for a request line past its header buffer, the Panel records the peer address for a subscription request that carries each header it would otherwise prefer, with the forged address appearing in no record, and every product surface — the REST API, the subscription route, the dashboard, and `/xhttp-down/` — is still proxied with NGINX-formed address headers; NGINX keeps `client_max_body_size 0` and loopback gRPC forward only for the active protocol pack, while WS and Trojan-gRPC locations exist exactly in packs 3–4 and are absent in packs 1–2.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "NGX-SCANNER",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "Every path in the shipped scanner set is answered by closing the connection with no bytes, while the same client on a proxied route reaches the Panel and reads its own refusal, so a rule that closed every request cannot pass as the scan defence.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "MN-LOG-SAFE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The same plant marker is sent through port 80, the primary HTTPS name, the cover, the Vision fallback when that node has one, an intentional refusal and a request line past the header buffer on both the Panel and the Node, and neither node's appended managed access or error records, fixed refusal record, cover audit, Stream edge log or service journal contains it; each role's windows are complete and its refusal record, cover audit and Stream log grow, so the silence of one role is not read as the whole cluster's.",
        "topology": ["multi-node"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "NGX-LOG-SAFE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "One plant marker sent through port 80, the primary HTTPS vhost, the managed cover, the Vision fallback when the deployment has one, an intentional refusal, a request line past the header buffer, a missing static resource and a request whose Panel unit is stopped for the moment it takes to answer appears in none of the managed access or error records, the fixed refusal record, the cover audit, the Stream edge log or the service journal; every window is complete, the refusal record, cover audit and Stream log each grow, the stopped unit answers again, and the case publishes only counts, statuses and boundaries.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PRE-INPUTS",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The operator's install command, run again against the installed host with the ACME contact left out, is refused before the NGINX stop and before any managed path is written: the refusal names the missing input, the host's unit files and digested NGINX configuration are unchanged, and the Panel still answers its documented authenticated calls.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PRE-INPUTS-BAD",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The same command carrying a complete argument list with a malformed ACME contact is refused on that field, quoting the rejected value, while the same unchanged inventory and the same serving Panel are read, so a contract that accepted any non-empty argument cannot pass as input validation.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "SUB-JSON-SHAPES",
        "requirement": "Panel subscription representations",
        "assertion": "/v2ray-json is validated in both served shapes: a list entry as a complete config, and only a bare outbound object wrapped with the minimal runtime wrapper.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Real Subscription Delivery and User-Agent Policy",
    },
    {
        "id": "AIO-REVOKE",
        "requirement": "Real client data-plane verification",
        "assertion": "A subscription is served, updated through PATCH and captured once one real transfer proves the Panel's asynchronous user push reached the node, the documented revoke action rotates the credentials and the subscription path with the old path returning 404, and freshly started engines replaying the pre-revocation payload deliver nothing while the controlled endpoint records none of their request ids.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "AIO-RESTART",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "Restarting the product's own systemd units leaves every declared unit active, the Panel answering the documented authenticated call again inside one bounded deadline, every served outbound carrying a payload to the endpoint before the matrix runs, and both pinned clients transferring a unique payload through every core transport with the installed host as the source.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-IDEMPOTENT",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "The real operator install is executed a second time against the installed target and leaves the Panel inventory — nodes, config profiles, squads, hosts, API tokens, user identities and squad memberships — and the host inventory — systemd unit files, digested NGINX configuration and `/opt/gowave/.env` — unchanged, the credentials file root-owned 0600 and still authenticating, the already served subscription carrying the same credentials and identical bytes for every representation, no duplicate records, every served outbound reaching receiver-confirmed data-plane readiness inside one bounded window with a sanitized readiness summary retained on every outcome, and both pinned clients still transferring payloads independently.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-NEG-DEST",
        "requirement": "Real client data-plane verification",
        "assertion": "One served outbound carries a payload to the permitted public endpoint first, then a payload addressed to the endpoint's private face — which the product's own routing sends to its block outbound — is refused, and the endpoint's record read directly does not contain the prohibited request id.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "AIO-NEG-PORT",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "On the installed host the product's port preflight reports a declared port held by a process outside the managed units as a conflict, does not report 443 held by the product's own NGINX as one, and stops reporting the borrowed port once the foreign listener exits.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-NEG-ACME",
        "requirement": "Fail-closed local ACME test mode",
        "assertion": "The local ACME fixture endpoint is refused without GOWAVE_ACME_TEST_MODE=1, an arbitrary directory URL is refused inside test mode, a CA whose digest does not match the pinned one is refused, and the production ACME directory is still accepted.",
        "topology": ["aio"],
        "promotion_target": "Independent All-in-One acceptance topology",
    },
    {
        "id": "AIO-NEG-DEP",
        "requirement": "Security and network isolation verification",
        "assertion": "With the product's NGINX unit stopped, the public HTTPS surface stops answering from the independent Control Machine while the Panel's loopback API still authenticates, and after the unit is started the same public call succeeds again inside one bounded deadline.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-NEG-PIN",
        "requirement": "Pinned Version Fidelity",
        "assertion": "A floating installer branch, a missing digest, a digest that is not 64 hex characters and an installer whose bytes do not match the configured SHA-256 are each refused, the pinned commit and digest together are accepted, the URL the pin derives names that commit rather than a branch, and the product's own install entrypoint returns non-zero for the floating branch while the node binary and its unit stay byte-identical.",
        "topology": ["aio"],
        "promotion_target": "Pinned Version Fidelity",
    },
    {
        "id": "AIO-PRESTART-WINDOW",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "With the Node's start held open after the unit is up and before the installer returns, a foreign container on the host's own network is refused on the Node API port while loopback still accepts, the host's own tables carry the deny, and the install finishes once the stall is removed.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-CHANNEL-NOOP",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "The channel command invoked for the channel the host is already on reports that nothing changed, exits successfully, and takes no snapshot, rewrites no environment file or journal, and leaves the Panel process in place, so a repeated lifecycle call is a no-op rather than a restart.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-CHANNEL-ROLLBACK",
        "requirement": "Signal-Safe and Verifiable Transaction Compensation",
        "assertion": "A channel switch whose restarted Panel cannot start is undone from the snapshot taken before it: the binary, database, frontend, environment, state.json, NGINX tree and ACME lineage come back identical to the pre-switch state after each was overwritten, the journal ends ROLLED_BACK rather than staying at APPLYING, and the restored installation authenticates its administrator, preserves every client identity and squad membership without duplicates, serves identical bytes for every subscription representation, and carries a payload through every served outbound of both pinned clients.",
        "topology": ["aio"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "AIO-INTERRUPT",
        "requirement": "Failure injection and recovery",
        "assertion": "An operator killed with SIGKILL while its channel switch is in the product's APPLYING state leaves a documented recoverable state: the journal still validates and names that in-progress transaction with the snapshot it took, the mutation lock is free, the switch never printed its success line, and the supported `recover --boot-files` entrypoint rolls that very snapshot back to the pre-switch channel, the journal ends ROLLED_BACK, and the Panel comes back active, authenticates its administrator, preserves client identities and squad memberships without duplicates, serves identical subscription bytes, and carries a payload through both pinned engines.",
        "topology": ["aio"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "AIO-CHANNEL-DEV",
        "requirement": "All-in-One Panel VPS Installation Verification",
        "assertion": "The documented stable-to-dev transition is a snapshot, an environment rewrite and a restart: the journal ends COMMITTED with the target channel recorded, exactly one snapshot holds the pre-switch tree, the Panel answers its health route, authenticates its administrator, preserves client identities and squad memberships without duplicates and serves identical bytes for every representation, both pinned clients transfer a payload through every served outbound, and the guarded dev-to-stable direction is still refused without --force and changes nothing.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-DOMAIN-CHANGE",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "After the operator's own `domain-change` on an installed All-in-One host, state.json records the new panel and REALITY domains, every owned Panel Host record and the compiled profile name them, `gowave-auto.sh user links` hands out subscription links for the new Panel domain, administrative login works, user identities and squad memberships plus Host/profile/node identities are preserved without duplicates, the served subscription keeps the previous entries without duplicate remarks, the journal ends COMMITTED naming the identity it replaced, and the pre-change snapshot carries that identity with the Host and profile records the rename may rewrite. The regenerated Panel vhost still serves the new Panel name and certificate, keeps XHTTP and (for packs 3/4) WS/Trojan-gRPC transport locations with `client_max_body_size 0`, maps the new REALITY name to the mode-specific loopback backend, and preserves the Vision stream route and fallback vhost only when the state carries a Vision domain; `nginx -t` passes.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-DOMAIN-CHANGE-NEG",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "A rename whose Panel cannot be read exits non-zero without the success sentence and leaves state.json and `user links` on the pair they held, and a rename whose restarted Panel cannot start is rolled back with the journal at ROLLED_BACK and state.json, the owned Host records, the compiled profile and `user links` all back on the pair the host held, with administrative login, user identities and squad memberships, Host/profile/node identities and the previous subscription bytes restored without duplicates and neither attempted pair left in its records.",
        "topology": ["aio"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "AIO-FAULT-DISK",
        "requirement": "Failure injection and recovery",
        "assertion": "A backup store that cannot hold the archive fails loudly and publishes nothing: no archive-shaped or partial file appears in the store, the Panel, its database, the frontend, state.json, the NGINX and ACME trees and the health route are unchanged by the failed write, and after the fault is removed the same operator command publishes a mode-0600 archive that the product's own preflight validator accepts.",
        "topology": ["aio"],
        "promotion_target": "Lifecycle recovery acceptance",
    },
    {
        "id": "AIO-FAULT-PANEL",
        "requirement": "Failure injection and recovery",
        "assertion": "With gowave.service stopped, NGINX keeps answering on 443 for the Panel's own name and its routes return the gateway error rather than a Panel or subscription response, the data plane the node already configured still carries a payload through every served outbound, no operator-owned file or database row moves while the unit is down, and starting it again restores the health route and serves the same client inventory and byte-identical representations.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "AIO-FAULT-XRAY",
        "requirement": "Failure injection and recovery",
        "assertion": "Killing the core the node runs with SIGKILL is answered by gowave-node itself: a replacement core appears inside gowave-node.service's own cgroup within the deadline, the node's MainPID, ActiveEnterTimestamp and restart counter are unchanged, no unit of its own supervises a core, the operator-owned tree is untouched, and every served outbound carries a payload again afterwards.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "AIO-FAULT-LATENCY",
        "requirement": "Failure injection and recovery",
        "assertion": "Adding a netem delay to every interface of the installed host degrades but does not break it: the Control Machine's own request time rises by at least the injected delay while the Panel still answers 200 and every served outbound still carries a payload, removing the delay returns the request time to its baseline, and the operator-owned files, database integrity and units are unchanged throughout.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "NGX-05",
        "requirement": "NGINX SNI Routing and REALITY Cover Verification",
        "assertion": "On every role the product installs, the generated NGINX tree passes `nginx -t`, its dump carries that role's own server name and its ssl_preread SNI routing, the product's managed ACME deploy hook does not reload NGINX when an invalid snippet makes `nginx -t` fail — leaving the panel, its nodes and the 443 listener untouched — and the same hook does reload it, without replacing the panel, once the snippet is removed.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "TLS-01",
        "requirement": "NGINX SNI Routing and REALITY Cover Verification",
        "assertion": "On every role the product exposes over HTTPS, an independent client that trusts only the fixture CA completes a TLSv1.3 handshake whose certificate names exactly that role's domain, is inside its validity window with renewal headroom, and chains to the issuing CA; the same client still negotiates TLSv1.2, is refused when it pins TLSv1.1, and fails chain verification when the CA is withheld — while the role's generated vhost states its protocol list itself instead of inheriting the distribution default.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "COVER-01",
        "requirement": "NGINX SNI Routing and REALITY Cover Verification",
        "assertion": "From an independent Control Machine, the cover listener answers the cover domain, the REALITY name without REALITY authentication and an SNI the stream map does not list with the same rendered cover site; the verified www alias presents a certificate naming it and redirects to the apex instead of serving a second copy. Every route refuses every path the panel vhost serves — /api/, /api/sub/, /api/nodes, /api/auth/login, /xhttp-down/, /ws, /trojan-grpc and the scanned /metrics and /server-status — with that site's own 404 document rather than any management response, while the Panel's management surface still authenticates over loopback and refuses an anonymous /api/nodes call on its own name. An HTTP-01 token placed in the webroot is served with 200 by both cover names over plain HTTP, so the challenge path is not redirected to HTTPS.",
        "topology": ["aio"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "ACME-01",
        "requirement": "Global Certbot Deploy Hook Ownership",
        "assertion": "On the installed host the certificate serving the Panel domain was issued during this run by the pinned ACME directory, Certbot's own renewal record names the webroot method and that webroot, a token written into the webroot is fetched through the product's port 80 vhost from an independent client, and a forced renewal performs an HTTP-01 challenge and yields a new serial whose leaf the independent client receives after the product's deploy hook reloads NGINX without replacing the panel.",
        "topology": ["aio"],
        "promotion_target": "Global Certbot Deploy Hook Ownership",
    },
    {
        "id": "ACME-02",
        "requirement": "Global Certbot Deploy Hook Ownership",
        "assertion": "With the port 80 challenge webroot closed to the validator, and again with the pinned directory unreachable from the host, a forced renewal exits non-zero, quotes its own cause, leaves the installed serial, notBefore and archive count unchanged, and keeps serving the working leaf to an independent client; once each outage is removed the same forced renewal issues a new serial whose leaf the client then receives.",
        "topology": ["aio"],
        "promotion_target": "Global Certbot Deploy Hook Ownership",
    },
    {
        "id": "DNS-01",
        "requirement": "Preflight SSH Trust and DNS Verification",
        "assertion": "From the installed host's own resolution path and from an independent Control Machine, a name that publishes only an A record is answered with exactly that address and never with an AAAA, and a name that publishes only an AAAA is answered with exactly that address and never with an A, with the fixture publishing the TTL the zone declares; the fixture's own query log names each vantage's source address asking that question, an unknown name inside the zone is refused with NXDOMAIN and resolves to nothing, a record changed under a short TTL is answered with the new address within that record's lifetime instead of being served from a stale cache, and a wrong or about-to-expire answer is served exactly as published rather than repaired — after which the installed zone is restored and serves the installed names again.",
        "topology": ["aio"],
        "promotion_target": "Preflight SSH Trust and DNS Verification",
    },
    {
        "id": "NGX-COVER-DERIVE",
        "requirement": "Cover site and certificate lineage",
        "assertion": "No role derives a cover domain. The Panel's is the name the deployment selected: its decision echoes no selection, the selected apex only when that apex resolves to the host itself, refuses the Panel's own name as a conflict and a value that is not a fully qualified domain name as such, and refuses an apex whose records do not resolve here while naming them; its rendered cover claims the apex pair exactly when its own resolver points there and never carries the first-two-label derivation. A Node owns no apex at all: the payload it is installed from defines none of the four decision functions, and its cover vhost names only the cover name its site was rendered for.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "NGX-COVER-SITE",
        "requirement": "Cover site and certificate lineage",
        "assertion": "The rendered cover site is a complete branded site: every template document is present, the brand is derived from the apex's second-to-last label and appears in the front page's title, header and footer, no document keeps a template placeholder, no document names the panel, its API routes or the loopback cover listeners, and an independent client fetching every page and every asset the pages reference from the apex receives byte-identical copies of the files the host rendered with the MIME type NGINX assigns each asset kind.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "NGX-COVER-ROUTE",
        "requirement": "Cover site and certificate lineage",
        "assertion": "On both roles the running stream map sends the cover domain and www.<apex> to the loopback listener 127.0.0.1:9443 — and no other name to it — while every VPN and panel name keeps its own local port and an unmatched SNI falls back to the node's own REALITY listener; the cover socket is bound to 127.0.0.1 only and refuses a real TCP connection from both client networks that reach 443 on the same host, and an independent client receives the rendered cover page from the apex and from the REALITY name without REALITY authentication, while www.<apex> presents the same installed lineage and redirects to the apex; the lineage's SAN list names both cover names.",
        "topology": ["multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "MN-NODE-EDGE",
        "requirement": "Cover site and certificate lineage",
        "assertion": "The Node's public 443 is read twice — where the host keeps it and where a client meets it: the primary vhost names only the primary name, serves the rendered cover root with the brand's own 404 page and declares exactly one `/api/` refusal beside its XHTTP transport location plus WS and Trojan-gRPC only in packs 3–4 (so packs 1–2 have no such locations or 10002/10003 listeners; compat handlers also overwrite client address headers with `$remote_addr`), the cover vhost carries the site and no location at all, and the Vision vhost exists exactly when the deployment names one, while the stream map sends each configured name to its own loopback port and no name straight to 9443; an independent client fetching the primary name receives the Node's own front page and every asset it references byte for byte with the MIME type NGINX assigns, an unknown path and the scanned /metrics and /server-status are answered by the site's own 404 document, and the four management paths are closed without any HTTP status; the same client still receives the cover page and the closure while sending the Panel's name in its Host header, over a certificate that names the SNI it asked for and never that header, and a handshake with no SNI at all and an SNI the product never configured both end on the cover site over the REALITY lineage; a malformed ClientHello is answered by a closure or a TLS alert and never by an HTTP response, and public 443 still serves the site afterwards.",
        "topology": ["multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "NGX-COVER-UNRESOLVED",
        "requirement": "Cover site and certificate lineage",
        "assertion": "When the apex or www.<apex> does not resolve to the host IPv4, the operator refuses before issuing the lineage and leaves no partial cover or stale sites-enabled entry.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "NGINX SNI Routing and REALITY Cover Verification",
    },
    {
        "id": "NGX-NODE-ACME80",
        "requirement": "Cover site and certificate lineage",
        "assertion": "A Node install or reconfiguration keeps its port 80 ACME vhost reachable so renewal retains a working HTTP-01 path.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "TLS-VERIFY-ANCHORS",
        "requirement": "Private test CA trust for both client engines",
        "assertion": "Every Xray TLS outbound carries the fixture CA through tlsSettings.certificates with usage verify, and removing the anchor turns the case into a chain-verification failure.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-BACKUP",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "Both archive types are produced through the operator's own interface — --type panel on Panel and --type node on Node — as mode-0600 Format v1 archives whose actual contents match their documented allowlists: the Panel archive carries the database, environment, NGINX vhosts, the complete certificate lineage and run state with every declared checksum present and no binary, while the Node archive carries its required environment file plus only the allowlisted geodata and manifest files when present, and the product's own validator accepts both.",
        "topology": ["multi-node"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "MN-BACKUP-VOL",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "Both unencrypted archives are written into a /var/backups/gowave that is a run-owned Podman volume of its own — a filesystem distinct from the container's root, owned by root at mode 0700 with exactly one mount entry and carrying the run's cleanup label — each role's archive lands on that volume at mode 0600, and the run's artifact tree holds no gzip stream, no file named or suffixed as an archive, and no line carrying a private key or secret-bearing variable, so the volume's removal by label during cleanup leaves nothing behind.",
        "topology": ["multi-node"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "MN-BACKUP-BAD",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "An archive the product did not write, or wrote incompletely, is refused by the product's own restore on the role it names — truncated, garbage, checksum-mismatched, missing a member its manifest declares, missing the member its type requires, and of the wrong type are each rejected with their own message and no traceback, while the untouched archives of both roles still pass the 15-point preflight; every refusal leaves Panel's unit state, NGINX, environment and database bytes and snapshot count, and the Node's environment digest and unit, exactly as they were, so a partially applied restore can never be mistaken for a refused one.",
        "topology": ["multi-node"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "MN-RESTORE",
        "requirement": "Lifecycle recovery acceptance",
        "assertion": "A Panel archive and a Node archive, both written by the product, are restored by the product's own restore command onto a clean compatible target whose Panel environment, NGINX configs, ACME lineages, state.json and credentials file and whose Node environment and geodata files were wiped while the compatible binaries and units stayed and the source Panel database was replaced by a fresh placeholder database holding no source tables: the operator then restores the credentials file and administrative login works, a client created through the Panel API and then deleted comes back with its identity and squad rights, the inventory and the exact bytes of every representation it was served come back without duplicates, the Node's environment and geodata files return to the bytes the archive captured with its unit active, the seeded `localEgressIp` and `nodes[].egressIp` fields in Panel `state.json` return unchanged, and both nodes reconnect and carry data-plane payload through every served outbound afterwards, proving the restore does not depend on leftover files from the original installation. Damaged archives are refused before touching the working system with unchanged unit, NGINX, environment, database bytes and snapshot count.",
        "topology": ["multi-node"],
        "promotion_target": "Signal-Safe and Verifiable Transaction Compensation",
    },
    {
        "id": "MN-LOCK",
        "requirement": "Pair-Wide Run Locking",
        "assertion": "While one runner holds both hosts, a second runner is refused before either host is modified with a sentence naming the held lock path, keeps no lease, and leaves the owner's published leases — run id, host address, live holder pid and token — exactly as they were; the lock file outlives its holder, so after the owner releases a fresh runner acquires both hosts with different tokens, the product's own `validate_mutation_lease` accepts the new holder's lease and refuses the released holder's, which is what distinguishes a held lock from a lock file that merely exists.",
        "topology": ["multi-node"],
        "promotion_target": "Pair-Wide Run Locking",
    },
    {
        "id": "MN-LOCK-LOSS",
        "requirement": "Pair-Wide Run Locking",
        "assertion": "A lock-holder session lost on either host fails closed: the runner stops reporting the pair as held, gates every mutating phase as `INCOMPLETE` with a refusal naming the phase and the loss while a read-only phase is still allowed to report, a contender that wins the freed host releases it when the other host refuses instead of holding half the pair, and resumption is a reacquisition of both locks — a new token, the terminated holder's lease refused by the product's own validator, the reacquired one accepted.",
        "topology": ["multi-node"],
        "promotion_target": "Pair-Wide Run Locking",
    },
    {
        "id": "MN-LOCK-PATH",
        "requirement": "Shared Mutation Lock Across All Management Entry Points",
        "assertion": "An unsafe lock path is refused rather than followed, replaced or removed: a lock file that is a symlink, a directory, a FIFO, a group- or world-accessible file, or a file owned by another user, and a lock directory that is a symlink, each stop the acquisition before either host is modified with a refusal naming that object; every refused object is still the object it was — same kind, mode, owner, inode and link target — the lock directory is a real directory again afterwards, and the same pair acquires both hosts once the path is restored.",
        "topology": ["multi-node"],
        "promotion_target": "Shared Mutation Lock Across All Management Entry Points",
    },
    {
        "id": "MN-LOCK-CLI",
        "requirement": "Shared Mutation Lock Across All Management Entry Points",
        "assertion": "While the run holds both hosts, the shipped management commands — `install`, `node add`, `node rollback`, `node reapply`, `domain-change`, `channel`, `uninstall` and `backup restore` — each exit nonzero with the lock's own sentence naming the canonical path and without printing the sentence they print once they are past the lock, so a command that kept a private lock or took none could not pass; the Panel's environment, state, NGINX configuration and unit files keep their digests, `/run/lock` still holds exactly the protocol's two files, the holder's own session survives every refusal, and the Node's canonical lock file is the one the run holds.",
        "topology": ["multi-node"],
        "promotion_target": "Shared Mutation Lock Across All Management Entry Points",
    },
    {
        "id": "MN-LOCK-NESTED",
        "requirement": "Shared Mutation Lock Across All Management Entry Points",
        "assertion": "A child command handed the run's own lease is accepted in both transports the product supports — the environment and the `GOWAVE_LEASE:` stdin line — while a child with no lease is refused by the lock, the parent's holder session is still alive afterwards, the published lease is byte-identical, the host's digests are unchanged and the lock is still held; a lease from a released holder and a lease replayed from a terminated holder are both refused as invalid or stale with a nonzero exit, and the terminated holder's token is rejected by the product's own validator.",
        "topology": ["multi-node"],
        "promotion_target": "Shared Mutation Lock Across All Management Entry Points",
    },
    {
        "id": "RUNID-01",
        "requirement": "Durable Run State for Partial CLI Modes",
        "assertion": "A run id containing `..`, a path separator, an encoded separator, a NUL byte, only dots, an empty string, a leading dash, more than 64 characters, or naming a symlinked component is refused by the product's own validator with the rule it broke before any directory is created, while the printed shape, one character, 64 characters and names with dots and dashes are accepted and resolve to a directory named strictly below the artifact root that validation does not create; the CLI's own source order places that validation before it creates the artifact directory and before it opens an SSH client.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Durable Run State for Partial CLI Modes",
    },
    {
        "id": "RESUME-01",
        "requirement": "Durable Run State for Partial CLI Modes",
        "assertion": "A run state written by the product's own writer at mode 0600 is read back by its own reader, and the resume gate accepts a phase whose prerequisites all reported PASS while refusing another run id, another repository commit, another non-secret configuration identity, a phase that already has a terminal result, and each phase whose prerequisite is not PASS, each with a sentence naming the reason; teardown is refused without both preflight baselines; the baseline comparison reports drift on a host that grew a GoWave directory, started listening on a required port or lost a required tool, tolerates the volatile fields no gate reads, and the runner re-collects it before it copies the repository to the Panel.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Durable Run State for Partial CLI Modes",
    },
    {
        "id": "PODNET-PANEL-ADDR",
        "requirement": "Podman-only Panel address selection for Node provisioning",
        "assertion": "The real node add path uses the validated private Panel address on the run-scoped network, Node observes that source, and the override is rejected without the explicit opt-in or when the address is not assigned to Panel.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "NODE-06",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "The config the Remote node actually applied is the one the Panel assigned to it, read from the Node's own internal get-config route or from the runtime file a release writes: every declared inbound matches on tag, protocol, port, transport, and security layer, the applied config carries the node's own API inbound and StatsService and declares outbounds, the runtime directory is 0700, whichever file carries the config or the token that returns it is 0600, and the settings file is private.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "ACME-REJECT-ARB",
        "requirement": "Fail-closed local ACME test mode",
        "assertion": "Arbitrary ACME directory URLs are rejected by Panel and Node both outside and inside the test-only opt-in; only the pinned fixture endpoint and the Let's Encrypt allowlist are accepted.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Global Certbot Deploy Hook Ownership",
    },
    {
        "id": "GATE-BUDGET",
        "requirement": "Pre-push and pull-request acceptance gate",
        "assertion": "A run that exhausts the declared runtime budget before every case executed reports INCOMPLETE naming the unexecuted cases and cannot be converted into PASS.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Result Status Semantics",
    },
    {
        "id": "GATE-STATUS",
        "requirement": "Result Status Semantics",
        "assertion": "A run in which two of the runtime cases fail reports overall FAIL and names both in result.json; a run whose runtime cases all came back INCOMPLETE reports INCOMPLETE and marks none of them FAIL; a Vision-enabled run names its failing core and Vision cases in result.json and junit.xml; a skipped case beside a passing one is not green; and every report carries the schema, run id, revision, start, duration, cases and overall the suite promises.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Result Status Semantics",
    },
    {
        "id": "GATE-TEARDOWN",
        "requirement": "Teardown Policy Enforcement",
        "assertion": "`TEST_TEARDOWN_POLICY=DESTROY` and an invented policy are refused by configuration preflight before any host is read, naming the value and the policies v1 has; `PRESERVE` reports `PASS` while reading no host and restates no test outcome; every declared `RESTORE_SNAPSHOT` precondition is refused — a missing snapshot ID, hook path or digest, a relative, symlinked, absent, non-executable, group-writable or foreign-owned hook, a malformed digest — and a hook whose bytes changed after preflight is refused at execution; the request the hook receives on stdin is executed as its own program with no arguments and carries `schema_version: 1`, `action: \"restore\"`, the run id and one `panel`/`node` object per host with its address and snapshot ID, while an answer missing the version, missing a host object, reporting a host unrestored or naming another ID is refused; a conforming hook with matching baselines reports `INCOMPLETE` with the baseline comparison matched and the pair-lock and ownership comparisons still unimplemented, a differing baseline is `TEARDOWN_FAILED` naming the field, and a hook that times out, exits nonzero or answers non-JSON, a host that comes back unclean, are `TEARDOWN_FAILED`, which the contour's own report writes as a JUnit error beside a passing acceptance case.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Teardown Policy Enforcement",
    },
    {
        "id": "GATE-COVERAGE",
        "requirement": "Coverage completeness and error paths",
        "assertion": "An unmapped behavior, a behavior covered only on its happy path, or a case mapped to no behavior fails the coverage audit with the item named.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Result Status Semantics",
    },
    {
        "id": "GATE-PREPUSH",
        "requirement": "Pre-push and pull-request acceptance gate",
        "assertion": "The documented pre-push entrypoint runs both topologies with pinned fixtures and no live credentials; driving its real CLI over a fixture checkout shows the failing topology blocks the push, the remaining topology is not run, a matrix-budget overrun is blocked, a finished suite without a valid result/v2 is blocked, a green pair passes with its record, and every verdict is written to the run record.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Result Status Semantics",
    },
    {
        "id": "GATE-DIVERGENCE",
        "requirement": "Live scenario parity",
        "assertion": "A live scenario without a catalog entry, a live-parity case executed by only one suite, or a topology count departing from 8/10 and 16/18/20 fails the divergence guard.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Result Status Semantics",
    },
    {
        "id": "MN-REVOKE",
        "requirement": "Real client data-plane verification",
        "assertion": "A cluster client's subscription is served and captured once both nodes' tuples have carried a payload from their own egress addresses, the documented revoke action rotates the credentials and the subscription path with the old path returning 404, and freshly started engines replaying the pre-revocation payload deliver nothing through either node while the controlled endpoint records none of their request ids.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-OUTAGE",
        "requirement": "Failure injection and recovery",
        "assertion": "A subscription captured while the cluster is healthy carries a payload through the Node, `systemctl stop gowave-node.service` on the Node is observed by the Panel as that node offline while the Panel stays connected and still delivers, the same captured payload is refused through the Node, and after the unit is started again the node reconnects with its control plane established and the same subscription transfers through the Node once more.",
        "topology": ["multi-node"],
        "promotion_target": "Negative Scenario and Fault Injection Tests",
    },
    {
        "id": "MN-RESTART",
        "requirement": "Failure injection and recovery",
        "assertion": "`systemctl restart gowave-node.service` on the Node starts a new node process, leaves the unit active, and leaves the Panel's registry record unchanged in uuid, endpoint, assigned inbounds and recorded version with the node connected again, and the subscription captured before the restart transfers through the Node without a client re-import or a resync.",
        "topology": ["multi-node"],
        "promotion_target": "Negative Scenario and Fault Injection Tests",
    },
    {
        "id": "MN-SSHKEY",
        "requirement": "Preflight SSH Trust and DNS Verification",
        "assertion": "Through the controller's own remote-finalize SSH operation, a known_hosts entry holding a key that is not the Node's is refused by OpenSSH host-key verification before the remote command runs, and after the Node rotates its host key the stale pin is refused the same way while re-pinning the new key lets the same command run and take its observable effect.",
        "topology": ["multi-node"],
        "promotion_target": "Preflight SSH Trust and DNS Verification",
    },
    {
        "id": "MN-SSH-DOWN",
        "requirement": "Failure injection and recovery",
        "assertion": "With `ssh.service` stopped on the Node, the controller's remote-finalize operation is refused by the transport before the remote command runs, naming the connection failure rather than host-key verification, while the Node's node unit stays active and the same captured subscription still carries a payload from the Node's own data address; starting the daemon again lets the very operation that was refused run and remove the planted snapshot.",
        "topology": ["multi-node"],
        "promotion_target": "Negative Scenario and Fault Injection Tests",
    },
    {
        "id": "MN-VISION",
        "requirement": "Independent Optional Vision Domains",
        "assertion": "In each of the four per-node Vision combinations, every node is checked against its own Vision domain alone: a configured node declares exactly one Vision inbound and one disabled-free Panel host bound to it under its own name, holds a certificate covering that name that renews from this run's ACME directory, routes the name to its Vision inbound and runs that inbound in its applied config; an unconfigured node has none of those under its own name, so swapping the two nodes' Vision configuration fails. The configuration the run was given is also written as a document and read back through the live runner's whitelist parser: each of the two optional fields survives unchanged, and the endpoint total the parsed answer produces is the total the Panel declares across its nodes.",
        "topology": ["multi-node"],
        "promotion_target": "Independent Optional Vision Domains",
    },
    {
        "id": "VIS-CONFIG",
        "requirement": "Independent Optional Vision Domains",
        "assertion": "All four Vision combinations — neither, Panel only, Node only, both — are accepted by the whitelist parser and each optional field is restated exactly as configured, including an absent one staying absent; eight duplicate classes are refused, each naming what collided: the two Vision names equal, a Vision name repeating the Panel or Panel REALITY name, a Vision name repeating the Node or Node REALITY name, the Panel Vision name taking the Node's name, the Node Vision name taking the Panel name, and the same name in two letter cases; and the runner itself, given the same duplicate, exits nonzero reporting a configuration parse error and creates no run directory, so the refusal precedes any host being read.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Independent Optional Vision Domains",
    },
    {
        "id": "VIS-GATE",
        "requirement": "Independent Optional Vision Domains",
        "assertion": "The Vision port set (8444 and 9444) is owed only by the host whose own Vision domain is configured: with both hosts holding both ports, the configured Panel is refused naming 8444 and the unconfigured Node is accepted, the reverse holds with only the Node configured, both are refused when both are configured, and neither is refused when neither is — while a run in which only the unconfigured host holds the two ports reports PASS, and a host exempt from the Vision ports is still evaluated against the default set and refused when it holds 443.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "Independent Optional Vision Domains",
    },
    {
        "id": "MN-ARGV-OBSERVER",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": (
            "The Panel traces its own dispatch of `gowave-auto.sh node add` with "
            "`strace -f -v -s 32*PAGE_SIZE -e trace=execve,execveat`, and before that "
            "trace is read the observer proves on the same host that a sentinel after "
            "byte 32 of an argument survives in both an `execve` and an `execveat` "
            "record while the same argument under `-s 32` is cut and reported as "
            "truncated, and that a 128-element argv arrives in order with its sentinel "
            "last and no omission marker; the dispatch trace then counts as complete "
            "only if every argv vector is whole, holds the SSH client's own exec "
            "record and carries no `SECRET_KEY` in raw or encoded form in any argv, "
            "and the file is removed on the Panel so the `envp` strace printed never "
            "leaves that host."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "AIO-AUTH-NEG",
        "requirement": "Failure injection and recovery",
        "assertion": (
            "The Panel's own gate refuses four credentials it did not issue — an "
            "expired token signed with the Panel's real secret, a token signed with a "
            "foreign key, an unsigned `alg: none` token, and a correctly signed token "
            "naming an administrator record that does not exist — each answered 401 "
            "with the middleware's own `Unauthorized` body and no traceback, while the "
            "token the documented login issued still reads the same route before and "
            "after; the signing key is read from the Panel's environment and never "
            "printed, and the issued token's payload names an `ADMIN` subject."
        ),
        "topology": ["aio", "multi-node"],
        "promotion_target": "Negative Scenario and Fault Injection Tests",
    },
    {
        "id": "MN-DUP-ADD",
        "requirement": "Failure injection and recovery",
        "assertion": (
            "The operator's `gowave-auto.sh node add` run for a name `state.json` already "
            "holds at another address exits nonzero with the existing-name refusal, names "
            "the address the record holds, and prints no traceback, and the state file's "
            "bytes, the committed recovery journal's bytes and the Panel's node, profile, "
            "squad, host and token inventory are what they were before the attempt, so the "
            "refusal came from `state.json` before the Panel client was constructed rather "
            "than after a partial registration. The same name at the address the record "
            "already holds is the same node answering again and is accepted on purpose: the "
            "wizard's per-node retry re-enters exactly that call, and the throwaway pin the "
            "case writes for the second address is removed again."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Negative Scenario and Fault Injection Tests",
    },
    {
        "id": "MN-ENV-CONTRACT",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": (
            "A Node onboarded through the environment contract "
            "(GOWAVE_NODE_NAME, GOWAVE_NODE_IP, GOWAVE_NODE_DOMAIN, GOWAVE_REALITY_DOMAIN, "
            "GOWAVE_SSH_USER, GOWAVE_SSH_PORT, GOWAVE_VISION_DOMAIN) instead of positional "
            "arguments is registered by the Panel, appears in the Panel with the correct "
            "endpoint, and reports as connected."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "PO-INSTALL",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": (
            "The real operator runs its documented `install --panel-only` command on a "
            "clean supported systemd host, exits successfully, and the Panel it installs "
            "reports the version this deployment configured — a Panel-only install has no "
            "Node and no core to ask, and their absence is asserted by the host case "
            "rather than reported here as a probe that could not run."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-INSTALL-WIZARD",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": "On a clean Panel server and a clean Remote node, the verified runtime is delivered by the bootstrap. The terminal installation logs in with the issued credentials, registers only the Remote node and delivers default-user traffic through each enabled Xray and Mihomo tuple without installing a local node.",
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-HOST",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": (
            "The installed host is a Panel and a cover site and nothing else: "
            "`gowave.service`, `nginx.service` and `fail2ban.service` active, no "
            "`gowave-node.service` unit file, no listener on 8443 or 8444, no `rw-core` or "
            "`xray` process, no node binary on disk, the Panel listening on "
            "127.0.0.1:3000 and NGINX publicly on 443, `nginx -t` accepting the rendered "
            "configuration, the credentials file `600 root root` holding the three "
            "documented keys, exactly two certificate lineages (the Panel and the "
            "cover name), a public handshake for each, and a cover that answers with "
            "the static site rather than any product content."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-API",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": (
            "The Panel API, reached with the credentials the install wrote, reports the "
            "state a Panel-only install ends in: the documented login answers 200, hosts, "
            "nodes, config profiles and internal squads are all empty, the default user is "
            "served with a shortUuid and at least one scoped API token exists, while "
            "`state.json` names `installationMode: panel-only` at `schemaVersion: 2`, "
            "holds an empty node array and carries none of the local-node fields a "
            "traffic-plane deployment would own."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-SQUAD",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": (
            "The first `gowave-auto.sh node add` after a Panel-only install succeeds and "
            "leaves the identifier it resolved in `state.json`, one internal squad named "
            "`Default MVP Squad` that allows at least one inbound, one host record per "
            "matching inbound whose `ALLOW_ONLY` squad list names exactly that identifier, "
            "and the registered Node as the Panel's only node — the state a later "
            "subscription depends on, because a host record carrying no squad grants "
            "access to none."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-SQUAD-REFUSED",
        "requirement": "Independent Panel-only acceptance topology",
        "assertion": (
            "A host record whose squad list carries a null entry never becomes the "
            "operator's own grant: the same payload carrying the real squad is accepted "
            "first and removed again, so the answer is attributable to the null entry "
            "rather than to the payload shape, and the Panel either refuses the null-squad "
            "post and leaves the host count unchanged, or stores a record that does not "
            "name the identifier `state.json` resolved — after which the probe removes "
            "what it created and the count returns to where it started."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "PO-FIREWALL",
        "requirement": "Security and network isolation verification",
        "assertion": (
            "A Panel-only host has no Node API to expose: its applied rules carry no allow "
            "for port 3002 and no listener binds it, and the shipped renderer asked for "
            "that port and for a port the install never uses answers with no node port at "
            "all, so no port number can invent one. The SSH ports the helper discovers on "
            "that host stay reachable from every source, and the same decisions are read "
            "back after `systemctl restart ufw.service`, the unit a boot runs, with the "
            "unit still enabled."
        ),
        "topology": ["panel-only"],
        "promotion_target": "Independent Panel-only acceptance topology",
    },
    {
        "id": "FW-05",
        "requirement": "Security and network isolation verification",
        "assertion": (
            "On the All-in-One host the local Node's port is denied to every source with no "
            "source-scoped allow beside it, so the Panel reaches it over loopback and nothing "
            "else does; every SSH port the shipped helper discovers on that host stays "
            "allowed to every source; the declaration the same helper renders for the "
            "installed port matches the rules that were applied; the IPv6 half is required "
            "whenever the kernel offers an address; and the identical decisions are read "
            "back after `systemctl restart ufw.service` with the unit still enabled. The "
            "All-in-One installs 3002 and offers no non-default port, so that half is "
            "reported not applicable rather than rendered and called installed."
        ),
        "topology": ["aio"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "FW-06",
        "requirement": "Security and network isolation verification",
        "assertion": (
            "The pair's two rule sets answer one question: the Panel denies its local Node "
            "port to every source, and the Node grants that port to exactly the Panel "
            "address it was registered with and to nobody else. The shipped renderer asked "
            "for the Node's installed port and for a port the run never used answers with "
            "the same source-scoped grant and the same deny — the deny after the grant, so "
            "the one permitted source still connects — and both hosts keep every discovered "
            "SSH port public, mirror the decision on IPv6 where the kernel offers it, and "
            "read the same decisions back after the unit a boot runs re-applies them, still "
            "enabled."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "PRE-PROXY-CIDR",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "A requested name that resolves to an address inside the dated Cloudflare CIDR snapshot is refused before any certificate request: the preflight check names the domain, the proxied address, and the CIDR it falls in, and HTTP-01 is not attempted. An override GOWAVE_PREFLIGHT_ALLOW_PROXIED=1 is honoured, and an unresolvable name is likewise refused with the resolution failure named.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PRE-PROXY-CIDR-OVERRIDE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "A name that resolves to a Cloudflare proxy address is accepted when GOWAVE_PREFLIGHT_ALLOW_PROXIED=1 is explicitly set, recording the operator's decision to continue despite the proxy. The same DNS check passes, and the policy layer allows the request through.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "TLS-LINEAGE",
        "requirement": "Explicit ACME Endpoint Selection and Certificate Lineage Isolation",
        "assertion": "A repeated install adopts an existing suffixed ACME lineage (e.g. panel.example.com-0001) that covers the panel domain instead of creating a second lineage: select_acme_lineage returns the adopted lineage's live directory, prints the adoption message, and the same tree answers the same way on a second call.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "TLS-LINEAGE-BAD",
        "requirement": "Explicit ACME Endpoint Selection and Certificate Lineage Isolation",
        "assertion": "An expired lineage or a lineage from a mismatched ACME directory is not adopted by select_acme_lineage: the function returns empty stdout and prints a refusal message naming the expiry or directory mismatch.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "FAIL-STEP",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The ERR trap with CURRENT_STEP prints a located failure naming the step, the failing command and its status, prints it exactly once, and exits with the step's status; a step that succeeds prints no report.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PANEL-ASSET-VERIFICATION",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "A release asset is checked against SHA256SUMS before the next URL is tried; a mismatched asset aborts without falling through, the binary is not left behind, and no release API fallback occurs.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PINNED-INSTALLER-HOSTS",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The commit is tried on GitHub first and jsDelivr second; the order is fixed and the environment variable GOWAVE_NODE_INSTALLER_COMMIT selects the exact commit.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "CLEANUP-RUN-LABEL",
        "requirement": "Safe isolation and cleanup",
        "assertion": "Against a real rootful Podman store the real stale-run reclaim removes containers, volumes and networks of an old run of this suite, keeps a young run and the current run, and drops a built image tag only when no container still uses it; foreign and unreadable-age resources are never reported or removed.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "CLEANUP-FOREIGN",
        "requirement": "Safe isolation and cleanup",
        "assertion": "A real foreign container, volume and network, a resource of the current run even with an old timestamp, and a run-label resource whose started label cannot be read all survive the real stale-run reclaim untouched and are absent from its report.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "NONROOT-REFUSAL",
        "requirement": "Pre-push and pull-request acceptance gate",
        "assertion": "The documented pre-push gate refuses an unprivileged invocation with exit 2 and names the root command before starting a suite or claiming a pass, while the same non-root process still passes the static --list and catalog self-checks.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "REACH-OPT-IN",
        "requirement": "Security and network isolation verification",
        "assertion": "On a real terminal the shipped reachability gate sends zero requests when disabled, without a terminal, when declined, or for an unassigned country; an accepted pre or post check sends exactly DNS/ICMP or DNS/ICMP/HTTPS on port 443 with the chosen country, asks consent and country once across two nodes, and the unreachable menu returns continue, skip or stop only from a real answer.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "REACH-PROVIDER",
        "requirement": "Security and network isolation verification",
        "assertion": "The shipped reachability client reaches a real HTTPS provider fixture as a separate process: a measured country reports provider, selected probe and individual-probe wording; divergent address and hostname results stay separate; partial loss is measured; DNS-only and all-lost answer unreachable with exit 4; absent coverage and a finished measurement with no results exit 3 as not measured/not determined; provider HTTP error and connection refusal exit 2 and never read as a negative network answer.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PROBE-CAPTURE",
        "requirement": "Security and network isolation verification",
        "assertion": "A real disposable control host drives real tcpdump captures on a real target over SSH: datagrams from the control address give arrived/direct; a real NAT source rewrite gives arrived/relayed with the foreign address recorded; a real egress qdisc drop of UDP with arriving TCP control gives blocked; a real loopback SSH session that reports no control address gives arrived/undetermined; and two ports stay independent records.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PROBE-DEGRADED",
        "requirement": "Security and network isolation verification",
        "assertion": "An incomplete UDP path measurement is unknown, never blocked: the SSH port skips its TCP capture, an absent tcpdump produces capture_missing with no capture left behind, a foreign TCP control alone is unknown control_not_from_control_address, a real unresolvable send is unknown send_failed, and missing UDP or TCP summaries stay unknown while a foreign datagram beside ours keeps the path direct.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "CLEANUP-GUARD",
        "requirement": "Safe isolation and cleanup",
        "assertion": "The real cleanup CLI refuses a foreign target outside its owned root, a traversal spelling, and a credentials link resolving outside /root before any prompt or deletion; a confirmation other than YES aborts; YES on an owned override removes only that tree while foreign sentinels survive.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "PANEL-ENV-ATOMIC",
        "requirement": "Safe isolation and cleanup",
        "assertion": "A read-only bind mount makes the real generate_panel_env fail while the previous APP_SECRET and PANEL_BASE_PATH stay byte-for-byte and mode-for-mode with no temporary sibling; a writable run publishes the new file at mode 0640, keeps the existing secret and base path, sets GOWAVE_PROXY=external, and leaves only .env.",
        "topology": ["aio", "multi-node"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "HOSTS-BLOCK-QUOTE",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "An operator-supplied address or host containing a quote, a backslash and a newline is serialized by the real hosts-block script over a real file and decoded back verbatim; the payload is built with a JSON encoder rather than concatenated into a JSON literal.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "HOSTS-BLOCK-ROUNDTRIP",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "The decoded hosts-block payload serializes with a JSON encoder and deserializes to the identical quoted values, and both values reach the real hosts file.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "VERIFIED-ARTIFACT-FETCH",
        "requirement": "Independent All-in-One acceptance topology",
        "assertion": "A pinned artifact is fetched from ordered hosts; a host that cannot deliver falls through to the next, a mismatch is terminal and the next host is never asked, no host delivering leaves nothing behind, a destination is replaced only after its bytes are verified, an unusable digest is refused before any download, and a missing host list is refused.",
        "topology": ["aio"],
        "promotion_target": "All-in-One Panel VPS Installation Verification",
    },
    {
        "id": "MN-PARTIAL-SUCCESS",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "A real multi-node deployment where one Node fails SSH onboarding while the Panel deployment and the successful sibling continue keeps the successful node connected and registered in the real Panel under its display name with spaces and resolved SSH domain, records the failed node with its target, phase and reason, exits with the partial-success code distinct from a failed Panel installation, prints a per-node summary that names the successful node as registered and verified only with the UUID the Panel's own node list answered for it, revokes temporary SSH access on both hosts, and carries traffic through the successful sibling.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-ADD-NODE-REFUSED",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "An add-node attempt against a Panel whose API identity or reachability verification fails reports the failed verification and does not begin any remote node mutation; no Node-side deployment is attempted and no credentials are transmitted.",
        "topology": ["multi-node", "panel-only"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-WIZARD-FLOW",
        "requirement": "Independent Multi-Node acceptance topology",
        "assertion": "On a real Panel with a previously registered connected node and saved default-user subscription, entering a plan that adds two Nodes and whose second Node's cover domain repeats a name the plan already holds re-asks that field alone and keeps every earlier answer; applying the plan through real SSH and the Panel API registers the first Node under its display name with spaces and SSH domain, refuses the second with its phase and reason, offers the retry for the failed Node alone and returns to the menu after the externally fixed cause is retried, with UUID snapshots before applying, after partial success and after the retry proving the earlier node and successful new node keep their UUIDs without duplicates, temporary SSH access revoked on both hosts, no secret leaked, and independent clients preserving the previous traffic while new connections work through both new Nodes.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-MIGRATE",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "A Node that still carries the legacy edge — its primary name terminating on 127.0.0.1:9443, so a management path is answered by the site's own 404 page instead of being closed — is re-provisioned through the operator's own `node reapply`: with no terminal and no confirmation the command exits non-zero after printing the preview that names the identity it would serve and the GOWAVE_MIGRATE_EXISTING=yes it needs, streams no payload and leaves the host's stream map byte-identical, while the confirmed run adopts the edge so that the stream map, the three vhosts and the cover site return byte for byte to the digests the product rendered, the management path is closed again, the port 80 vhost still answers that Node's own HTTP-01 challenge from the client, and the Panel still publishes the same node uuid, profile, inbounds and Host records for that Node, which is connected again afterwards.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "FW-08",
        "requirement": "Security and network isolation verification",
        "assertion": "A reload does not undo the managed ingress: with the policy applied, `ufw reload`, `systemctl reload nginx` and a full restart of the web server leave the IPv4 and IPv6 rule sets and the listening sockets byte-identical to the snapshot taken before them, so a certificate renewal cannot quietly replace a managed policy with an unmanaged one. A reload that exits non-zero, or a rule set or listener list that differs afterwards, fails the case.",
        "topology": ["aio"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "FW-07",
        "requirement": "Security and network isolation verification",
        "assertion": "Reloading the Node's firewall ruleset does not cut the control path it runs over: an established multiplexed SSH session from the Panel answers `-O check` after the Node's own ruleset is reloaded from that same session, and the Node's SSH unit is still active. A refusal that tears the session down, or a session that survives while the transport underneath is dead, fails the case — a fresh login is not evidence, because the policy allows the Panel.",
        "topology": ["multi-node"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "DOT-853",
        "requirement": "Security and network isolation verification",
        "assertion": "Closing the encrypted resolver port on an installed host degrades the optional DNS-over-TLS control without ever calling it delivered: the product's own DoT step fails at its verification stage, proves the previous resolver works again, and the host's own report calls the control failed with a verified recovery and a `ready-with-warnings` readiness; the same closed path under the required policy reports the same rollback but a `failed` readiness, so an optional degradation and a refused requirement are not the same outcome. The case removes its firewall chain again, re-establishes the installed policy, re-reads the report as `ready`, and compares the host's IPv4 and IPv6 rule sets with the snapshot it took before the first rule — a product that called DoT delivered, a report that conflated the control with its recovery, or a rule left on the host fails the case.",
        "topology": ["aio"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "DOT-RESTORE",
        "requirement": "Security and network isolation verification",
        "assertion": "A DNS-over-TLS rollback that cannot be proven working stops every policy: with the encrypted path closed and the step's own post-rollback resolution probe refused, both the best-effort and the required run report an unverified restoration, the host's report calls the DoT control failed with a failed recovery, and readiness is `failed` for both — an unproven rollback is never rounded into a warning. The case then removes its firewall chain and its probe, puts the installed policy back, reads the report as `ready` again and compares the rule sets with its own before-snapshot, so the host is left exactly as the install had it.",
        "topology": ["aio"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "DOT-TRANSITION",
        "requirement": "Security and network isolation verification",
        "assertion": "A clean host keeps working DNS across the resolver package transition: with `systemd-resolved` removed and the managed drop-in absent, the product's own DoT step installs the package and then the shipped install's next download (the NGINX signing key) succeeds under each policy. Disabled leaves no `DNSOverTLS` document, best-effort either applies `opportunistic` or continues only after a verified restoration of the previous resolver, and required is applied or the case fails instead of accepting a rollback. The case then re-establishes the installed `best-effort` policy, reads the host's report as `ready`, and removes its own checkpoint directory.",
        "topology": ["aio"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "MN-DOT-TRANSITION",
        "requirement": "Security and network isolation verification",
        "assertion": "The Node's own package transition preserves DNS: with the resolver package purged on an installed Node and the managed drop-in absent, the shipped payload's DoT step installs `systemd-resolved` before the NGINX download, and the vendor key is fetched under disabled, best-effort and required. Disabled writes no strict document, best-effort applies `opportunistic` or continues only after a verified restoration, and required never passes on a rollback. The Node is left on the installed `best-effort` policy with its unit active, and the case removes its checkpoint directory.",
        "topology": ["multi-node"],
        "promotion_target": "Security and network isolation verification",
    },
    {
        "id": "NGX-PIN",
        "requirement": "Independent Multi-Node acceptance topology",
        "assertion": "Both roles carry the approved NGINX installation and not the distribution build: `dpkg-query -W nginx` on the Panel and on the Node reports exactly the suite-suffixed revision `1.30.9-1~<bookworm|trixie|noble|resolute>`, `nginx -V` shows both a static `--with-stream` and `--with-stream_ssl_preread_module` so the Stream SNI plane is really built in, and the host's APT history holds the download of `nginx_1.30.9-1~<suite>_<arch>.deb`, which the distribution archive cannot produce at that revision. A host left on its archive version, a build without the Stream SNI module, or an install with no record of the approved package fails the case instead of passing as configured.",
        "topology": ["multi-node"],
        "promotion_target": "Independent Multi-Node acceptance topology",
    },
    {
        "id": "MN-NODE-RESUME",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "A Node that was successfully provisioned and deployed is re-verified on resume: the public TLS certificate for each planned SNI (primary, REALITY cover, optional Vision) is verified at the Node's primary endpoint, and the security report is read back via trusted, non-interactive SSH to confirm role, DoT policy, firewall, Fail2ban, security updates and DNS policy freshness. A TLS or security readback failure holds only that Node as indeterminate without repeating registration or affecting siblings. No temporary key is installed and no report is written remotely by the readback.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-RESUME-IDENTITY",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "A resumed draft holds one planned Node whose recorded machine does not answer and leaves another Node bound to the machine this host observes. The held Node stops as indeterminate before any Panel write, is never offered for a blind retry, and the surviving Node keeps the checkpoint key it was reviewed under instead of being renumbered onto its sibling's key. Neither Node is registered again or reinstalled: the Panel's node UUID and count and the Node unit's MainPID and start time do not move. A saved draft written before protocol packs existed restores the compatibility defaults (local pack 3 and both planned Nodes pack 3) rather than silently becoming the base pack.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "MN-COMPOSED-MIXED",
        "requirement": "Distributed Node VPS Deployment Verification",
        "assertion": "A full mixed-topology deployment (Panel + local Node + 1 remote Node) runs through the real wizard flow with country entry, installs successfully, then simulates a Node onboarding failure by breaking SSH connectivity, verifies the failure is clean, restores SSH and retries the Node, sends SIGTERM to the process group the retry recorded for itself and requires the product's own exit status rather than the launcher's, applies that same assertion to a retry that traps SIGTERM and requires it to fail, restarts the Node service, and finally verifies the Panel readback shows the Node as connected with TLS verified, security report ready, and all identities (node name, credentials) preserved across the failure/retry/interrupt/restart cycle.",
        "topology": ["multi-node"],
        "promotion_target": "Distributed Node VPS Deployment Verification",
    },
    {
        "id": "AIO-SERVER-ROUTING",
        "requirement": "Real client data-plane verification",
        "assertion": "On an installed All-in-One host, the shipped geodata files carry the required categories and match their v2 manifest hashes (XTLS GeoIP Lite and Loyalsoldier GeoSite), no legacy geodata refresh executor, service or timer is installed, and no test fixtures leak into `/opt/gowave-node`. An isolated two-outbound pinned-Xray runtime probe proves against minimal test-only `.dat` assets on the allocated data subnet that matched domains and subnet CIDRs leave via `DIRECT`, unmatched destinations leave via `ALT_OUT`, switching between distinct V1 and V2 datasets flips both domain and IP routes, `geosite:category-ads-all` blocks even whitelisted exceptions, private addresses stay blocked via `geoip:private`, and protected-mode cascade and direct rules keep `blockIps` in `finalRules`. A second pinned-Xray runtime probe proves on the shipped GeoIP Lite and GeoSite datasets that `geoip:private` blocks IPv4, IPv6, NAT64 and every one of the nine former mandatory ranges without enumerating them, `geosite:category-ads-all` blocks a real advertising domain on both entry and trunk-payload inbounds under `preset=off`, BitTorrent is blocked on both inbounds while ordinary traffic reaches the receiver, user `blockDomains` and `blockIps` apply on both inbounds and `blockIps` blocks after DNS through `DIRECT.settings.finalRules` alone, clearing user rules removes `finalRules` without disabling built-in Freedom protection, and Freedom without `dialerProxy` blocks all nine former ranges plus NAT64 after DNS resolution on both inbounds. A third pinned-Xray runtime probe and installed-host readback prove that the six shipped `assets/xray/*.json` templates carry `enabled:true`, `metadataOnly:false`, `destOverride:[http,tls,quic]` and `routeOnly:true` and stay byte-identical across compilation; compilation and legacy-profile migration set every managed non-API inbound to that standard sniffing in `off`, `RU` and protected Cascade modes without renaming tags, adding a Cascade Trojan inbound or touching the service API inbound, API outbound, API rule, DNS or API-only top-level FakeDNS pool, while a managed inbound using non-standard server FakeDNS is explicitly refused; matched and unknown domains that resolve to a different loopback address still reach the original target IP through `DIRECT` and a protected Cascade `TRUNK_A` with their names sniffed; and on the installed host the live managed inbounds are standard `routeOnly`, REALITY listens on `127.0.0.1:8443` with `acceptProxyProtocol:true` and `dest:127.0.0.1:9443` `xver:1`, Hysteria2 keeps port 443, TCP 443 is owned by NGINX with IPv4 and kernel-IPv6 wildcard listeners, TCP 8443 and 9443 are bound only to 127.0.0.1 by `rw-core` and NGINX, UDP 443 is owned by `rw-core` without NGINX, the NGINX stream declares `ssl_preread on`, `proxy_protocol on`, the REALITY map target and a 9443 listen with `proxy_protocol`, an unauthenticated REALITY-SNI HTTPS request through 443 returns the HTML cover page, and direct TLS to 8443 or 9443 without PROXY protocol fails. A real WS probe shows Xray trusts only `X-Forwarded-For` (forged XFF is used as the route source, forged `X-Real-IP` is ignored), XHTTP/Trojan-gRPC NGINX handlers overwrite client address headers with `$remote_addr`, and the installed template hashes remain unchanged. A controlled HTTP/2 HTTPS fixture drives the real Xray 26.12.22 geodata cron updater: the success cycle downloads gzip assets, prepends `12 01 00`, keeps the PID and leaves no temp files, while a 404 second asset, malformed second registry and interrupted connection keep the old pair untouched; matrix pins, all eight categories, the live real profile `rw-core run -test`, wrong/corrupt archive refusal, gzip install and repeat no-downgrade are verified against `tests/cases/matrix.yaml`. `gowave-auto.sh routing set RU`, change to `CN`, and `disable` preserve live REALITY transfers and WebUI user creation without recompiling profiles, with the live node carrying the matching RU/CN/off domain and IP rules and retaining the standard ads block. `gowave-auto.sh node reapply` migrates standard `geosite:category-ads-all` enforcement onto a legacy profile while keeping inbound tags and materializing the daily `CRON_TZ=UTC` schedule derived from the node UUID. The live node carries `sniffing.routeOnly=true` on every managed inbound and blocks `geoip:private` ahead of ads. The removed `routing refresh-data --release` command exits non-zero without changing geodata files or the `rw-core` process. A legacy node whose live profile carries no Hysteria2 inbound keeps that composition across `node reapply` while retaining standard routeOnly, both ads-block views and REALITY traffic, and the original profile is restored afterwards. A mutation expecting `RU` routing under `preset=off` fails non-zero.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
        "steps": [
            {"id": "aio-server-routing", "depends_on": [], "matrix_tuples": []},
            {"id": "aio-server-routing-cli", "depends_on": ["aio-server-routing"], "matrix_tuples": []},
            {"id": "aio-server-routing-ads", "depends_on": ["aio-server-routing-cli"], "matrix_tuples": []},
            {"id": "aio-server-routing-timer", "depends_on": ["aio-server-routing-ads"], "matrix_tuples": []},
            {"id": "aio-server-routing-no-downgrade", "depends_on": ["aio-server-routing-timer"], "matrix_tuples": []},
            {"id": "aio-server-routing-manual", "depends_on": ["aio-server-routing-no-downgrade"], "matrix_tuples": []},
            {"id": "aio-server-routing-mutation", "depends_on": ["aio-server-routing-manual"], "matrix_tuples": []},
        ],
    },
    {
        "id": "AIO-SERVER-ROUTING-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "On an installed All-in-One host, the removed `routing refresh-data --release` call is refused non-zero before modifying `/opt/gowave-node/geosite.dat`, `/opt/gowave-node/geoip.dat`, the v2 manifest, or the `rw-core` binary, without restarting `rw-core`. `GOWAVE_SERVER_ROUTING_FAULT_AFTER_PATCH=1` on a `routing set CN` from a baseline `RU` policy records an incomplete `server_routing` recovery journal that `gowave-auto.sh recover --boot-provision` rolls back to the baseline RU policy with consistent domain and IP routes and a live REALITY transfer. `routing status --json` reports `geoip` and `geosite` providers separately with source, release and SHA-256; live REALITY transfers continue working without altering shipped geodata hashes, and an empty `geosite.dat` mutation fails pinned `rw-core run -test` non-zero. Single-live-core checks accept exactly one active `rw-core`, excluding only proven `version` queries and `-test`/`--test` validation runs; when two active processes exist the probe still fails and records sanitized per-process samples (PID, parent, state, start time, service membership and validation flag, without argv, environment or configuration) before cleanup. `routing status --json` keeps both `geoip` and `geosite` provider details (source, release, SHA-256) unchanged while GitHub hosts are blackholed in `/etc/hosts`, and a non-root `routing status --json` on the 0600 state fails with exit 1 and `status: unreadable` without policy output, leaking secrets, or loosening permissions.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
        "steps": [
            {"id": "aio-server-routing-neg-bad-sha", "depends_on": [], "matrix_tuples": []},
            {"id": "aio-server-routing-neg-dat-preserved", "depends_on": ["aio-server-routing-neg-bad-sha"], "matrix_tuples": []},
            {"id": "aio-server-routing-neg-no-restart", "depends_on": ["aio-server-routing-neg-dat-preserved"], "matrix_tuples": []},
            {"id": "aio-server-routing-neg-interruption", "depends_on": ["aio-server-routing-neg-no-restart"], "matrix_tuples": []},
            {"id": "aio-server-routing-neg-partial-reload", "depends_on": ["aio-server-routing-neg-interruption"], "matrix_tuples": []},
            {"id": "aio-server-routing-neg-mutation", "depends_on": ["aio-server-routing-neg-partial-reload"], "matrix_tuples": []},
        ],
    },
    {
        "id": "MN-SERVER-ROUTING",
        "requirement": "Real client data-plane verification",
        "assertion": "In a multi-node cluster, both the Panel and remote Node carry verified v2 geodata manifests (XTLS GeoIP Lite and Loyalsoldier GeoSite) with no legacy refresh executor/timer and no leaked test fixtures, live readback on the remote Node confirms the Panel-compiled `geodata.outbound=DIRECT`, daily `CRON_TZ=UTC` schedule derived from its UUID, pinned `geodata.assets`, standard `routeOnly` sniffing on every managed inbound and both registry sources/hashes match `tests/cases/matrix.yaml`, `gowave-auto.sh routing set RU`, change to `CN`, and `disable` apply, change and revert the presets over pinned SSH with the remote Node carrying the matching RU/CN/off domain and IP rules and the standard ads block, while live remote REALITY transfers deliver payloads from `data_node_ip`, and a mutation probe on the remote Node expecting `RU` matching under `preset=off` fails non-zero.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
        "steps": [
            {"id": "mn-server-routing", "depends_on": [], "matrix_tuples": []},
            {"id": "mn-server-routing-cli", "depends_on": ["mn-server-routing"], "matrix_tuples": []},
            {"id": "mn-server-routing-mutation", "depends_on": ["mn-server-routing-cli"], "matrix_tuples": []},
        ],
    },
    {
        "id": "MN-SERVER-ROUTING-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "In a multi-node cluster, `gowave-auto.sh routing set` with an unknown geosite category refuses before mutating the remote Node, `remove_node_server_routing` clears orphaned phase-2 node entries cleanly, the remote Node keeps its prior routing policy with matching domain and IP routes, v2 geodata checksums, and live REALITY traffic path from `data_node_ip`, and a mutation probe checking mandatory `geoip:private` blocking before `RU` rules confirms non-zero enforcement.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "AIO-SERVER-DNS",
        "requirement": "Real client data-plane verification",
        "assertion": "On All-in-One hosts, positional install without a confirmed country records inactive automatic DNS without calling GeoIP while preserving system resolution; a fresh All-in-One container installed with confirmed RU and `serverRouting=off` proves on its very first connection before any manual change that RU domains query only the RU DoH group (pinned domain-cert bootstrap without cycles), non-RU boundary names (`.ru.test`) query only the international DoH group, and port-53 OS DNS receives zero queries while `routing.domainStrategy` stays `IPIfNonMatch` and `DIRECT` carries `ForceIP`. Setup Wizard plan summaries in EN/RU show per-node user-traffic DNS without assigning a node profile to Panel-only; interactive menu option `d` and CLI `gowave-auto.sh dns` verify read-only `check`, all five modes (`auto`, `regional`, `international`, `custom` single/split including RU, CN and IR domain catalogs from `SERVER_ROUTING_PRESETS`, and `system` with its warning), independence from `serverRouting`, TTL caching and expiry, immediate cache flush before TTL on profile switch and Backup v1 restore, and untouched OS DoT and client subscriptions.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "AIO-SERVER-DNS-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "On All-in-One hosts, `gowave-auto.sh dns set` refuses unverified `IR`, empty local/general groups, URLs with credentials (without leaking secrets), non-HTTPS schemes, loopback/private/CGNAT/link-local literals and domains resolving to loopback before connecting, untrusted DoH TLS certificates, and missing GeoSite categories. Under synchronously verified iptables DoH outages with guaranteed post-probe cleanup, primary failure fails over to secondary within the same group for both TCP and UDP while full group outage fails closed without crossing groups or falling back to OS port-53 DNS in both split directions; ads and `blockDomains` produce zero DoH queries, post-DNS `blockIps` and private IPs block delivery, literal IP with sniffed SNI (`routeOnly`) preserves the original IP with zero DoH queries, failed DNS switches verify restored snapshot profile and traffic at the moment rollback reports success, unconfirmed rollback reports `INCOMPLETE` with `SERVER_DNS_ROLLBACK_REQUIRED`, and legacy unmanaged `dns` blocks survive migration untouched.",
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-SERVER-DNS",
        "requirement": "Real client data-plane verification",
        "assertion": "In a multi-node cluster with a freshly onboarded remote CN node, dual-stack Panel (RU) and IPv4-only primary Node (NL), the remote CN node activates combined CN DNS automatically on fresh onboarding, dual-stack queries A+AAAA while IPv4-only queries A only, and a 3-node topology (RU Entry with direct access, local exception, and two Cascades to NL and CN) proves through published subscriptions, DoH logs, and receiver source IPs that direct and local-exception names resolve only on Entry RU while remote Cascade destinations resolve only on the selected Exit (NL international or CN local/international) with zero Entry DoH leaks, domain-addressed Trunks connect during Entry local DoH outage without querying user DoH, `routing.domainStrategy` follows `active or protected_mode`, and node-scope backup/restore leaves Panel `state.json` untouched.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-SERVER-DNS-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "In a multi-node Cascade cluster, an unauthorized `vlessRoute` mark and a stopped Exit Trunk both fail closed with zero Entry/Exit target DoH queries and zero delivery without falling back to another Exit or Entry direct, and a failed remote node DNS switch restores and verifies the previous live remote node profile at the moment rollback reports success.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-PAIR",
        "requirement": "Real client data-plane verification",
        "assertion": "On a 3-server standalone Panel deployment (`panel` + `node-1` Exit + `node-2` Entry), a bare `cascade add` without a recipient decision and `--squad` naming a Cascade Trunk service squad are both refused with code 2 before state changes. Both matrix pair directions (node-2 Entry -> node-1 Exit and node-1 Entry -> node-2 Exit), all declared matrix compositions (`cascade+direct-exit`, `cascade-only`, and `custom` over every direct Entry/Exit right combination), both Xray 26.11.9 and 26.12.22 binaries, and both routing presets (`none` and `split-ru`) receive the original subscription matching the Panel direct host refs for the selected rights and deliver to the receiver through the designated Exit or direct Entry/Exit IP on every served path, including the cascade path to a domain under the proxy rule; compositions without a direct right carry no direct record and a forged direct attempt with their user UUID is denied at the delivery stage without reaching the receiver, and the direct control user keeps the node-1 `TROJAN-GRPC` host. Then a single Entry -> Exit Cascade provisions pure-API over all 5 transports, verifies `cascade+direct-exit`, preserves direct `TROJAN-GRPC`, proves Exit IP egress and separate HY2 QUIC vs destination UDP/443 marker delivery on Xray and Mihomo, and confirms combined direct+cascade quota triggers `LIMITED` without Trunk double-charge separately for Xray and for a clean-quota Mihomo run: a fresh direct or cascade attempt after either `LIMITED` is blocked with the receiver recording none, the user usage covers both legs while the Trunk service usage stays below it, and a second client user retains direct and cascade access. The real Panel confirms the Trunk service user holds only its service squad and is absent from the client squad whose members are exactly the declared client users. The open-QUIC observation is confirmed by receiver markers before and after quota exhaustion with fresh HY2 blocked and recorded none alongside another recorded positive control.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-PAIR-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "On a 3-server standalone Panel deployment, `node remove` and `node rollback` refuse on dependent Cascade nodes. A saved profile of a user with a single cascade group and available quota delivers through the assigned Exit before the outage; an Exit Trunk outage fails closed without Entry-DIRECT fallback, and after the Trunk returns and synchronization completes a new request by the saved profile is confirmed by the receiver through the Exit before any revocation. Panel squad revocation read back from the Panel removes Cascade records from the fresh subscription and `cascade reapply` blocks the cached Cascade attempt at the delivery stage while the receiver records none of it and a direct positive control of a separate user is still recorded, and `cascade remove` retires the exact `pair-cas` route id on its Entry while deleting the Trunk service user verified through a complete bounded users window.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-DIRECT",
        "requirement": "Real client data-plane verification",
        "assertion": "On a standalone Panel deployment with two Vision-enabled remote nodes (`panel`, `node-2` Entry, `node-3` Exit), `cascade add --default-user-id --composition custom --direct-entry --direct-exit` with pinned xray and mihomo in the Panel container and the controlled receiver allowing both node addresses passes the mandatory live probe, delivering 6 direct Entry, 6 direct Exit and 5 Cascade records in the default-user subscription before clean removal.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-AUTO",
        "requirement": "Real client data-plane verification",
        "assertion": "On a standalone Panel deployment with two fresh remote nodes, a fresh setup-wizard plan with a planned Cascade and an interactive `cascade add` menu flow run in automatic probe mode with no pre-staged `/opt/gowave-auto-nginx-probe` binaries and no `GOWAVE_PROBE_RECEIVER_HOST`/`GOWAVE_PROBE_EXPECTED_EGRESS`: pinned Xray is staged from the local core copy, the Panel node state records each remote node's `egressIp`, default-user receives exactly the selected Cascade and direct Exit subscription records, and real Xray VLESS/HY2 traffic leaves from the Exit node's data address. A node onboarded outside the Cascade receives its `Direct:` group and default-user membership; the interactive menu filters Trunk service squads, lets the operator decline `default-user` and select a client squad for a second Cascade, revokes the Direct membership when the node enters the Cascade, aborts with a named error when state.json `defaultUserId` does not match the active default-user, and grants the Direct group back only when the last Cascade is removed.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-SHARED",
        "requirement": "Real client data-plane verification",
        "assertion": "On an explicitly shared Entry, the Wizard and menu publish two Cascades without per-user rules. Xray and Mihomo verify direct and Cascade egress, including Hysteria2. Panel-only account changes do not require reapply, hiding a record does not revoke a route and retired markers cannot reach another exit.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-UPGRADE",
        "requirement": "Real client data-plane verification",
        "assertion": "A protected installation keeps its access restrictions across previous-installer preparation, candidate update and Format v1 restore, without switching to shared access or falling back to subscription credentials after a management token failure. The managed legacy `vnext` Trunk becomes one flat VLESS Trunk on the candidate and survives restore; Host Mapper rules, Host ports and link-building fields, client rights and the control user share links stay identical across update and restore and the mapped share-link parameter is still rendered. Forged Format v1 archives carrying a foreign legacy `vnext` outbound or manual Host mux are rejected by restore preflight before stopping the service or modifying state/service/credentials, and a live foreign outbound installed in the Entry profile is refused before write by `cascade reapply` with state unchanged and is then removed to restore the verified profile.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-FANOUT",
        "requirement": "Real client data-plane verification",
        "assertion": "On a 4-server standalone Panel deployment (`panel`, `node-1`, `node-2`, `node-3`), 1 -> 2 fan-out delivers disambiguated routes to distinct Exit IPs (`data_node_ip` vs `data_third_node_ip`) and 2 -> 1 fan-in accepts `--squad` with a real client squad, delivers both `fan-2` and `fin-1` links through the shared Exit IP to the receiver, preserves the surviving link, subscription records, traffic, and shared Exit Trunk service user when removing one of two inbound links, and constructs its own retired route on Entry `node-2` before checking that retired marker. The real Panel and live Node readback confirm every Trunk service user holds only its service squad and is absent from the client squads. Positive controls in both flat Xray JSON and legacy `vnext` JSON (Xray 26.11.9 and 26.12.22) deliver to the receiver; foreign or retired `vlessRouteId` attempts in both VLESS formats rewrite only UUID bytes 6–7 and are blocked with the receiver recording none of them between the positive local-bypass controls, the probe output discloses no UUID value, and malformed or ambiguous replacement inputs (missing id, mixed flat+vnext, ambiguous vnext, unchanged label) are refused at preparation for their stated reason before any client starts and are not counted as delivery blocks. `geodata.outbound`/`geodata.cron` follow the deterministic permitted trunk tags: node-2 with fan-1/fan-2 chooses `cascade-trunk-fan-1`, after removing fan-1 it chooses `cascade-trunk-fan-2`, node-1 with only fin-1 chooses `cascade-trunk-fin-1`, and after removing the last trunk it returns to `DIRECT` in the 01–03 UTC window; the UUIDs stay stable, the outbound graph has no cycles, and the geodata outbound is always the service trunk, never a client outbound.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "PO-CASCADE-FANOUT-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "On a 4-server standalone Panel deployment, non-bipartite `cascade add` refuses with the Entry/Exit role conflict before mutating state and removing the last Cascade targeting an Exit deletes its Trunk service identity cleanly while preserving retired route blocks on Entry nodes; the Panel users API check uses an explicit bounded window (start, page size, pages, returned rows and total) proving no truncation before asserting the service user is absent.",
        "topology": ["panel-only"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-CASCADE-INITIAL",
        "requirement": "Real client data-plane verification",
        "assertion": "On a clean target, argument-free install without a terminal refuses before writing deployment state. In the interactive install, the Wizard warns about using the local Entry and lets the operator proceed with the remote Exit; the reverse position selects the remote Entry and the local Exit without that warning. The plan review shows the selected composition and direct Entry/Exit permissions before either is applied. Both two-server positions, 1 -> 2 and 2 -> 1, cover cascade-only, cascade+direct-exit, custom with direct Entry only, and custom with both direct Entry and direct Exit; each fresh install gives its own default-user exactly the selected Cascade subscription without membership assignment or reapply. External Xray and Mihomo compare the exact set and deliver every enabled transport through the Trunk and the selected Exit; Hysteria2 also delivers an independent marked UDP/443 payload. On cascade-only pairs for both positions the real Panel adds the Default MVP Squad to default-user: the overlapping groups keep both memberships, the subscription is the exact union without duplicates or extra records, and previous direct Hosts plus the Cascade both deliver to the receiver. On a separate clean pair, a corrupt installer default-user identity is refused after onboarding without leaving a Cascade or granting access. The receiver checks the source of each delivery.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-CASCADE-2SERVER",
        "requirement": "Real client data-plane verification",
        "assertion": "In a 2-server Multi-Node cluster, both placements (Panel+local Entry -> remote Exit with a non-blocking CLI warning, and remote Entry -> Panel+local Exit) carry Cascade traffic through the selected Exit IP, local Exit `domain-change` propagates updated Trunk SNI cleanly to the remote Entry, and Format v1 Panel backup captures compatible state.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
    {
        "id": "MN-CASCADE-2SERVER-NEG",
        "requirement": "Real client data-plane verification",
        "assertion": "In a 2-server Multi-Node cluster, a faulted local Exit `domain-change` rolls back both the Panel identity and dependent remote Entry Trunk jointly, Format v1 Panel `restore` preflight rejects incompatible archives without `state.json` before stopping `gowave.service` (`MainPID` unchanged), and final `cascade remove` leaves clean direct cluster state.",
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    },
]

SCENARIO_RE = re.compile(r"^#### Scenario:\s*(.+?)\s*$")
REQUIREMENT_RE = re.compile(r"^### Requirement:\s*(.+?)\s*$")


def step_id_for(journey_id: str) -> str:
    """A stable kebab-case step ID derived from the stable journey ID.

    Existing single-check journeys use this derived step ID; a journey that
    later gains independently observed stages declares their IDs explicitly in
    the catalog and the validator keeps them ordered and unique.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", str(journey_id).lower()).strip("-")
    if not slug:
        raise CatalogError(f"journey id {journey_id!r} has no usable step id")
    return slug


def single_step(journey_id: str, tuples: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    return [{
        "id": step_id_for(journey_id),
        "depends_on": [],
        "matrix_tuples": list(tuples or []),
    }]


def matrix_tuple_id(tuple_entry: Dict[str, Any]) -> str:
    """The stable identity of a matrix tuple, derived only from its fields."""
    return "/".join(
        str(tuple_entry.get(field, "")) for field in ("client", "transport", "path", "security", "control")
    )


def matrix_tuple(inbound: Dict[str, Any], client: str, topology: str, node: Optional[str] = None) -> Dict[str, Any]:
    """The explicit matrix tuple one data-plane case executes, read from the matrix."""
    if topology == matrix_data.AIO and node is not None:
        raise CatalogError("the All-in-One topology has no remote node for a matrix tuple")
    return {
        "inbound": str(inbound["id"]),
        "node": node if topology == matrix_data.MULTI_NODE else None,
        "client": str(client),
        "transport": str(inbound["transport"]),
        "path": "direct",
        "security": str(inbound["security"]),
        "control": "positive",
    }


def data_plane_cases() -> List[Dict[str, Any]]:
    """One Podman-first catalog entry per matrix tuple, generated from the matrix.

    The All-in-One matrix cases are not hand-written: the case id, the transport
    and the client come from the matrix, so a tuple the suite runs and a tuple the
    catalog advertises cannot drift apart. Every inbound of the four protocol
    packs is listed even though a run carries only one pack's inbounds — a
    catalog is the set of cases a topology may run, and the run's own count case
    decides which of them the selected pack owed.
    """
    data = matrix_data.load()
    entries: List[Dict[str, Any]] = []
    for inbound, client in matrix_data.declared_tuples(data):
        case_id = matrix_data.case_id(data, matrix_data.AIO, str(inbound["id"]), client)
        entries.append({
            "id": case_id,
            "requirement": "Real client data-plane verification",
            "assertion": (
                f"The {client} client consumes the Panel-issued {inbound['id']} outbound — "
                f"{inbound['protocol']} over {inbound['transport']} with the {inbound['security']} "
                "security layer — sends a unique payload through it, and the controlled endpoint "
                "echoes the request id and body digest while recording the installed host, not the "
                f"client, as the source, under the {inbound['id']} inbound's own SNI."
                + (
                    " For the xray client on the TROJAN-GRPC tuple, one stream also carries 512 KiB, "
                    "2 MiB and 16 MiB in each direction through NGINX 1.30.9 with matching sender and "
                    "receiver SHA-256, a recorded effective limit of client_max_body_size 0 and no "
                    "truncation."
                    if inbound["id"] == "TROJAN-GRPC" and client == "xray" else ""
                )
            ),
            "topology": ["aio"],
            "steps": single_step(case_id, [matrix_tuple(inbound, client, matrix_data.AIO)]),
            "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
        })
    entries.append({
        "id": "AIO-MATRIX",
        "requirement": "Real client data-plane verification",
        "assertion": (
            "The executed positive data-plane cases are exactly the matrix tuples for the selected "
            "protocol pack — 6 in pack 1, 8 in pack 2, 10 in pack 3 and 12 in pack 4 — and a count "
            "that disagrees with the matrix, a declared case the matrix does not enumerate, or a "
            "tuple that produced no result fails the run instead of being counted as green."
        ),
        "topology": ["aio"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    })
    nodes = (data.get("topologies") or {}).get(matrix_data.MULTI_NODE, {}).get("nodes") or []
    for node in nodes:
        for inbound, client in matrix_data.declared_tuples(data):
            case_id = matrix_data.case_id(
                data, matrix_data.MULTI_NODE, str(inbound["id"]), client, node=str(node),
            )
            entries.append({
                "id": case_id,
                "requirement": "Real client data-plane verification",
                "assertion": (
                    f"The {client} client consumes the Panel-issued {inbound['id']} outbound of the "
                    f"{'local' if str(node) == 'panel' else 'remote'} node — {inbound['protocol']} over {inbound['transport']} with the "
                    f"{inbound['security']} security layer — sends a unique payload through it, and the "
                    "controlled endpoint echoes the request id and body digest while recording that "
                    "node's own egress address, not the client's, under the SNI that node publishes for "
                    "the inbound. Both nodes serve the same transport/security pairs, so the case names "
                    "the node: a transfer that dialled the other node's name would prove the other node."
                ),
                "topology": ["multi-node"],
                "steps": single_step(
                    case_id,
                    [matrix_tuple(inbound, client, matrix_data.MULTI_NODE, node=str(node))],
                ),
                "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
            })
    entries.append({
        "id": "MN-MATRIX",
        "requirement": "Real client data-plane verification",
        "assertion": (
            "The executed positive data-plane cases are exactly the matrix tuples of both nodes — "
            "each node contributing one case per inbound its protocol pack carries times every "
            "client, so 12, 14 or 16 for the basic packs 1 and 2 and 20, 22 or 24 for the "
            "compatibility packs 3 and 4 — and a count that disagrees with the matrix, a node that "
            "never ran one of the clients, a declared case the matrix does not enumerate, or a "
            "tuple that produced no result fails the run instead of being counted as green."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    })
    entries.append({
        "id": "MN-EGRESS",
        "requirement": "Non-bypassable node egress attribution",
        "assertion": (
            "The Panel and the Node own distinct egress identities, every matrix payload is "
            "recorded by the external endpoint under the identity of the node its case names, and "
            "a payload sent straight at the endpoint from the Control Machine or the pinned-engine "
            "client is refused with the denial recorded under that client's own source, so a "
            "client cannot manufacture the source evidence the data-plane cases rest on."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Data Plane E2E Traffic Through All VPN Endpoints",
    })
    entries.append({
        "id": "AIO-PKT-02",
        "requirement": "Per-Case Data-Plane Packet Evidence",
        "assertion": (
            "Four degradations are produced against a real transfer through the installed host — a "
            "capture tool that is not there, a host that cannot report the client's address because "
            "nothing answers the identity port, a capture that ran out its own window before the "
            "harness stopped it, and an identity channel that did not travel the request's path — "
            "and every one of them is INCOMPLETE with the missing fact named, the non-matching "
            "source address recorded for the last, no aggregate counter read as an answer, and no "
            "capture file or saved payload left on the host."
        ),
        "topology": ["aio"],
        "promotion_target": "Per-Case Data-Plane Packet Evidence",
    })
    entries.append({
        "id": "MN-PKT-03",
        "requirement": "Per-Case Data-Plane Packet Evidence",
        "assertion": (
            "A real Node request is bracketed by captures on both nodes and judged as if the "
            "Panel had carried it: the payload returns 200, the SNI is the inbound's, and the "
            "egress address is the Node's, so the case can only be refused by the packet evidence "
            "— the Node captured the client's packets, the Panel captured none, and the harness "
            "raises the failure instead of recording a pass."
        ),
        "topology": ["multi-node"],
        "promotion_target": "Per-Case Data-Plane Packet Evidence",
    })
    return entries


@dataclass
class LiveScenario:
    requirement: str
    title: str
    body: str

    @property
    def assertion(self) -> str:
        return normalize_assertion(self.body)

    @property
    def assertion_sha256(self) -> str:
        return hashlib.sha256(self.assertion.encode("utf-8")).hexdigest()


def normalize_assertion(text: str) -> str:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if lines and lines[-1] != "":
                lines.append("")
            continue
        line = re.sub(r"^[-*]\s+", "", line)
        lines.append(line)
    return "\n".join(lines).strip()


def parse_live_spec(path: Path = LIVE_SPEC) -> List[LiveScenario]:
    scenarios: List[LiveScenario] = []
    requirement: Optional[str] = None
    title: Optional[str] = None
    body: List[str] = []

    def flush() -> None:
        nonlocal title, body
        if requirement and title:
            scenarios.append(LiveScenario(requirement, title, "\n".join(body).strip()))
        title = None
        body = []

    for line in path.read_text(encoding="utf-8").splitlines():
        req_match = REQUIREMENT_RE.match(line)
        if req_match:
            flush()
            requirement = req_match.group(1)
            continue
        scen_match = SCENARIO_RE.match(line)
        if scen_match:
            flush()
            title = scen_match.group(1)
            continue
        if line.startswith("#"):
            flush()
            continue
        if title is not None:
            body.append(line)
    flush()
    return scenarios


def load_scenario_environments(path: Path = SCENARIOS_PATH) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """The classification table, keyed by (requirement, scenario)."""
    document = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if document.get("schema") != ENVIRONMENT_SCHEMA:
        raise CatalogError(
            f"{path}: schema is {document.get('schema')!r}, expected {ENVIRONMENT_SCHEMA!r}"
        )
    table: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in document.get("environments") or []:
        key = (row.get("requirement"), row.get("scenario"))
        if key in table:
            raise CatalogError(f"{path}: {key[0]} / {key[1]} is classified twice")
        table[key] = row
    return table


def classify(
    requirement: str,
    title: str,
    table: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
) -> Tuple[str, Optional[str]]:
    """The environment a live scenario is answered in, or a refusal.

    There is no default: a scenario that reached the spec without a row in
    `tests/cases/scenarios.yaml` cannot be called container-reproducible by
    accident, which is what a live-only addition would otherwise become.
    """
    table = table if table is not None else load_scenario_environments()
    row = table.get((requirement, title))
    if row is None:
        raise ValueError(
            f"Live scenario has no environment classification: {requirement} / {title}"
        )
    environment = row.get("environment")
    if environment == "partial":
        return environment, row.get("partial_split")
    if environment == "live-only":
        return environment, row.get("live_only_reason")
    return environment, None


_CONSTANT_CACHE: Dict[str, Dict[str, str]] = {}


def _module_constants(module: str) -> Dict[str, str]:
    """The string constants of a sibling module, read once per process."""
    if module not in _CONSTANT_CACHE:
        path = REPO_ROOT / "tools" / "podman_e2e" / f"{module}.py"
        if not path.is_file():
            _CONSTANT_CACHE[module] = {}
        else:
            _CONSTANT_CACHE[module] = _string_constants(ast.parse(path.read_text(encoding="utf-8")))
    return _CONSTANT_CACHE[module]


def _string_constants(tree: ast.Module) -> Dict[str, str]:
    """Module-level string constants, which is how a case id is spelled.

    Three spellings are read, because the suite uses all of them:
    `NAME = "..."`, the annotated `NAME: str = "..."`, and an alias such as
    `NGINX_CONFIG_CASE_ID = aio.NGX_CONFIG_CASE_ID` or `NAME = OTHER_NAME`.
    A missed spelling would be refused as a builder rather than resolved, which
    is safe but would hide the real case behind a wrong error.
    """
    aliases = _imported_modules(tree)
    pending: Dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            pending[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    pending[target.id] = node.value

    def resolve(node: ast.AST, seen: Set[str]) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in constants:
                return constants[node.id]
            if node.id in pending and node.id not in seen:
                return resolve(pending[node.id], seen | {node.id})
            return None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            owner = aliases.get(node.value.id)
            if owner is None:
                return None
            return _module_constants(owner).get(node.attr)
        return None

    constants: Dict[str, str] = {}
    for _ in range(4):
        before = len(constants)
        for name, value in pending.items():
            if name in constants:
                continue
            resolved = resolve(value, {name})
            if resolved is not None:
                constants[name] = resolved
        if len(constants) == before:
            break
    return constants


def _imported_modules(tree: ast.Module) -> Dict[str, str]:
    """Local alias -> module name, for `budget.case_budget`-style callables.

    Both spellings this package uses are read: `from . import budget` and
    `from tools.podman_e2e import budget, aio`. Anything else — a stdlib alias,
    say — is not a module of this suite and is resolved as a local object.
    """
    alias: Dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        inside_package = node.module == "tools.podman_e2e" or (
            node.level == 1 and node.module is None
        )
        if not inside_package:
            continue
        for name in node.names:
            alias[name.asname or name.name] = name.name
    return alias


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted_name(node.value)
        return f"{head}.{node.attr}" if head else node.attr
    return ""


def _case_callable(run_argument: ast.AST) -> str:
    """The callable a `Case(...)` wraps, as the source spells it."""
    body: ast.AST = run_argument
    if isinstance(run_argument, ast.Lambda):
        body = run_argument.body
    if isinstance(body, ast.Call):
        body = body.func
    return _dotted_name(body)


def _case_nodes(tree: ast.Module) -> List[ast.Call]:
    return [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id == "Case" and len(node.args) >= 3
    ]


def _dict_literal_keys(node: ast.Dict) -> Set[str]:
    return {key.value for key in node.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)}


def _merged_keys(
    call: ast.Call, module_tree: Optional[ast.Module], followed: Tuple[str, ...],
) -> Set[str]:
    """The keys ``evidence.update(module.helper(...))`` adds, read from the helper.

    The helper has to be a module of this package, reached through the alias this
    module imported it under, and has to build its record as a dict literal — the
    two conditions that make the keys knowable from source instead of guessed. A
    helper that is not found, is already being followed, or assembles its keys at
    run time contributes nothing rather than a wrong list.
    """
    if module_tree is None:
        return set()
    name = _dotted_name(call.func)
    if name.count(".") != 1:
        return set()
    head, _, tail = name.partition(".")
    module = _imported_modules(module_tree).get(head)
    if not module:
        return set()
    path = REPO_ROOT / "tools" / "podman_e2e" / f"{module}.py"
    if not path.is_file():
        return set()
    label = f"{module}.{tail}"
    if label in followed:
        return set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    helper = _function_node(tree, tail)
    if helper is None or not any(isinstance(node, ast.Return) and isinstance(node.value, ast.Dict)
                                 for node in ast.walk(helper)):
        return set()
    return set(evidence_keys(helper, tree, (*followed, label)))


def evidence_keys(
    function: ast.FunctionDef,
    module_tree: Optional[ast.Module] = None,
    _followed: Tuple[str, ...] = (),
) -> List[str]:
    """The evidence keys a driver's own source records.

    Five shapes count, because they are the five the runner turns into a
    ``CaseResult.evidence`` entry: ``evidence["key"] = ...``, a dict literal
    assigned to ``evidence``, a dict literal the driver returns, a driver that
    assigns the verdict of one helper to ``evidence`` and returns it, and a
    driver that merges a helper's fixed record in with ``evidence.update(...)``.
    The fourth is a delegation, not a record of its own: read literally it would
    report a builder such as ``_data_plane_case`` as carrying no evidence at all,
    which is how a tuple case loses the facts its helper does write. The fifth is
    the same blind spot one level down — ``evidence.update(ingress.evidence(...))``
    keeps the keys in another module, so a driver that published only its own
    literals would report fewer facts than the run records. A helper is followed
    by name once, inside this package, and only when it returns a dict literal,
    so a cycle or a helper that computes its keys stops the walk instead of
    looping on it.
    """
    keys: Set[str] = set()
    delegated: Optional[ast.FunctionDef] = None
    target_tree: Optional[ast.Module] = None
    assignments = [
        node for node in ast.walk(function)
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "evidence"
    ]
    returns_evidence = any(
        isinstance(node, ast.Return) and isinstance(node.value, ast.Name)
        and node.value.id == "evidence"
        for node in ast.walk(function)
    )
    for node in ast.walk(function):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                and node.value.id == "evidence":
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                keys.add(node.slice.value)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            if any(isinstance(target, ast.Name) and target.id == "evidence" for target in node.targets):
                keys |= _dict_literal_keys(node.value)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
            keys |= _dict_literal_keys(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "update" and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "evidence" and len(node.args) == 1 \
                and isinstance(node.args[0], ast.Call):
            keys |= _merged_keys(node.args[0], module_tree, (*_followed, function.name))
    if module_tree is not None and len(assignments) == 1 and returns_evidence \
            and isinstance(assignments[0].value, ast.Call):
        name = _dotted_name(assignments[0].value.func)
        target_tree, target_name = module_tree, name
        if name.count(".") == 1:
            # `aio._data_plane_case`: a helper of another module of this package,
            # named through the alias this module imported it under.
            head, _, tail = name.partition(".")
            sibling_module = _imported_modules(module_tree).get(head)
            sibling = REPO_ROOT / "tools" / "podman_e2e" / f"{sibling_module}.py" if sibling_module else None
            target_tree = ast.parse(sibling.read_text(encoding="utf-8")) if sibling and sibling.is_file() else None
            target_name = tail
        elif name.count(".") > 1:
            target_tree = None
        if target_tree is not None and target_name != function.name and target_name not in _followed:
            delegated = _function_node(target_tree, target_name)
    if delegated is not None:
        keys |= set(evidence_keys(delegated, target_tree, (*_followed, function.name)))
    return sorted(keys)


def _resolve_callable(
    topology: str, dotted: str, module_tree: ast.Module, aliases: Dict[str, str],
) -> Optional[Tuple[str, str]]:
    """Resolve a `Case` callable to (file stem, name) or None when it is not ours.

    A bare name and a `product.method` belong to the topology's own module; a
    `budget.case_budget` names another module of this package.
    """
    head, _, tail = dotted.partition(".")
    if tail and head in aliases:
        target = REPO_ROOT / "tools" / "podman_e2e" / f"{aliases[head]}.py"
        if not target.is_file():
            return None
        target_tree = ast.parse(target.read_text(encoding="utf-8"))
        names = {node.name for node in target_tree.body if isinstance(node, ast.FunctionDef)}
        return (aliases[head], tail) if tail in names else None
    if tail:
        classes = [node for node in module_tree.body if isinstance(node, ast.ClassDef)]
        for cls in classes:
            if any(isinstance(item, ast.FunctionDef) and item.name == tail for item in cls.body):
                return (DRIVER_MODULES[topology].stem, f"{cls.name}.{tail}")
        return None
    names = {node.name for node in module_tree.body if isinstance(node, ast.FunctionDef)}
    return (DRIVER_MODULES[topology].stem, head) if head in names else None


def _function_node(module_tree: ast.Module, name: str) -> Optional[ast.FunctionDef]:
    """The driver node for a resolved callable (`Class.method` resolves to the method)."""
    if "." in name:
        _, _, method = name.partition(".")
        for cls in module_tree.body:
            if isinstance(cls, ast.ClassDef):
                for item in cls.body:
                    if isinstance(item, ast.FunctionDef) and item.name == method:
                        return item
        return None
    for node in module_tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    return None


def matrix_driven_ids(topology: str) -> Set[str]:
    """The case ids the matrix-driven builders mint, taken from the catalog's own rows."""
    return {
        entry["id"] for entry in data_plane_cases()
        if entry["topology"] == [topology] and "-DP-" in entry["id"]
    }


def run_starts(path: Path = REPO_ROOT / "tools" / "podman_e2e" / "topology.py") -> List[Dict[str, Any]]:
    """The start sequence a run performs, read from the topology's own `create()`.

    A per-case fixture list cannot be derived from a driver's source: a case
    consumes a fixture through an endpoint or a container, not a declared
    dependency, so `AIO-NEG-DEST` reads the echo endpoint through
    `endpoint_records` without naming any echo attribute. Nor can the fixtures
    be told apart from the rest of the contour by a syntactic marker, which is
    why this records the whole sequence with the markers it does have instead of
    a guessed classification: the client container is started with
    `image_alias=FIXTURE_IMAGE`, so that marker does not separate the
    `dns`/`echo` fixtures from it, and `target`, `untrusted_client` and `node`
    carry no marker at all. What the source does prove is which steps
    `create()` performs, and that is what is recorded.
    """
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    aliases = _imported_modules(tree)
    acme_modules = {alias for alias, module in aliases.items() if module == "acme_fixture"}
    steps: Dict[str, ast.FunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name.startswith("_start_"):
            steps[node.name[len("_start_"):]] = node

    created: Set[str] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef) and node.name == "create"):
            continue
        for call in ast.walk(node):
            if isinstance(call, ast.Call):
                name = _dotted_name(call.func)
                if name.startswith("self._start_"):
                    created.add(name[len("self._start_"):])

    starts: List[Dict[str, Any]] = []
    for step in sorted(created):
        body = steps.get(step)
        if body is None:
            raise CatalogError(f"topology starts {step!r}, which has no _start_{step} body to read")
        starts.append({
            "step": step,
            "started_by": _display(path),
            "scope": "run",
            "fixture_image": any(
                keyword.arg == "image_alias"
                and isinstance(keyword.value, ast.Name) and keyword.value.id == "FIXTURE_IMAGE"
                for call in ast.walk(body) if isinstance(call, ast.Call)
                for keyword in call.keywords
            ),
            "acme_module": any(
                isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id in acme_modules
                for node in ast.walk(body)
            ),
        })
    return starts


def _run_start_errors(catalog: Dict[str, Any]) -> List[str]:
    """The catalog's start inventory is the topology's own `create()` sequence."""
    errors: List[str] = []
    recorded = catalog.get("run_starts")
    if not isinstance(recorded, list) or not recorded:
        errors.append("the catalog records no run_starts inventory, so a run's start sequence is unstated")
        return errors
    derived = {entry["step"]: entry for entry in run_starts()}
    stated: Dict[str, Dict[str, Any]] = {}
    for entry in recorded:
        step = entry.get("step")
        if step in stated:
            errors.append(f"start step {step!r} is recorded twice")
        stated[step] = entry
        if step not in derived:
            errors.append(f"start step {step!r} is recorded, but no topology `create()` performs it")
            continue
        for field_name in ("started_by", "scope", "fixture_image", "acme_module"):
            if entry.get(field_name) != derived[step][field_name]:
                errors.append(
                    f"start step {step!r}: {field_name} is {entry.get(field_name)!r}, "
                    f"the topology says {derived[step][field_name]!r}"
                )
    for step in sorted(set(derived) - set(stated)):
        errors.append(f"start step {step!r} is performed by the topology and not recorded")
    for case in catalog.get("cases", []):
        if "fixtures" in case:
            errors.append(
                f"{case.get('id')}: a per-case fixtures list cannot be derived from the driver, "
                "so it is refused rather than guessed; the run-level sequence is `run_starts`"
            )
    return errors


def driver_registry() -> Dict[str, Dict[str, Dict[str, Any]]]:
    """case id -> topology -> {driver, evidence}, read from the code that runs it.

    Raises ``CatalogError`` when a `Case` names a callable this package does not
    define, or when a builder mints ids outside the closed matrix-driven list:
    both are cases the catalog could not check, so they are refused here rather
    than recorded as if they had been.
    """
    registry: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for topology, path in DRIVER_MODULES.items():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = _string_constants(tree)
        aliases = _imported_modules(tree)

        def record(case_id: str, dotted: str) -> None:
            resolved = _resolve_callable(topology, dotted, tree, aliases)
            if resolved is None:
                raise CatalogError(
                    f"{topology}: Case({case_id!r}) names {dotted!r}, which this package does not define"
                )
            module, name = resolved
            function_tree = tree if module == path.stem else ast.parse(
                (REPO_ROOT / "tools" / "podman_e2e" / f"{module}.py").read_text(encoding="utf-8")
            )
            function = _function_node(function_tree, name)
            if function is None:
                raise CatalogError(f"{topology}: {module}:{name} has no function body to read")
            registry.setdefault(case_id, {})[topology] = {
                "driver": f"{module}:{name}",
                "evidence": evidence_keys(function, function_tree),
            }

        for node in _case_nodes(tree):
            first = node.args[0]
            dotted = _case_callable(node.args[2])
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                record(first.value, dotted)
            elif isinstance(first, ast.Name) and first.id in constants:
                record(constants[first.id], dotted)
            elif isinstance(first, ast.Attribute) and isinstance(first.value, ast.Name):
                owner = _imported_modules(tree).get(first.value.id)
                sibling = REPO_ROOT / "tools" / "podman_e2e" / f"{owner}.py"
                if owner is None or not sibling.is_file():
                    raise CatalogError(f"{topology}: Case id {ast.unparse(first)} has no resolvable constant")
                sibling_constants = _string_constants(ast.parse(sibling.read_text(encoding="utf-8")))
                if first.attr not in sibling_constants:
                    raise CatalogError(f"{topology}: Case id {ast.unparse(first)} is not a literal constant")
                record(sibling_constants[first.attr], dotted)
            else:
                builder = dotted or ast.unparse(first)
                if (path.stem, builder) not in MATRIX_DRIVEN_BUILDERS:
                    raise CatalogError(
                        f"{topology}: Case({ast.unparse(first)!r}) mints ids this catalog cannot check; "
                        f"add {builder!r} to MATRIX_DRIVEN_BUILDERS with the ids it produces"
                    )

        for builder in sorted(name for module, name in MATRIX_DRIVEN_BUILDERS if module == path.stem):
            function = _function_node(tree, builder)
            if function is None:
                raise CatalogError(f"{topology}: the declared matrix-driven builder {builder!r} is gone")
            for case_id in sorted(matrix_driven_ids(topology)):
                registry.setdefault(case_id, {})[topology] = {
                    "driver": f"{path.stem}:{builder}",
                    "evidence": evidence_keys(function, tree),
                }
    return registry


# Some live-parity scenarios are witnessed by a container case that carries a
# different id: DP-01 quantifies over every active endpoint and client, and the
# case that quantifies over exactly those tuples is AIO-MATRIX / MN-MATRIX. Which
# container case witnesses a given live sentence is a judgement the source cannot
# make for us, so it is declared here — and pinned from both sides: the named case
# must be one the code builds for that topology, and the evidence written into the
# catalog entry is read out of that case rather than typed by hand.
#: The negative requirement's scenarios are numbered by position, and those
#: numbers collide with the rows of the matrix the first scenario prints: the
#: case built for scenario two carried the id `NEG-02` while witnessing row
#: `NEG-14`, so an auditor matching by id read "target SSH port closed" and found
#: a duplicate-claim refusal. Each case is therefore named after the row it
#: witnesses, and a conjunction after the rows it quantifies over.
CASE_ID_OVERRIDES: Dict[str, str] = {
    "NEG-01": "NEG-01-15",
    "NEG-02": "NEG-14",
    "NEG-03": "NEG-13",
    "NEG-04": "NEG-01-10",
    "NEG-05": "NEG-11-12",
    "NEG-06": "NEG-15",
    "NEG-07": "NEG-ALL-PASS",
    "NEG-08": "NEG-NOT-SKIPPED",
}

LIVE_PARITY_OBSERVERS: Dict[str, Dict[str, str]] = {
    "DP-01": {"aio": "AIO-MATRIX", "multi-node": "MN-MATRIX"},
    # The live sentence is about the budget a single request's handshake gets
    # when the resolver stalls: at least half of the request's allowance and
    # never below ten seconds. The probe that carries the payload splits its
    # budget that way, and `case_data_plane` requires both halves on every tuple,
    # so the REALITY tuple of either contour is the case that reads the numbers
    # back. What it states is the container's analogue — one request's budget —
    # and docs/PODMAN_E2E_DISCOVERY.md records that difference.
    "DP-02": {"aio": "AIO-DP-REALITY-xray", "multi-node": "MN-DP-panel-REALITY-xray"},
    # The Mihomo YAML the probe launches is read back from the file Mihomo loads:
    # every served proxy, group and rule preserved, each listener on a free
    # loopback port, and the controller pinned to 127.0.0.1 with `allow-lan`
    # false. Any Mihomo tuple reports the same document, because the document is
    # the served profile rather than the tuple; the REALITY one is named.
    "DP-05": {"aio": "AIO-DP-REALITY-mihomo", "multi-node": "MN-DP-panel-REALITY-mihomo"},
    # A real engine process sends one request through the selected outbound, and
    # the live sentence asks for two more facts beside the 200: the egress address
    # and packet evidence that grew on that VPS during the request window. Every
    # matrix tuple now runs inside a capture on each host of its contour, so the
    # case asserts the address the host itself reports saw at least one segment on
    # the proxy port and that no other host saw one. That is a per-source
    # attribution in place of the live runner's delta of an aggregate counter,
    # which the same requirement refuses as a PASS fallback; the difference is
    # recorded in docs/PODMAN_E2E_DISCOVERY.md.
    "DP-04": {"aio": "AIO-DP-REALITY-xray", "multi-node": "MN-DP-panel-REALITY-xray"},
    # The Mihomo half of the same tuple: the YAML the Panel served is the document
    # the engine dialled, and the capture brackets the request it carried.
    "DP-06": {"aio": "AIO-DP-REALITY-mihomo", "multi-node": "MN-DP-panel-REALITY-mihomo"},
    # A Node request is the same body with the node named, and the sentence's
    # whole content is that the Node served it rather than the Panel, so these
    # two are witnessed only where a second node exists. The All-in-One contour is
    # absent by construction: one host has no Node to be confused with.
    "DP-07": {"multi-node": "MN-DP-node-REALITY-xray"},
    "DP-08": {"multi-node": "MN-DP-node-REALITY-mihomo"},
    # The live contract asks for the status an absent User-Agent produces. The
    # container case asks every served path rather than `/v2ray-json` alone and
    # pins the code the pinned Panel answers, which is the same product rule read
    # more strictly; the divergence is recorded in docs/PODMAN_E2E_DISCOVERY.md.
    "SUB-01": {"aio": "SUB-UA-ABSENT"},
    # 8/9/10 is the count a Panel and a Node together serve; an All-in-One
    # install serves one per inbound as well, 4 or 5, and the page records that
    # the topology, not the product, explains the number. SUB-SERVED reads the
    # profiles back from the pinned Xray binary and requires one per inbound,
    # every transport the matrix declares, and the configured fingerprint.
    "SUB-02": {"aio": "SUB-SERVED", "multi-node": "SUB-SERVED"},
    # The Mihomo YAML half of the same case: one proxy per inbound (8/9/10 on a
    # cluster, 4/5 on one host), `client-fingerprint` equal to the configured
    # preset, no duplicate names, and a routing-rule family a client would
    # actually route through.
    "SUB-04": {"aio": "SUB-SERVED", "multi-node": "SUB-SERVED"},
    # The Xray JSON half, read clause by clause. `SUB-SERVED` asks the status, the
    # media type every representation is served with, the `no-store` the public
    # edge adds, and that the pinned Xray binary accepts each served profile — the
    # clause that names this sentence's own validator. It also compares every
    # served outbound with `GET /api/hosts` on address and SNI plus the path that
    # tells two inbounds on one name apart, and scans each representation for the
    # keys the product writes into its own environment files — the Panel's
    # `APP_SECRET` and the Node's `SECRET_KEY` — plus the administrator's password,
    # in four encodings, while requiring that no document carries a server-side
    # private key field. The live text's "all mandatory response headers" is
    # claimed only for the header it names itself, `Cache-Control: no-store`; the
    # other response headers are recorded as facts, not asserted, because no
    # container case reads one.
    "SUB-03": {"aio": "SUB-SERVED", "multi-node": "SUB-SERVED"},
    # The live sentence asks for three things on one connection to the panel's
    # name: TLS terminates, the certificate names that domain, and the Panel API
    # answers. AIO-01 asserts all three — an authenticated `/api/nodes` call on
    # the host and a client-side fetch pinned to the panel's SAN over TLS 1.3 —
    # so it is read as the stricter form. The Multi-Node contour is deliberately
    # absent: TLS-01 proves the Panel's public HTTPS and its certificate policy,
    # but no case there calls the Panel API over the public name (CLUS-01/02/03
    # read it over the loopback), so the third clause would be claimed, not
    # witnessed.
    "NGX-01": {"aio": "AIO-01"},
    # The cover must hand out the cover site and never a management interface.
    # COVER-01 asks nine management paths on four ways into the cover
    # listener and requires the site's own 404 page on every one, with the panel
    # name as the control where the same read is refused by the Panel.
    # NGX-COVER-ROUTE is the cluster's version of that claim after the same
    # probe was added there: the cover pair, the REALITY name without REALITY
    # authentication and an SNI the stream map does not list each refuse all
    # nine paths with the rendered 404.html.
    "NGX-02": {"aio": "COVER-01", "multi-node": "NGX-COVER-ROUTE"},
    # The fallback half: a client that reaches the node with an unrecognised
    # REALITY handshake, or with a name the stream map does not list, lands on
    # the rendered cover page rather than on anything the deployment manages.
    # Both cases serve that page byte for byte from the client, over the REALITY
    # lineage for the REALITY name and without a name pin for the unlisted one.
    "NGX-03": {"aio": "COVER-01", "multi-node": "NGX-COVER-ROUTE"},
    # Both halves of the sentence in one verdict: the intended host recorded at
    # least one matching packet and the other recorded none, with the egress
    # address asserted beside them. Only a cluster has an "other VPS", so this is
    # witnessed in the Multi-Node contour and the All-in-One host is absent by
    # construction rather than by omission.
    "PKT-01": {"multi-node": "MN-DP-panel-REALITY-xray"},
    # Four degradations against a real request — no capture tool, no identity, a
    # window that ran out before the harness stopped it, and an identity channel
    # that did not travel the request's path, which is what a NAT looks like from
    # the target. Each has to come back INCOMPLETE, the non-matching source is
    # recorded for the last one, no counter is read as an answer, and no capture
    # file or payload is left on any host.
    "PKT-02": {"aio": "AIO-PKT-02"},
    # A real Node request judged as the Panel's: the payload is right, the SNI
    # is right, the egress address is right, and the capture at the Node still
    # refuses the case.
    "PKT-03": {"multi-node": "MN-PKT-03"},
    # The Node dispatch is traced on the Panel the way the live runner traces
    # its own: strace installed there, the trace written there, the scan and the
    # removal there, so ``envp`` never leaves the host. One case holds all three
    # sentences: the acceptance fixtures say this host's observer captures a long
    # argument whole under both execve and execveat and keeps a 128-element argv
    # unabbreviated, and the scan says the dispatch's own vectors are complete and
    # carry no raw or base64 SECRET_KEY. The live sentence also covers the remote
    # Node's processes up to the SSH boundary; this contour observes the same
    # local tree and records in docs/PODMAN_E2E_DISCOVERY.md that the remote side
    # is beyond it.
    "NODE-01": {"multi-node": "MN-ARGV-OBSERVER"},
    "NODE-02": {"multi-node": "MN-ARGV-OBSERVER"},
    "NODE-03": {"multi-node": "MN-ARGV-OBSERVER"},
    # The install case is where a configured version is compared with an installed
    # one: it interrogates the Panel, the node and the Xray core through their own
    # binaries, records all three against the pin this deployment configured, and
    # fails the install when a component reports something else or cannot be read
    # at all. What differs from the live sentence is the pin's source — the
    # container passes an explicit version where the live runner's channel default
    # is `latest`, which asks only that a version be reported — and that the
    # comparison lives in the case rather than in a post-install phase of its own;
    # docs/PODMAN_E2E_DISCOVERY.md records both.
    "VER-01": {"aio": "AIO-INSTALL", "multi-node": "MN-INSTALL"},
    # The installer pin is not reachable by running the install the live runner
    # runs: the container would take the floating `main` download unless the pin
    # were set, and this workstation bind-mounts a bundled installer into /repo
    # besides. AIO-NEG-PIN therefore asks the product's own pin functions and then
    # calls its install entrypoint with a scratch SCRIPT_DIR, so the refused branch
    # is the pinned one and the node binary is proven untouched afterwards.
    "VER-02": {"aio": "AIO-NEG-PIN"},
    # Both cores are read through their own binaries and compared with each other
    # on every matrix tuple: the client engine reports its version and the node
    # that served the tuple reports the core it deployed, and the tuple is refused
    # unless the two are the same pinned version. The install case carries the
    # sentence's other half — the core is read through `rw-core`, and three
    # components read through one binary is refused — so the divergence recorded in
    # docs/PODMAN_E2E_DISCOVERY.md is that the client/server comparison is a
    # data-plane tuple here rather than a post-install phase.
    "VER-03": {"aio": "AIO-DP-REALITY-xray", "multi-node": "MN-DP-panel-REALITY-xray"},
    # The sentence's subject is the two client cores, and the container's engine
    # container is one binary per run, read through its own version argument and
    # required to carry the configured pin before it is used. The clause that the
    # client must match the core the node deployed is asserted only on the Xray
    # tuple, because the deployed core is the Xray core the node supervises.
    "DP-03": {"aio": "AIO-DP-REALITY-xray", "multi-node": "MN-DP-panel-REALITY-xray"},
    # The live sentence is about a delta of listener counters that unrelated
    # background traffic makes unattributable, and the verdict it demands is
    # INCOMPLETE with the non-matching sources recorded. The container refuses
    # counters as evidence altogether and attributes each segment to the address
    # the target itself reported, so the branch the sentence names is the one
    # `ingress` takes when every captured packet came from an address other than
    # the client's. `AIO-PKT-02` is the case that reaches it — its last degradation
    # is the container's NAT, where the counted source is not the source the
    # target named — and the cluster contour asks the same question on every tuple
    # instead of in a case of its own.
    "DP-13": {"aio": "AIO-PKT-02"},
    # The Data Plane is explicitly disabled and the live runner records the
    # skipped cases as SKIP with an overall of INCOMPLETE. This contour has no
    # switch that disables its subject, so `DP-14` is left for 9.3: the aggregate
    # it would read is asserted by `GATE-STATUS` (a skip beside a pass is still
    # not green), but the run the sentence describes — the Data Plane turned off
    # for the whole suite — is one this suite cannot produce.
    # Any failing runtime case makes the run FAIL, and the report names it. The
    # case produces one failing tuple of the twenty a Vision-enabled cluster owes
    # — eighteen on one host — and requires the aggregate to be FAIL.
    "DP-15": {"aio": "GATE-STATUS", "multi-node": "GATE-STATUS"},
    # Two of the runtime cases fail and the rest pass: the case requires overall
    # FAIL, requires the two failing ids to be the only ones marked FAIL, and
    # requires each message to name its own case. On a cluster that is the live
    # sentence's fourteen of sixteen; on one host it is six of eight, and the
    # topology explains the smaller number.
    "RES-01": {"aio": "GATE-STATUS", "multi-node": "GATE-STATUS"},
    # The run that decided nothing is told apart from the run that failed: every
    # runtime case comes back INCOMPLETE, the aggregate is INCOMPLETE and no case
    # is marked FAIL — the verdict the eight undecided All-in-One tuples of the run
    # on 15 November earned. The Vision half then fails one core and one Vision
    # tuple and requires both to be named in result.json and carried as a
    # `<failure>` in junit.xml, which is all a CI reader sees.
    "RES-02": {"aio": "GATE-STATUS", "multi-node": "GATE-STATUS"},
    # The schema itself. The live report names `test_run_id`, `repository_commit`,
    # `started_at`/`finished_at`, `control_machine`, `panel`, `node`, `trust`,
    # `results`, `traffic` and `overall`; this suite writes `run_id`,
    # `environment.repository`, `started` plus `duration`, `cases` and `overall`,
    # because the two hosts of a cluster run are its own containers and it has no
    # ACME trust block to describe. The case requires every field the container
    # schema promises and every case field in it, and the mapping is recorded in
    # docs/PODMAN_E2E_DISCOVERY.md.
    "RES-03": {"aio": "GATE-STATUS", "multi-node": "GATE-STATUS"},
    # Teardown is decided by a configuration file and a hook rather than by a
    # host, so one case witnesses the whole policy on both contours: it writes a
    # real mode-0600 configuration, loads it through the product's own preflight
    # and hands it to the product's own teardown. DESTROY is refused while the
    # file is read, which is what "before any remote modification" means here —
    # there is no remote, and the refusal precedes the object that could reach
    # one.
    "TD-01": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # PRESERVE answers PASS while two SSH clients that raise on any attribute read
    # are handed in, so the case measures that the policy consults no host. The
    # record it returns is asserted to carry the teardown status alone, because a
    # record that restates the test outcome is the coupling the sentence refuses.
    "TD-02": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # Eleven refusals, each with its own message: four mandatory values, a
    # relative path, a symlink, a directory, an absent file, a non-executable
    # hook, a group-writable one and a malformed digest, plus the foreign-owned
    # hook where the runner can create one. The digest's second check is the
    # tampering clause — the same configuration is accepted, the hook's bytes
    # change, and execution refuses it.
    "TD-03": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # The hook is a Python program at a path a shell would split into two
    # commands, and it records the program name it was executed as, the arguments
    # it was given and the JSON it read from stdin: an execution through `sh -c`
    # cannot run it at all, and a request in argv would be in that record. The
    # five reply shapes that are not a restored host are refused beside it, and
    # the timeout the sentence binds the call to is the one configuration
    # declares.
    "TD-04": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # The baseline comparison is the product's own, over the eight fields it
    # compares: matching manifests report the comparison as MATCHED and the
    # status as INCOMPLETE, because the pair lock and the complete ownership
    # comparison are still unimplemented — a PASS here would be the false pass
    # the sentence exists to refuse. One differing field is TEARDOWN_FAILED and
    # names the field.
    "TD-07": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # Four ways a hook fails to restore both hosts — a nonzero exit, a non-JSON
    # answer, JSON that is not an object, and a call that outlives
    # RESTORE_TIMEOUT — plus a host that came back with the install still on it,
    # which the disposable gate refuses. Every one is TEARDOWN_FAILED, and the
    # live reporter writes that status as a JUnit error beside a passing case, so
    # no reader of the report can take the run for green.
    "TD-08": {"aio": "GATE-TEARDOWN", "multi-node": "GATE-TEARDOWN"},
    # The pair-wide lock is a kernel `flock` held by a session on each host, so
    # the case drives the product's own `RemotePairLock` over real SSH into the
    # two containers: an occupied pair is a refusal that names the lock, and the
    # lock file that outlives its holder is not ownership.
    "LOCK-01": {"multi-node": "MN-LOCK"},
    # The lost session is the holder's own process, terminated inside the host as
    # a dropped connection ends it. What the case reads is the runner's verdict
    # afterwards — a gate on every mutating phase, and resumption as reacquisition
    # rather than a retry.
    "LOCK-02": {"multi-node": "MN-LOCK-LOSS"},
    # Every shape the sentence names is planted at the canonical path in both
    # hosts and refused there, with the object left exactly as it was: the case
    # reads `lstat` before and after each refusal rather than the exit status.
    "MLOCK-03": {"multi-node": "MN-LOCK-PATH"},
    # The commands, not the lock: the shipped `gowave-auto.sh` and
    # `gowave-backup.sh` entry points are run against the holder and each has to
    # print the lock's own refusal instead of its own post-lock sentence, with the
    # host's digests and the protocol's files unchanged. The Node half of the
    # sentence is named as not driven — a valid Node lease would reinstall it.
    "MLOCK-01": {"multi-node": "MN-LOCK-CLI"},
    # The lease the run hands its own child, in both transports it supports, and
    # the three ways it must stop authorizing: released, terminated, replayed.
    # Acceptance is asserted with the parent's session still alive and its lease
    # byte-identical, so "the child ran" cannot be "the child took a dropped lock".
    "MLOCK-02": {"multi-node": "MN-LOCK-NESTED"},
    # The run id is handed to the product's own validator against a real artifact
    # root: every hostile shape is refused with the rule it broke, the accepted
    # shapes resolve to a directory named below that root, and the runner's source
    # order proves it asked before it created a directory or opened an SSH client.
    "STATE-01": {"aio": "RUNID-01", "multi-node": "RUNID-01"},
    # The record is written by the product's own writer at mode 0600 and read back
    # by its own reader: a phase resumes only its own run, commit and non-secret
    # identity, a terminal phase is not repeated, prerequisites are read, and the
    # baseline is re-collected under both locks before the first remote write —
    # with the volatile fields tolerated because no gate reads them.
    "STATE-02": {"aio": "RESUME-01", "multi-node": "RESUME-01"},
    # Vision is two optional domains. Three of its scenarios are one node's own
    # configuration, which is `MN-VISION`'s question: the Panel-only and the
    # Node-only combinations ask it of each field in turn, and the disabled
    # combination is the same case's absent branch — exactly four inbounds and four
    # hosts per node, no certificate and no route. `MN-VISION` now also reads the
    # configuration the run was given back through the whitelist parser, so the
    # parsed answer and the Panel's own declaration are one statement.
    "VIS-01": {"multi-node": "MN-VISION"},
    "VIS-02": {"multi-node": "MN-VISION"},
    "VIS-07": {"multi-node": "MN-VISION"},
    # The both-configured combination adds the endpoint arithmetic to the same
    # per-node facts: five inbounds and five published hosts per node, ten in all.
    # `NGX-04` reads that beside its route on both contours, because the route to
    # 8444 and the cover fallback on 9444 are the scenario's other half.
    "VIS-03": {"aio": "NGX-04", "multi-node": "NGX-04"},
    # The two fields are configured independently and a duplicate is refused. That
    # clause is decided by the parser, so `VIS-CONFIG` writes the configuration
    # files and reads them back: four accepted combinations, eight duplicate
    # classes, and the runner's own exit before any host is read.
    "VIS-04": {"aio": "VIS-CONFIG", "multi-node": "VIS-CONFIG"},
    # A certificate failure has to abort the attempt and roll the host back.
    # `VIS-05` is its own driver under its own id: it asks for a Vision domain the
    # fixture resolver answers with NXDOMAIN, on the host the install already
    # provisioned, so the Vision stage is the one that fails — and it fails after
    # the Panel and REALITY lineages are already in place, which is what gives the
    # rollback something to preserve and the case digests to compare instead of
    # the installer's own account of itself.
    # **VIS-06 stays live-only.** Reporting an incomplete compensation instead of
    # hiding it needs a rollback that itself fails, which is a second injection on
    # top of the first.
    # Which host owes the Vision ports is decided before anything is contacted, and
    # both contours read the same eligibility decision, so `VIS-GATE` asks it of
    # both: the configured host is refused and the unconfigured one is not, and a
    # host exempt from 8444/9444 is still evaluated against the default set.
    "VIS-08": {"aio": "VIS-GATE", "multi-node": "VIS-GATE"},
    # A Panel credential is refused by three clauses — the signature over the
    # Panel's own `APP_SECRET`, the `exp` the middleware declares required, and
    # the administrator record it names — and `AIO-AUTH-NEG` sends four tokens
    # that are copies of the real one and each fail exactly one clause, then
    # reads the same route with the real token before and after. The Panel is the
    # Panel's on both contours, so one case answers for both.
    "NEG-15": {"aio": "AIO-AUTH-NEG", "multi-node": "AIO-AUTH-NEG"},
    # The duplicate is refused from `state.json` before the Panel client exists,
    # which is a fact about the Panel's own registration record: `MN-DUP-ADD`
    # runs the operator's verb a second time over a committed pair and reads the
    # journal, the state file and the Panel inventory on both sides of it. The
    # registration it duplicates is `node add`, which only a cluster performs —
    # the All-in-One install registers its local node inside the same transaction
    # and never exposes a second dispatch for a duplicate to collide with.
    "NEG-14": {"multi-node": "MN-DUP-ADD"},
    # Two corruptions of one archive: a container that does not read and a
    # database that does not open. `MN-BACKUP-BAD` writes one broken archive per
    # promise and asks the product's restore to refuse each before it mutates a
    # live file; the database variant carries a manifest that names the digest of
    # what it actually ships, so the integrity check the product runs on its
    # staged copy is the only gate left.
    "NEG-11-12": {"multi-node": "MN-BACKUP-BAD"},
    # The sentence is the aggregate: any declared scenario that did not reach PASS
    # leaves `negative_tests` not PASS. The container's aggregate is the one
    # `GATE-STATUS` builds — a run whose runtime cases fail reports FAIL and names
    # them, and a run whose runtime cases are all INCOMPLETE does not report PASS —
    # so the same case answers for both contours. The live field, `NOT_RUN` and
    # `PARTIAL` are the live runner's own vocabulary and stay live-only.
    "NEG-ALL-PASS": {"aio": "GATE-STATUS", "multi-node": "GATE-STATUS"},
    # The switch the sentence names does not exist here: this suite has no phase
    # to disable, and a declared case that is skipped is a FAIL rather than an
    # INCOMPLETE. What the container can prove is the other half — that a skipped
    # declaration never becomes a PASS — which is the rule `DP-14` reads for the
    # data plane and `skip_policy` enforces for every declared case.
    "NEG-NOT-SKIPPED": {"aio": "DP-14", "multi-node": "DP-14"},
    # The controller aborts before it asks for a password when the fingerprint it
    # was shown does not match the host's key. `SSHID-02` drives the product's own
    # bootstrap against a modelled transport and reads the authentication itself:
    # no `auth_password` call, no prompt, no write and no timer on the host.
    "BOOT-01": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "OP-01": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "OP-02": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "SSHID-01": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "SSHID-02": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "TSSH-01": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "TSSH-02": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    "BOOT-02": {"aio": "LOCAL-03", "multi-node": "LOCAL-03"},
    # The lock half of the teardown sentence, read on two real hosts: the pair is
    # taken in address order, a refused second host leaves the first free, a lost
    # holder session stops every mutating phase, and the replacement pair is taken
    # only after the release is confirmed on both hosts — a fresh token, with the
    # lost one refused by the product's own validator. The status half of the same
    # sentence (a mismatch is TEARDOWN_FAILED and a match is still not PASS) is
    # `GATE-TEARDOWN`'s, and provider snapshots are the live-only part named in the
    # entry's own split.
    "TD-05": {"multi-node": "MN-LOCK-LOSS"},
}


def apply_implementations(cases: List[Dict[str, Any]], registry: Dict[str, Dict[str, Dict[str, Any]]]) -> None:
    """Write the code's own implementation facts into the catalog entries."""
    known = {case["id"] for case in cases}
    unknown = sorted(set(registry) - known)
    if unknown:
        raise CatalogError(
            "the code runs cases the catalog does not define: " + ", ".join(unknown)
        )
    undeclared = sorted(set(LIVE_PARITY_OBSERVERS) - known)
    if undeclared:
        raise CatalogError(
            "an observer is mapped to a live scenario the catalog does not define: "
            + ", ".join(undeclared)
        )
    for case in cases:
        drivers = {
            topology: {**facts, "evidence": list(facts.get("evidence") or [])}
            for topology, facts in sorted(registry.get(case["id"], {}).items())
        }
        for topology, observer in sorted(LIVE_PARITY_OBSERVERS.get(case["id"], {}).items()):
            if topology in drivers:
                raise CatalogError(
                    f"{case['id']}: it runs as a case and is also mapped to the observer "
                    f"{observer!r} in {topology}, so one of the two is stale"
                )
            facts = registry.get(observer, {}).get(topology)
            if facts is None:
                raise CatalogError(
                    f"{case['id']}: the declared {topology} observer {observer!r} is not a Case "
                    "the code builds for that topology"
                )
            # A fresh list per entry: two entries sharing one list would be dumped
            # as a YAML anchor and alias, which reads as a link nobody declared.
            drivers[topology] = {
                **facts,
                "evidence": list(facts.get("evidence") or []),
                "case": observer,
            }
        case["drivers"] = drivers
        if drivers:
            case["driver_status"] = "implemented"
        elif case.get("driver_status") == "implemented":
            case["driver_status"] = "planned"


def load_promotions(path: Path = PROMOTIONS_PATH) -> Dict[str, Any]:
    """The promotion register: the criteria and the cases that met them.

    The register is an input, not a report. `build_catalog` reads it to decide
    which Podman-first cases have left `incubating`, so a hand edit of
    `tests/cases/catalog.yaml` cannot grant a state the register does not carry.
    """
    document = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if document.get("schema") != PROMOTION_SCHEMA:
        raise CatalogError(
            f"{path}: schema is {document.get('schema')!r}, expected {PROMOTION_SCHEMA!r}"
        )
    criteria = document.get("criteria") or {}
    promoted: Dict[str, Dict[str, Any]] = {}
    for entry in document.get("promotions") or []:
        case_id = entry.get("id")
        if case_id in promoted:
            raise CatalogError(f"{path}: {case_id} is listed twice")
        promoted[case_id] = dict(entry)
    return {"criteria": dict(criteria), "promoted": promoted}


def _promotion_errors(catalog: Dict[str, Any], promotions: Dict[str, Any]) -> List[str]:
    """The register and the catalog must agree about which case is where."""
    errors: List[str] = []
    criteria = promotions["criteria"]
    green_runs = criteria.get("green_runs")
    if not isinstance(green_runs, int) or green_runs < 1:
        errors.append(f"promotion criteria must declare a positive green_runs, not {green_runs!r}")
    if not str(criteria.get("review") or "").strip():
        errors.append("promotion criteria must state what the review is")
    minimum = green_runs if isinstance(green_runs, int) else 1

    by_id = {case.get("id"): case for case in catalog.get("cases", [])}
    for case_id, entry in sorted(promotions["promoted"].items()):
        case = by_id.get(case_id)
        if case is None:
            errors.append(f"{case_id}: the promotion register names no such case")
            continue
        if case.get("live_scenario"):
            errors.append(
                f"{case_id}: already live-parity, and the promotion path runs one way"
            )
            continue
        state = entry.get("state")
        if state != "podman-stable":
            errors.append(
                f"{case_id}: promotion state {state!r} is not reachable from the register; "
                f"live-parity is entered by a live scenario, not by an entry"
            )
        entry_runs = entry.get("green_runs")
        if not isinstance(entry_runs, int) or entry_runs < minimum:
            errors.append(
                f"{case_id}: promotion rests on {entry_runs!r} green runs, "
                f"the criteria require {minimum}"
            )
        if not str(entry.get("review") or "").strip():
            errors.append(f"{case_id}: promotion names no review")

    for case in catalog.get("cases", []):
        if case.get("live_scenario"):
            continue
        registered = case.get("id") in promotions["promoted"]
        expected = "podman-stable" if registered else "incubating"
        if case.get("state") != expected:
            errors.append(
                f"{case.get('id')}: state {case.get('state')!r}, but the promotion register "
                f"{'lists' if registered else 'does not list'} it, which makes it {expected!r}"
            )
        if registered and not case.get("promotion"):
            errors.append(f"{case.get('id')}: promoted, but carries no promotion record")
    return errors


def build_catalog(
    spec_path: Path = LIVE_SPEC,
    scenario_path: Path = SCENARIOS_PATH,
    promotion_path: Path = PROMOTIONS_PATH,
) -> Dict[str, Any]:
    scenarios = parse_live_spec(spec_path)
    environments = load_scenario_environments(scenario_path)
    promotions = load_promotions(promotion_path)
    promoted = promotions["promoted"]
    counters: Dict[str, int] = {}
    cases: List[Dict[str, Any]] = []
    for scenario in scenarios:
        prefix = REQUIREMENT_PREFIX.get(scenario.requirement)
        if not prefix:
            raise ValueError(f"No stable ID prefix for requirement: {scenario.requirement!r}")
        counters[prefix] = counters.get(prefix, 0) + 1
        positional = f"{prefix}-{counters[prefix]:02d}"
        case_id = CASE_ID_OVERRIDES.get(positional, positional)
        environment, note = classify(scenario.requirement, scenario.title, environments)
        if environment == "live-only":
            runs_in = ["live"]
            state = "live-only"
        elif environment == "partial":
            runs_in = ["podman", "live"]
            state = "live-parity"
        else:
            runs_in = ["podman", "live"]
            state = "live-parity"
        topologies = ["multi-node"] if scenario.requirement in MULTI_NODE_ONLY else ["aio", "multi-node"]
        if scenario.requirement == "Local-only live VPS credential handling":
            if scenario.title == "GitHub CI runs without target credentials":
                topologies = ["aio"]
            elif scenario.title == "Controller access lifecycle is exercised against real sshd":
                topologies = ["aio", "multi-node"]
        case: Dict[str, Any] = {
            "id": case_id,
            "requirement": scenario.requirement,
            "live_scenario": scenario.title,
            "assertion": scenario.assertion,
            "assertion_sha256": scenario.assertion_sha256,
            "runs_in": runs_in,
            "state": state,
            "environment": environment,
            "topology": topologies,
            "gate": "pre-push",
            "driver_status": "planned" if "podman" in runs_in else "not-applicable",
            "drivers": {},
            "steps": single_step(case_id),
        }
        if note:
            key = "partial_split" if environment == "partial" else "live_only_reason"
            case[key] = note
        case["promotion_target"] = None
        cases.append(case)

    extras = PODMAN_FIRST_CASES + data_plane_cases()
    manifest = matrix_data.load()
    for extra in extras:
        promotion = promoted.get(extra["id"])
        cases.append({
            "id": extra["id"],
            "requirement": extra["requirement"],
            "live_scenario": None,
            "assertion": extra["assertion"],
            "assertion_sha256": hashlib.sha256(extra["assertion"].encode("utf-8")).hexdigest(),
            "runs_in": ["podman"],
            "state": "podman-stable" if promotion else "incubating",
            "environment": "container",
            "topology": extra["topology"],
            "gate": case_gate(list(extra["topology"]), manifest),
            "driver_status": "planned",
            "drivers": {},
            "steps": extra.get("steps") or single_step(extra["id"]),
            "promotion_target": extra["promotion_target"],
            **({"promotion": promotion} if promotion else {}),
        })

    apply_implementations(cases, driver_registry())

    counts = {
        "live_total": len(scenarios),
        "container": sum(1 for c in cases if c["live_scenario"] and c["environment"] == "container"),
        "partial": sum(1 for c in cases if c["environment"] == "partial"),
        "live_only": sum(1 for c in cases if c["environment"] == "live-only"),
        "podman_first": len(extras),
        "total": len(cases),
    }
    spec_sha = hashlib.sha256(spec_path.read_bytes()).hexdigest()
    return {
        "version": CATALOG_VERSION,
        "schema": CATALOG_SCHEMA,
        "live_spec": str(spec_path.relative_to(REPO_ROOT)),
        "live_spec_sha256": spec_sha,
        "counts": counts,
        "run_starts": run_starts(),
        "expected_positive_case_counts": {
            "aio": {"pack_1": 6, "pack_2": 8, "pack_3": 10, "pack_4": 12},
            "multi-node": {
                "pack_1_1": 12,
                "pack_1_2": 14,
                "pack_2_1": 14,
                "pack_2_2": 16,
                "pack_3_3": 20,
                "pack_3_4": 22,
                "pack_4_3": 22,
                "pack_4_4": 24,
            },
        },
        "cases": cases,
    }


def load_catalog(path: Path = CATALOG_PATH) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def write_catalog(catalog: Dict[str, Any], path: Path = CATALOG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(catalog, sort_keys=False, allow_unicode=True, width=100),
        encoding="utf-8",
    )


def _matrix_row_label(row: Tuple[str, str, str, str]) -> str:
    topology, node, inbound, client = row
    where = f"{node}/{inbound}" if node else inbound
    return f"{topology}/{where}/{client}"


def _journey_errors(catalog: Dict[str, Any]) -> List[str]:
    """Validate stable journey/step IDs, dependencies and explicit matrix tuples."""
    errors: List[str] = []
    schema = catalog.get("schema")
    if schema != CATALOG_SCHEMA:
        errors.append(f"Catalog schema is {schema!r}, expected {CATALOG_SCHEMA!r}")
    if catalog.get("version") != CATALOG_VERSION:
        errors.append(
            f"Catalog version is {catalog.get('version')!r}, expected {CATALOG_VERSION}"
        )
    data = matrix_data.load()
    inbounds = {str(entry["id"]): entry for entry in data.get("inbounds") or []}
    clients = {str(entry["id"]) for entry in data.get("clients") or []}
    data_plane_clients = set(matrix_data.clients(data, data_plane_only=True))
    nodes = {
        str(node)
        for node in (data.get("topologies") or {}).get(matrix_data.MULTI_NODE, {}).get("nodes") or []
    }
    claimed: Dict[Tuple[str, str, str, str], str] = {}
    for case in catalog.get("cases", []):
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id:
            continue
        steps = case.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"{case_id}: journey declares no steps")
            continue
        seen: Dict[str, int] = {}
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                errors.append(f"{case_id}: step {index} is not a mapping")
                continue
            missing = [field_name for field_name in STEP_FIELDS if field_name not in step]
            unknown = [field_name for field_name in step if field_name not in STEP_FIELDS]
            label = f"{case_id}/{step.get('id') if isinstance(step.get('id'), str) else index}"
            if missing:
                errors.append(f"{label}: step is missing fields {missing}")
            if unknown:
                errors.append(f"{label}: step declares unknown fields {unknown}")
            step_id = step.get("id")
            if not isinstance(step_id, str) or not STEP_ID_RE.match(step_id):
                errors.append(f"{case_id}: step {index} id {step_id!r} is not a stable kebab-case step id")
            elif step_id in seen:
                errors.append(f"{case_id}: step id {step_id!r} is declared twice")
            else:
                seen[step_id] = index
            depends = step.get("depends_on")
            if not isinstance(depends, list) or any(not isinstance(item, str) for item in depends):
                errors.append(f"{label}: depends_on must be a list of step ids")
            else:
                if len(set(depends)) != len(depends):
                    errors.append(f"{label}: depends_on names a step twice")
                for dependency in depends:
                    if dependency not in seen or seen[dependency] >= index:
                        errors.append(
                            f"{label}: depends_on {dependency!r} is not an earlier step of the journey"
                        )
            tuples = step.get("matrix_tuples")
            if not isinstance(tuples, list):
                errors.append(f"{label}: matrix_tuples must be a list")
                continue
            if not tuples:
                continue
            topologies = list(case.get("topology") or [])
            if len(topologies) != 1:
                errors.append(
                    f"{label}: a step with matrix tuples must belong to one topology, "
                    f"the entry names {topologies}"
                )
                topology: Optional[str] = None
            else:
                topology = str(topologies[0])
            tuple_ids: Set[str] = set()
            for tuple_index, entry in enumerate(tuples):
                tuple_label = f"{label} tuple {tuple_index}"
                if not isinstance(entry, dict):
                    errors.append(f"{tuple_label} is not a mapping")
                    continue
                tuple_missing = [field_name for field_name in TUPLE_FIELDS if field_name not in entry]
                tuple_unknown = [field_name for field_name in entry if field_name not in TUPLE_FIELDS]
                if tuple_missing:
                    errors.append(f"{tuple_label}: is missing fields {tuple_missing}")
                if tuple_unknown:
                    errors.append(f"{tuple_label}: declares unknown fields {tuple_unknown}")
                for field_name in ("inbound", "client", "transport", "path", "security", "control"):
                    value = entry.get(field_name)
                    if not isinstance(value, str) or not value.strip():
                        errors.append(f"{tuple_label}: {field_name} must be a non-empty string")
                node = entry.get("node")
                if node is not None and (not isinstance(node, str) or not node.strip()):
                    errors.append(f"{tuple_label}: node must be a non-empty string or null")
                if entry.get("path") not in TUPLE_PATHS:
                    errors.append(
                        f"{tuple_label}: path {entry.get('path')!r} is not one of {list(TUPLE_PATHS)}"
                    )
                if entry.get("control") not in TUPLE_CONTROLS:
                    errors.append(
                        f"{tuple_label}: control {entry.get('control')!r} is not one of {list(TUPLE_CONTROLS)}"
                    )
                inbound = inbounds.get(str(entry.get("inbound")))
                if inbound is None:
                    errors.append(
                        f"{tuple_label}: inbound {entry.get('inbound')!r} is not declared in the matrix"
                    )
                else:
                    for field_name in ("transport", "security"):
                        if entry.get(field_name) != str(inbound.get(field_name)):
                            errors.append(
                                f"{tuple_label}: {field_name} {entry.get(field_name)!r} does not match "
                                f"the matrix inbound {inbound.get('id')!r} ({inbound.get(field_name)!r})"
                            )
                client = str(entry.get("client"))
                if client not in clients:
                    errors.append(f"{tuple_label}: client {client!r} is not declared in the matrix")
                elif client not in data_plane_clients:
                    errors.append(f"{tuple_label}: client {client!r} is not a data-plane matrix client")
                key = matrix_tuple_id(entry)
                if key in tuple_ids:
                    errors.append(f"{label}: matrix tuple {key!r} is declared twice in the step")
                tuple_ids.add(key)
                if topology is None:
                    continue
                if topology == matrix_data.AIO:
                    if node is not None:
                        errors.append(f"{tuple_label}: the All-in-One topology has no node {node!r}")
                elif topology == matrix_data.MULTI_NODE:
                    if node not in nodes:
                        errors.append(
                            f"{tuple_label}: node {node!r} is not declared in the matrix "
                            f"{sorted(nodes)}"
                        )
                else:
                    errors.append(
                        f"{tuple_label}: topology {topology!r} carries no data-plane matrix tuple"
                    )
                    continue
                row = (topology, str(node or ""), str(entry.get("inbound")), client)
                owner = f"{label}"
                if row in claimed:
                    errors.append(
                        f"matrix tuple {_matrix_row_label(row)} is claimed by both {claimed[row]} and {owner}"
                    )
                else:
                    claimed[row] = owner

    expected: Set[Tuple[str, str, str, str]] = set()
    for inbound in matrix_data.declared_inbounds(data):
        inbound_id = str(inbound["id"])
        for client in data_plane_clients:
            expected.add((matrix_data.AIO, "", inbound_id, client))
            for node in nodes:
                expected.add((matrix_data.MULTI_NODE, node, inbound_id, client))
    for row in sorted(expected - set(claimed)):
        errors.append(
            f"matrix tuple {_matrix_row_label(row)} is required by tests/cases/matrix.yaml "
            "but no catalog step claims it"
        )
    for row in sorted(set(claimed) - expected):
        errors.append(
            f"matrix tuple {_matrix_row_label(row)} is not a required combination of "
            "tests/cases/matrix.yaml"
        )
    return errors


def validate_catalog(catalog: Dict[str, Any], spec_path: Path = LIVE_SPEC) -> List[str]:
    errors: List[str] = []
    scenarios = parse_live_spec(spec_path)
    by_live: Dict[Tuple[str, str], Dict[str, Any]] = {}
    ids: Dict[str, Dict[str, Any]] = {}
    for case in catalog.get("cases", []):
        case_id = case.get("id")
        if not case_id:
            errors.append("Catalog case without an id")
            continue
        if case_id in ids:
            errors.append(f"Duplicate case id: {case_id}")
        ids[case_id] = case
        if case.get("live_scenario"):
            key = (case.get("requirement", ""), case["live_scenario"])
            if key in by_live:
                errors.append(f"Duplicate live scenario mapping: {key[0]} / {key[1]}")
            by_live[key] = case

    for scenario in scenarios:
        key = (scenario.requirement, scenario.title)
        case = by_live.get(key)
        if case is None:
            errors.append(f"Live scenario has no catalog entry: {scenario.requirement} / {scenario.title}")
            continue
        if case.get("assertion_sha256") != scenario.assertion_sha256:
            errors.append(f"Assertion drift for {case.get('id')}: catalog text differs from the live spec")
        if case.get("environment") == "live-only" and case.get("runs_in") != ["live"]:
            errors.append(f"{case.get('id')}: live-only case must only run in the live suite")
        if case.get("environment") == "partial" and not case.get("partial_split"):
            errors.append(f"{case.get('id')}: partial case must state its split")
        if case.get("environment") == "live-only" and not case.get("live_only_reason"):
            errors.append(f"{case.get('id')}: live-only case must state its reason")

    for key, case in by_live.items():
        if key not in {(s.requirement, s.title) for s in scenarios}:
            errors.append(f"Catalog entry has no live scenario: {case.get('id')} / {key[1]}")

    # Every live scenario is classified, and the classification is the table's,
    # not the catalog's own word: a scenario the spec gained and nobody placed is
    # refused here, and so is an entry whose environment drifted from the row.
    environments = load_scenario_environments()
    for scenario in scenarios:
        key = (scenario.requirement, scenario.title)
        row = environments.get(key)
        if row is None:
            errors.append(
                f"Live scenario has no environment classification: {key[0]} / {key[1]}"
            )
            continue
        if row.get("environment") not in ENVIRONMENTS:
            errors.append(
                f"{key[0]} / {key[1]}: environment {row.get('environment')!r} "
                f"is not one of {list(ENVIRONMENTS)}"
            )
        case = by_live.get(key)
        if case is not None and case.get("environment") != row.get("environment"):
            errors.append(
                f"{case.get('id')}: environment {case.get('environment')!r} "
                f"is not the classification table's {row.get('environment')!r}"
            )
    spec_keys = {(scenario.requirement, scenario.title) for scenario in scenarios}
    for key in environments:
        if key not in spec_keys:
            errors.append(
                f"Environment classification names no live scenario: {key[0]} / {key[1]}"
            )

    counts = catalog.get("counts", {})
    # 115 was the plan-time split. Four of those sentences turned out to be
    # conjunctions over other cases' verdicts — no single run can own them — so
    # they are `partial` with the split written out, and the container count
    # says so instead of pinning a number the evidence no longer supports. The
    # archived safe-http-logs change added the log-confidentiality and
    # collector-failure sentences on top of that split.
    expected = {
        "live_total": 148,
        "container": 118,
        "partial": 12,
        "live_only": 18,
    }
    for field_name, expected_value in expected.items():
        if counts.get(field_name) != expected_value:
            errors.append(
                f"Parity count drift: {field_name}={counts.get(field_name)} expected {expected_value}"
            )

    # A Podman-first case is incubated here and promoted later, so both names it
    # carries must be requirements a spec actually states: an owning requirement
    # nobody declares is a string, and a promotion target nobody owns can never
    # be reached. The vocabulary is read from the two specs rather than typed
    # here, so a renamed requirement turns its cases red instead of orphaning
    # them quietly.
    vocabulary = {scenario.requirement for scenario in scenarios}
    vocabulary.update(requirement for requirement, _ in trace_data.parse_spec())
    # Also include requirements from traceability.yaml journeys_by_requirement
    trace_table = trace_data.load_table()
    for group in trace_table.get("journeys_by_requirement") or []:
        vocabulary.add(group.get("requirement"))
    for case in catalog.get("cases", []):
        if case.get("live_scenario"):
            continue
        case_id = case.get("id")
        if case.get("runs_in") != ["podman"]:
            errors.append(f"{case_id}: Podman-first case must run only in Podman")
        owner = case.get("requirement")
        if owner not in vocabulary:
            errors.append(
                f"{case_id}: Podman-first case names no owning requirement: {owner!r}"
            )
        target = case.get("promotion_target")
        if not target:
            errors.append(f"{case_id}: Podman-first case requires a promotion target")
        elif target not in vocabulary:
            errors.append(
                f"{case_id}: promotion target is not a requirement either spec states: {target!r}"
            )
    errors.extend(_implementation_errors(catalog))
    errors.extend(_journey_errors(catalog))
    errors.extend(_run_start_errors(catalog))
    errors.extend(_promotion_errors(catalog, load_promotions()))
    return errors


def _implementation_errors(catalog: Dict[str, Any]) -> List[str]:
    """The code and the catalog must name each other's cases, both ways."""
    errors: List[str] = []
    registry = driver_registry()
    cases = catalog.get("cases", [])
    by_id = {case.get("id"): case for case in cases}
    for case in cases:
        case_id = case.get("id")
        status = case.get("driver_status")
        drivers = case.get("drivers") or {}
        if status not in DRIVER_STATUSES:
            errors.append(f"{case_id}: driver_status {status!r} is not one of {list(DRIVER_STATUSES)}")
        if status == "implemented" and not drivers:
            errors.append(f"{case_id}: implemented, but names no driver")
        if status != "implemented" and drivers:
            errors.append(f"{case_id}: driver_status {status!r}, but names drivers")
        for topology, facts in sorted(drivers.items()):
            observed = facts.get("case") or case_id
            expected = (registry.get(observed) or {}).get(topology)
            if expected is None:
                errors.append(
                    f"{case_id}: the {topology} driver {facts.get('driver')!r} is not a Case the code builds"
                )
                continue
            if facts.get("case") != LIVE_PARITY_OBSERVERS.get(case_id, {}).get(topology):
                errors.append(
                    f"{case_id} / {topology}: the observer is {facts.get('case')!r}, "
                    f"the declaration says {LIVE_PARITY_OBSERVERS.get(case_id, {}).get(topology)!r}"
                )
            if topology not in case.get("topology", []):
                errors.append(f"{case_id}: driven in {topology}, which its topology list does not name")
            if facts.get("driver") != expected["driver"]:
                errors.append(
                    f"{case_id} / {topology}: driver {facts.get('driver')!r} is not the one the code wraps, "
                    f"{expected['driver']!r}"
                )
            if list(facts.get("evidence") or []) != expected["evidence"]:
                errors.append(
                    f"{case_id} / {topology}: the evidence keys differ from what the driver records: "
                    f"{facts.get('evidence')} != {expected['evidence']}"
                )
    for case_id, topologies in sorted(registry.items()):
        entry = by_id.get(case_id)
        if entry is None:
            errors.append(f"the code runs {case_id}, which the catalog does not define")
            continue
        if entry.get("driver_status") != "implemented":
            errors.append(f"{case_id}: the code runs it, the catalog says {entry.get('driver_status')!r}")
        for topology in sorted(topologies):
            if topology not in (entry.get("drivers") or {}):
                errors.append(f"{case_id}: the code drives it in {topology}, the catalog does not name it")
    return errors


def justified_exclusions(topology: str) -> List[Dict[str, Any]]:
    """The live-only entries a run of ``topology`` does not execute, with their reason.

    A scenario that is simply absent from a run reads as parity in a green
    artifact, so each run names what it leaves out and why. The reason is the
    catalog's own ``live_only_reason`` rather than a copy kept here: an entry
    that cannot state one, or that also claims to run in this suite, is refused
    instead of being printed as a justified exclusion.
    """
    cases = load_catalog().get("cases", [])
    # The matrix declares every topology this harness runs, including one whose
    # cases have not landed yet; the catalog only names the topologies a case
    # happens to be driven in, so it cannot answer for an empty suite.
    known = set(matrix_data.load().get("topologies", {}))
    known.update(name for case in cases for name in (case.get("topology") or []))
    if topology not in known:
        raise ValueError(f"unsupported topology: {topology!r}")
    exclusions: List[Dict[str, Any]] = []
    problems: List[str] = []
    for case in cases:
        if case.get("environment") != "live-only":
            continue
        if topology not in (case.get("topology") or []):
            continue
        case_id = case.get("id")
        reason = (case.get("live_only_reason") or "").strip()
        if not reason:
            problems.append(f"{case_id}: live-only case must state its reason")
        if "podman" in (case.get("runs_in") or []):
            problems.append(
                f"{case_id}: live-only case is listed as running in the Podman suite"
            )
        exclusions.append({
            "id": case_id,
            "requirement": case.get("requirement"),
            "environment": case.get("environment"),
            "topology": list(case.get("topology") or []),
            "reason": reason or None,
        })
    if problems:
        raise CatalogError(
            "the catalog cannot justify what this run leaves out: " + "; ".join(problems)
        )
    return exclusions


def executable_declarations() -> Dict[str, List[str]]:
    """The journeys the executable suites declare, read from their own cases().

    The fullest protocol packs of each topology are instantiated so every
    matrix journey a pack can select is declared; the catalog lists the union
    of all declared packs. It is not a second registry: the returned ids are
    compared against the catalog's own implemented journeys.
    """
    import tempfile
    from types import SimpleNamespace

    from tools.podman_e2e import aio, multi_node, panel_only
    from tools.podman_e2e.runner import RunContext

    configurations = {
        "aio": (aio, {"protocol_pack": 4}),
        "multi-node": (multi_node, {"panel_pack": 4, "node_pack": 4}),
        "panel-only": (panel_only, {}),
    }
    declared: Dict[str, List[str]] = {}
    with tempfile.TemporaryDirectory(prefix="gowave-catalog-declarations-") as tmp:
        for topology, (module, options) in configurations.items():
            context = RunContext(
                topology, Path(tmp), budget_seconds=60,
                run_id=f"podman-{topology}-catalog-00000000",
            )
            try:
                podman = SimpleNamespace(context=context)
                declared[topology] = [case.id for case in module.cases(podman, **options)]
            finally:
                for failure in context.run_cleanup():
                    raise CatalogError(
                        f"{topology}: declaration read left cleanup failure: {failure}"
                    )
    return declared


def declaration_problems(
    declared: Dict[str, Sequence[str]],
    catalog: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Compare executable journey declarations with the catalog, both ways.

    A catalog journey implemented for a topology must be declared by that
    suite's cases(), and a declared id must resolve to one of those journeys;
    missing and extra IDs are both refused without building a second registry.
    """
    catalog = catalog if catalog is not None else load_catalog()
    expected: Dict[str, Set[str]] = {}
    for case in catalog.get("cases", []):
        case_id = case.get("id")
        for topology, facts in sorted((case.get("drivers") or {}).items()):
            executable_id = facts.get("case") or case_id
            if executable_id:
                expected.setdefault(topology, set()).add(str(executable_id))
    problems: List[str] = []
    for topology in sorted(set(expected) | set(declared)):
        if topology not in DRIVER_MODULES:
            problems.append(f"{topology}: unknown topology in executable declarations")
            continue
        ids = [str(item) for item in declared.get(topology, [])]
        if len(set(ids)) != len(ids):
            duplicates = sorted({item for item in ids if ids.count(item) > 1})
            problems.append(f"{topology}: executable declares duplicate ids {duplicates}")
        seen = set(ids)
        expected_ids = expected.get(topology, set())
        for extra in sorted(seen - expected_ids):
            problems.append(
                f"{topology}: executable declares {extra}, which is not an implemented "
                "catalog journey for this topology"
            )
        for missing in sorted(expected_ids - seen):
            problems.append(
                f"{topology}: catalog journey {missing} has no executable declaration"
            )
    return problems


def require_executable(cases: Iterable[Tuple[str, str]]) -> None:
    """Refuse a run whose case list is not what the catalog declares.

    The runner builds its cases in Python and the catalog states which of them
    exist; without this check a case could run under an id no audit knows. It is
    called before the install, so a disagreement costs no product time.
    """
    catalog = load_catalog()
    by_id = {case.get("id"): case for case in catalog.get("cases", [])}
    problems: List[str] = []
    for case_id, topology in cases:
        entry = by_id.get(case_id)
        if entry is None:
            problems.append(f"{case_id}: no catalog entry")
        elif entry.get("driver_status") != "implemented":
            problems.append(f"{case_id}: the catalog says {entry.get('driver_status')!r}")
        elif topology not in (entry.get("drivers") or {}):
            problems.append(f"{case_id}: the catalog names no {topology} driver")
    if problems:
        raise CatalogError(
            "the case list does not match tests/cases/catalog.yaml: " + "; ".join(problems)
        )


def executable_gaps(catalog: Dict[str, Any], suite: str = "podman") -> List[str]:
    """Return cases that claim to run in a suite but have no implemented driver."""
    gaps = []
    for case in catalog.get("cases", []):
        if suite in case.get("runs_in", []) and not case.get("drivers"):
            gaps.append(f"{case['id']} ({case.get('environment')})")
    return gaps


def _display(path: Path) -> str:
    """A path as the repository names it, or as it stands when it is outside."""
    try:
        return str(Path(path).resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def load_behaviors(path: Path = BEHAVIORS_PATH) -> Dict[str, Any]:
    with Path(path).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def coverage_audit(
    catalog: Dict[str, Any],
    behaviors_path: Path = BEHAVIORS_PATH,
    matrix_path: Path = MATRIX_PATH,
    parity_path: Path = PARITY_PATH,
) -> List[str]:
    """Judge the behaviour inventory against the catalog it claims to cover.

    The inventory is a partition, not a summary: every catalog case is named by
    exactly one behaviour, and every behaviour states where its cases run and
    which tier blocks on them. A behaviour with no case is an empty promise; a
    behaviour whose only cases establish its happy path has no measured failure
    behaviour; a case no behaviour names is a guarantee nobody wrote down.
    """
    behaviors_path = Path(behaviors_path)
    if not behaviors_path.exists():
        return [f"Behavior inventory is missing: {_display(behaviors_path)}"]
    try:
        inventory = load_behaviors(behaviors_path)
    except yaml.YAMLError as exc:
        return [f"Behavior inventory is not valid YAML: {_display(behaviors_path)}: {exc}"]
    if not isinstance(inventory, dict):
        return [f"Behavior inventory must be a mapping: {_display(behaviors_path)}"]

    errors: List[str] = []
    topology_manifest = (yaml.safe_load(Path(matrix_path).read_text(encoding="utf-8")) or {}).get(
        "topologies"
    ) or {}
    gated_by = {
        str(name): {str(tier) for tier in (entry or {}).get("gate") or []}
        for name, entry in topology_manifest.items()
    }

    schema = inventory.get("schema")
    if schema != BEHAVIOR_SCHEMA:
        errors.append(
            f"Behavior inventory schema is {schema!r}, expected {BEHAVIOR_SCHEMA!r}"
        )
    declared_areas = inventory.get("areas")
    if not isinstance(declared_areas, list):
        errors.append("Behavior inventory declares no areas")
        declared_areas = []
    for area in declared_areas:
        if area not in BEHAVIOR_AREAS:
            errors.append(f"Behavior inventory declares unknown area {area!r}")
    for area in BEHAVIOR_AREAS:
        if area not in declared_areas:
            errors.append(f"Behavior inventory does not declare area {area}")

    cases = inventory.get("behaviors")
    if not isinstance(cases, list) or not cases:
        return errors + ["Behavior inventory names no behavior"]

    by_id: Dict[str, Dict[str, Any]] = {
        str(case.get("id")): case for case in catalog.get("cases", []) if case.get("id")
    }
    owners: Dict[str, List[str]] = {}
    covered_areas: Set[str] = set()
    seen_names: Set[str] = set()

    def reachable(case_ids: Iterable[str]) -> Set[str]:
        found: Set[str] = set()
        for case_id in case_ids:
            found |= set((by_id.get(case_id) or {}).get("topology") or [])
        return found

    for index, behavior in enumerate(cases):
        if not isinstance(behavior, dict):
            errors.append(f"Behavior #{index + 1} is not a mapping")
            continue
        name = behavior.get("name")
        if not isinstance(name, str) or not name.strip():
            name = f"<unnamed #{index + 1}>"
        elif name in seen_names:
            errors.append(f"Duplicate behavior name: {name}")
        seen_names.add(name)

        area = behavior.get("area")
        if area not in BEHAVIOR_AREAS:
            errors.append(f"Behavior {name} declares unknown area {area!r}")
        else:
            covered_areas.add(area)

        gate = behavior.get("gate")
        if not isinstance(gate, str) or not gate.strip():
            errors.append(f"Behavior {name} declares no gate")
            gate = None

        declared = behavior.get("topology")
        if not isinstance(declared, list) or not declared:
            errors.append(f"Behavior {name} declares no topology")
            declared = []
        elif len({str(item) for item in declared}) != len(declared):
            errors.append(f"Behavior {name} declares a topology more than once")
        declared_topologies = {str(item) for item in declared}
        for topology in sorted(declared_topologies):
            if topology not in gated_by:
                errors.append(
                    f"Behavior {name} declares unknown topology {topology}"
                )

        happy = behavior.get("cases")
        failure = behavior.get("error_paths")
        if not isinstance(happy, list):
            errors.append(f"Behavior {name} names no cases")
            happy = []
        if not isinstance(failure, list):
            errors.append(f"Behavior {name} names no error paths")
            failure = []
        if not happy:
            errors.append(f"Behavior has no case: {name}")
        if not failure:
            errors.append(f"Behavior has no error-path case: {name}")

        named_here: Set[str] = set()
        establishing: List[str] = []
        for case_id in list(happy) + list(failure):
            if not isinstance(case_id, str):
                errors.append(f"Behavior {name} names a case that is not an id: {case_id!r}")
                continue
            if case_id in named_here:
                errors.append(f"Behavior {name} names case {case_id} more than once")
                continue
            named_here.add(case_id)
            case = by_id.get(case_id)
            if case is None:
                errors.append(f"Behavior {name} references unknown case {case_id}")
                continue
            owners.setdefault(case_id, []).append(name)
            if gate and case.get("gate") != gate:
                errors.append(
                    f"Behavior {name} declares gate {gate} but case {case_id} "
                    f"is gated {case.get('gate')}"
                )
        establishing = [item for item in happy if isinstance(item, str) and item in by_id]

        reached = reachable(named_here)
        for topology in sorted(declared_topologies - reached):
            errors.append(
                f"Behavior {name} declares topology {topology} that none of its cases runs in"
            )
        for topology in sorted(reachable(establishing) - declared_topologies):
            errors.append(
                f"Behavior {name} does not declare topology {topology} where its cases are established"
            )
        if gate:
            for topology in sorted(declared_topologies & set(gated_by)):
                if gate not in gated_by[topology]:
                    errors.append(
                        f"Behavior {name} declares gate {gate} for {topology}, which "
                        f"{_display(matrix_path)} does not gate that way"
                    )

    for case_id in sorted(by_id):
        claimants = owners.get(case_id) or []
        if not claimants:
            errors.append(f"Case is mapped to no behavior: {case_id}")
        elif len(claimants) > 1:
            errors.append(
                f"Case is mapped by more than one behavior: {case_id} "
                f"({', '.join(sorted(claimants))})"
            )

    for area in BEHAVIOR_AREAS:
        if area not in covered_areas:
            errors.append(f"Area has no behavior: {area}")
    errors.extend(parity_audit(catalog, parity_path))
    return errors


def render_behaviors(catalog: Dict[str, Any], inventory: Dict[str, Any]) -> str:
    """The inventory for a reader who will not open the YAML."""
    behaviors = [entry for entry in inventory.get("behaviors") or [] if isinstance(entry, dict)]
    named = {
        case_id
        for entry in behaviors
        for case_id in (entry.get("cases") or []) + (entry.get("error_paths") or [])
    }
    lines = [
        "<!-- Generated by `python3 -m tools.podman_e2e.catalog behaviors --write`. -->",
        "",
        "# Podman acceptance behaviour inventory",
        "",
        "Rendered from `tests/cases/behaviors.yaml`; do not edit by hand. Every row",
        "names the cases that establish the behaviour and the cases that exercise",
        "its error paths, the topologies it is proven in and the gate tier that",
        "blocks on it. The topology column lists every topology the row's cases",
        "apply to, so which case runs where is `tests/cases/catalog.yaml`'s own",
        "per-case `topology`, not this column.",
        "`python3 -m tools.podman_e2e.catalog check` fails on a",
        "behaviour with no case, a behaviour covered only on its happy path, an",
        "area the delta spec names but no entry covers, and a case no behaviour",
        "names (an orphan) or two behaviours claim.",
        "",
        f"Behaviours: {len(behaviors)} across {len(BEHAVIOR_AREAS)} areas, naming "
        f"{len(named)} of {len(catalog.get('cases') or [])} catalog cases.",
        "",
        "| Area | Behaviours | Cases | Error-path cases |",
        "|---|---:|---:|---:|",
    ]
    for area in BEHAVIOR_AREAS:
        entries = [entry for entry in behaviors if entry.get("area") == area]
        happy = sum(len(entry.get("cases") or []) for entry in entries)
        failure = sum(len(entry.get("error_paths") or []) for entry in entries)
        lines.append(f"| {area} | {len(entries)} | {happy} | {failure} |")
    for area in BEHAVIOR_AREAS:
        entries = [entry for entry in behaviors if entry.get("area") == area]
        if not entries:
            continue
        lines.extend(
            [
                "",
                f"## {area}",
                "",
                "| Behaviour | Topologies | Gate | Cases | Error paths |",
                "|---|---|---|---|---|",
            ]
        )
        for entry in entries:
            topologies = ", ".join(str(item) for item in entry.get("topology") or [])
            cases = ", ".join(f"`{case_id}`" for case_id in entry.get("cases") or [])
            failure = ", ".join(f"`{case_id}`" for case_id in entry.get("error_paths") or [])
            lines.append(
                f"| {entry.get('name')} | {topologies} | {entry.get('gate')} "
                f"| {cases} | {failure} |"
            )
    lines.append("")
    return "\n".join(lines)


def report_problems(
    catalog: Dict[str, Any],
    behaviors_path: Path = BEHAVIORS_PATH,
    report_path: Optional[Path] = None,
) -> List[str]:
    """The rendered inventory must be the text the YAML renders to."""
    behaviors_path = Path(behaviors_path)
    path = Path(BEHAVIOR_REPORT_PATH if report_path is None else report_path)
    if not behaviors_path.exists():
        return []
    try:
        inventory = load_behaviors(behaviors_path)
    except yaml.YAMLError:
        return []
    if not isinstance(inventory, dict):
        return []
    expected = render_behaviors(catalog, inventory)
    if not path.exists():
        return [
            f"{_display(path)} is missing: run "
            f"`python3 -m tools.podman_e2e.catalog behaviors --write`"
        ]
    if path.read_text(encoding="utf-8") != expected:
        return [
            f"{_display(path)} is not what the behaviour inventory renders to: run "
            f"`python3 -m tools.podman_e2e.catalog behaviors --write` and commit the result"
        ]
    return []


def executed_ids_from_results(paths: Iterable[Path]) -> set:
    executed = set()
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for case in data.get("cases", []):
            if case.get("status") not in ("SKIP", None):
                executed.add(case.get("id"))
    return executed


def executed_assertions_from_results(paths: Iterable[Path]) -> Dict[str, set]:
    """The assertion digest each executed case declared, grouped by case id.

    A case that ran without recording one is present with an empty declaration,
    so the guard can refuse the silence instead of reading it as agreement.
    """
    declared: Dict[str, set] = {}
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for case in data.get("cases", []):
            if case.get("status") in ("SKIP", None):
                continue
            case_id = case.get("id")
            declared.setdefault(case_id, set()).add(
                str(case.get("assertion_sha256") or "")
            )
    return declared


def assertion_digests(path: Path = CATALOG_PATH) -> Dict[str, str]:
    """The assertion digest every catalog case carries, for the run that reports it."""
    return {
        str(case["id"]): str(case["assertion_sha256"])
        for case in load_catalog(path).get("cases", [])
        if case.get("id") and case.get("assertion_sha256")
    }


def _matrix_configurations(catalog_key: str) -> tuple:
    """The matrix combination one catalog count key stands for."""
    name = str(catalog_key).removeprefix("pack_")
    if "_" in name:
        return (name.replace("_", "-"),)
    return (name,)


def divergence_guard(
    catalog_path: Path = CATALOG_PATH,
    spec_path: Path = LIVE_SPEC,
    podman_results: Sequence[Path] = (),
    live_results: Sequence[Path] = (),
) -> List[str]:
    catalog = load_catalog(catalog_path)
    errors = validate_catalog(catalog, spec_path)
    if errors:
        return errors

    matrix = yaml.safe_load(MATRIX_PATH.read_text(encoding="utf-8"))
    expected = catalog.get("expected_positive_case_counts", {})
    matrix_expected = matrix.get("topologies", {})
    for topology, values in expected.items():
        matrix_counts = matrix_expected.get(topology, {}).get("positive_case_counts", {})
        # Compared per configuration, not as two value sets: a swap between two
        # configurations kept the same set and passed, and the count the matrix
        # owns for a configuration was never read.
        for catalog_key, count in values.items():
            for matrix_key in _matrix_configurations(catalog_key):
                if matrix_counts.get(matrix_key) != count:
                    errors.append(
                        f"Positive case count for {topology}/{catalog_key} is {count} in the "
                        f"catalog and {matrix_counts.get(matrix_key)!r} in the matrix "
                        f"({matrix_key})"
                    )
        known = {name for key in values for name in _matrix_configurations(key)}
        undeclared = sorted(set(matrix_counts) - known)
        if undeclared:
            errors.append(
                f"the matrix declares positive-case configurations the catalog does not for "
                f"{topology}: {undeclared}"
            )

    by_id = {case["id"]: case for case in catalog.get("cases", [])}
    podman_executed = executed_ids_from_results(podman_results)
    live_executed = executed_ids_from_results(live_results)
    for case_id in podman_executed:
        case = by_id.get(case_id)
        if case is None:
            errors.append(f"Podman run executed an unknown case: {case_id}")
        elif "podman" not in case.get("runs_in", []):
            errors.append(f"Podman ran a live-only case: {case_id}")
    for case_id in live_executed:
        case = by_id.get(case_id)
        if case is None:
            errors.append(f"Live run executed an unknown case: {case_id}")
        elif case.get("state") == "live-parity" and case_id not in podman_executed:
            errors.append(f"live-parity case was not executed by the Podman suite: {case_id}")

    # An id proves the case ran, not what it ran. A result that names a catalog
    # case without the digest of the sentence it asserted cannot be compared, so
    # it is refused rather than read as agreement with the other suite.
    declared_by_suite = {
        "Podman": executed_assertions_from_results(podman_results),
        "Live": executed_assertions_from_results(live_results),
    }
    for suite, declared in declared_by_suite.items():
        for case_id, digests in declared.items():
            case = by_id.get(case_id)
            if case is None or not case.get("assertion_sha256"):
                continue
            if "" in digests:
                errors.append(
                    f"{case_id}: the {suite} result records no assertion text, so the case "
                    "cannot be compared with the other suite"
                )
            if digests - {""} and digests - {""} != {str(case["assertion_sha256"])}:
                errors.append(
                    f"{case_id}: the {suite} result asserts text the catalog does not carry"
                )
    podman_declared = declared_by_suite["Podman"]
    live_declared = declared_by_suite["Live"]
    for case_id in sorted(set(podman_declared) & set(live_declared)):
        podman_text = podman_declared[case_id] - {""}
        live_text = live_declared[case_id] - {""}
        if podman_text and live_text and podman_text != live_text:
            errors.append(
                f"{case_id}: the live result and the Podman result assert different text"
            )
    return errors


def render_parity(catalog: Dict[str, Any]) -> str:
    groups: Dict[str, Dict[str, int]] = {}
    for case in catalog["cases"]:
        if not case.get("live_scenario"):
            continue
        group = groups.setdefault(case["requirement"], {"container": 0, "partial": 0, "live-only": 0})
        group[case["environment"]] += 1
    lines = [
        "# Podman / Live parity inventory",
        "",
        "Generated from `tests/cases/catalog.yaml`; do not edit by hand.",
        "",
        f"Live scenarios: {catalog['counts']['live_total']} — "
        f"container {catalog['counts']['container']}, "
        f"partial {catalog['counts']['partial']}, "
        f"live-only {catalog['counts']['live_only']}.",
        "",
        "| Live requirement group | Scenarios | Container | Partial | Live-only |",
        "|---|---:|---:|---:|---:|",
    ]
    for requirement in REQUIREMENT_PREFIX:
        if requirement not in groups:
            continue
        counts = groups[requirement]
        total = sum(counts.values())
        lines.append(
            f"| {requirement} | {total} | {counts['container']} | {counts['partial']} | {counts['live-only']} |"
        )
    lines.extend([
        "",
        "## Scenario inventory",
        "",
        "One row per live scenario: the catalog case that covers it, the environment",
        "classification `tests/cases/scenarios.yaml` states, and the gate tier that",
        "blocks on the case. A scenario missing from this table has no case, and",
        "`python3 -m tools.podman_e2e.catalog check` refuses that before the table can",
        "be published.",
        "",
        "| Case | Environment | Gate | Live scenario | Requirement |",
        "|---|---|---|---|---|",
    ])
    for case in catalog["cases"]:
        if not case.get("live_scenario"):
            continue
        lines.append(
            "| {id} | {environment} | {gate} | {scenario} | {requirement} |".format(
                id=case.get("id"),
                environment=case.get("environment"),
                gate=case.get("gate"),
                scenario=str(case.get("live_scenario") or "").replace("|", "\\|"),
                requirement=str(case.get("requirement") or "").replace("|", "\\|"),
            )
        )
    lines.extend(["", "## Partial splits", ""])
    for case in catalog["cases"]:
        if case.get("environment") == "partial":
            lines.append(f"- **{case['id']}** — {case.get('partial_split')}")
    lines.extend(["", "## Live-only exclusions", ""])
    for case in catalog["cases"]:
        if case.get("environment") == "live-only":
            lines.append(f"- **{case['id']}** — {case.get('live_only_reason')}")
    lines.extend(["", "## Podman-first cases awaiting live promotion", ""])
    for case in catalog["cases"]:
        if case.get("state") == "incubating":
            lines.append(f"- **{case['id']}** — promotion target: {case.get('promotion_target')}")
    lines.append("")
    return "\n".join(lines)


def parity_audit(catalog: Dict[str, Any], parity_path: Path = PARITY_PATH) -> List[str]:
    """The published inventory covers every live scenario and is the catalog's own text.

    A stale render is a claim about a catalog that no longer exists, so it is
    refused here rather than read as documentation.
    """
    errors: List[str] = []
    seen: Set[str] = set()
    for case in catalog.get("cases", []):
        if not case.get("live_scenario"):
            continue
        case_id = str(case.get("id") or "")
        if not case_id:
            errors.append("Live scenario has no case id in the parity inventory")
            continue
        if case_id in seen:
            errors.append(f"Parity inventory names case {case_id} twice")
        seen.add(case_id)
        if case.get("environment") not in ENVIRONMENTS:
            errors.append(
                f"{case_id}: parity row states environment {case.get('environment')!r}"
            )
        if not case.get("gate"):
            errors.append(f"{case_id}: parity row states no gate")
    parity_path = Path(parity_path)
    if not parity_path.exists():
        return errors + [f"Parity inventory is missing: {_display(parity_path)}"]
    expected = render_parity(catalog)
    if parity_path.read_text(encoding="utf-8") != expected:
        errors.append(
            f"{_display(parity_path)} is not what the catalog renders to: run "
            "`python3 -m tools.podman_e2e.catalog generate` and commit the result"
        )
    return errors


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("generate", help="Regenerate catalog.yaml and PARITY.md from the live spec")
    sub.add_parser("check", help="Validate catalog parity, counts, coverage, and the rendered inventory")
    sub.add_parser("gaps", help="List cases without an implemented driver")
    behaviors = sub.add_parser("behaviors", help="Render the checked-in behaviour inventory")
    behaviors.add_argument(
        "--write", action="store_true",
        help=f"write {_display(BEHAVIOR_REPORT_PATH)} instead of printing it",
    )
    args = parser.parse_args(argv)

    if args.command == "generate":
        catalog = build_catalog()
        write_catalog(catalog)
        PARITY_PATH.write_text(render_parity(catalog), encoding="utf-8")
        print(f"Wrote {CATALOG_PATH.relative_to(REPO_ROOT)} and {PARITY_PATH.relative_to(REPO_ROOT)}")
        return 0

    if args.command == "check":
        catalog = load_catalog()
        errors = validate_catalog(catalog)
        errors.extend(declaration_problems(executable_declarations(), catalog))
        errors.extend(coverage_audit(catalog))
        errors.extend(report_problems(catalog))
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            return 1
        print("CATALOG: PASS")
        return 0

    if args.command == "behaviors":
        catalog = load_catalog()
        inventory = load_behaviors()
        if not args.write:
            print(render_behaviors(catalog, inventory), end="")
            return 0
        BEHAVIOR_REPORT_PATH.write_text(render_behaviors(catalog, inventory), encoding="utf-8")
        print(f"Wrote {_display(BEHAVIOR_REPORT_PATH)}")
        return 0

    if args.command == "gaps":
        catalog = load_catalog()
        gaps = executable_gaps(catalog)
        for gap in gaps:
            print(gap)
        return 0 if not gaps else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
