"""Multi-Node product E2E: one Master, one Worker, real clients, no mocks.

The Master is the All-in-One host the operator installs in the single-node
suite; the Worker is a separate clean systemd host, provisioned only through
``gowave-auto.sh node add`` from the Master. Nothing here reproduces a product
installation or registration step: the harness creates disposable hosts, pins
the SSH identity an operator would establish out of band, and then observes.

The cases are split the way the product operations are: the install provisions
the Master, ``node add`` registers and deploys the Worker, and everything after
them only observes. A case that would need to provision something itself blocks
instead, because a second provisioning path would stop being the product the
operator ships.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import stat
import tarfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from tools.podman_e2e import (
    acme_fixture, acme_mode, aio, argv_probe, budget, denial, environment_gate,
    firewall_runtime, hook_ownership,
    dot_policy,
    ingress, ingress_matrix, local_ci,
    lock_cases, matrix as matrix_data, mtls, operator_access, ownership,
    firewall_image, gate_tiers, mutation_baseline,
    negative_journal,
    negative_matrix,
    ownership_targets,
    package_residual,
    preflight_cases, revocation,
    rollback_sides,
    runstate_cases,
    signal_compensation,
    skip_policy, staging_trust, status, teardown, tls_anchors, topology, transaction_recovery,
    trust_bundle,
    vision as vision_policy, worker_journal,
)
from tools.podman_e2e.podman import wait_until
from tools.podman_e2e.runner import Case, CaseBlocked, CaseIncomplete, require
# The same rule the live runner applies to a pin it configured, so the Worker's
# core and the Master's are held to one definition of "the configured version".
from tools.live_vps.versions import output_matches_expected_version, version_token

INSTALL_CASE_ID = "MN-INSTALL"
NODE_ADD_CASE_ID = "WRK-04"
ARGV_OBSERVER_CASE_ID = "MN-ARGV-OBSERVER"
WORKER_STATE_CASE_ID = "WRK-05"
WORKER_CONFIG_CASE_ID = "WRK-06"
MASTER_ADDRESS_CASE_ID = "PODNET-MASTER-ADDR"
MANAGEMENT_DENIAL_CASE_ID = "FW-01"
DENIAL_CLASSIFICATION_CASE_ID = "FW-02"
# FW-03 asks the same question of the Master's own rule set that FW-01 asks of
# the Worker's: which origin reaches which port, proven by real connections.
MASTER_ACCESS_CASE_ID = "FW-03"
REVOCATION_CASE_ID = "MN-REVOKE"
OUTAGE_CASE_ID = "MN-OUTAGE"
RESTART_CASE_ID = "MN-RESTART"
VISION_CASE_ID = "MN-VISION"
SSH_KEY_CASE_ID = "MN-SSHKEY"
MATRIX_CASE_ID = "MN-MATRIX"
EGRESS_CASE_ID = "MN-EGRESS"
ENV_CONTRACT_CASE_ID = "MN-ENV-CONTRACT"
# Partial success: one Worker fails, another succeeds, Panel continues.
PARTIAL_SUCCESS_CASE_ID = "MN-PARTIAL-SUCCESS"
# Add-node refused by Panel API verification failure.
ADD_NODE_REFUSED_CASE_ID = "MN-ADD-NODE-REFUSED"
# The composed wizard: one plan card, a mixed onboarding batch and the retry of
# the one node that failed.
WIZARD_FLOW_CASE_ID = "MN-WIZARD-FLOW"
# One requirement, one case id: the AIO suite runs the same contract on its own
# host, and a cluster runs it on both roles.
NGINX_CONFIG_CASE_ID = aio.NGX_CONFIG_CASE_ID
# A cluster renders two decoys from two scripts, so the apex decision is asserted
# on both roles instead of on whichever one is cheaper to read: the Master has
# one, and the Worker must not.
COVER_DERIVE_CASE_ID = "NGX-COVER-DERIVE"
MTLS_TIMEOUT_SECONDS = 300
MATRIX_TIMEOUT_SECONDS = 120
EGRESS_TIMEOUT_SECONDS = 300
DENIAL_TIMEOUT_SECONDS = 300
# Every port the Master install's own rule set names, plus the panel vhost it
# never publishes: the operator's SSH port, the ACME/web pair, the local node
# port the All-in-One install isolates, and the loopback-only panel API.
FIREWALL_PORTS: Sequence[int] = (
    denial.SSH_PORT,
    denial.HTTP_PORT,
    denial.HTTPS_PORT,
    denial.NODE_PORT,
    denial.PANEL_API_PORT,
)
# A dropped packet has to be waited out and a refused one answers at once, so
# the attempt ceiling is what separates the two; the case ceiling covers every
# origin plus both readings of the rule set.
FIREWALL_ATTEMPT_TIMEOUT_SECONDS = 5
FIREWALL_TIMEOUT_SECONDS = 300
# FW-04 asks the same question through the other address family. The product
# decides from the kernel whether to publish IPv6 listeners and to mirror its
# rules onto ip6tables, so the run keeps one dual-stack role (the Master) and one
# IPv4-only role (the Worker) and reads both branches in a single run.
IPV6_CASE_ID = "FW-04"
IPV6_PUBLISHED_PORTS: Sequence[int] = (denial.SSH_PORT, denial.HTTP_PORT, denial.HTTPS_PORT)
IPV6_ATTEMPT_TIMEOUT_SECONDS = 5
IPV6_TIMEOUT_SECONDS = 300
# The cover case runs one function table and reads one vhost per role; the ceiling
# is a hang guard for those four `podman exec` calls, not a budget.
COVER_DERIVE_TIMEOUT_SECONDS = 180
# The Master's cover apex is the name the operator selected, so the deployed
# decision is asked with each documented input rather than with a derived one:
# no selection, the selected apex, the Panel's own name and a value that is not
# a hostname. Nothing here is a suffix guess.
MASTER_COVER_SELECTIONS: Dict[str, str] = {
    "": "",
    topology.COVER_APEX: topology.COVER_APEX,
    topology.PANEL_DOMAIN: "",
    "not_a_name": "",
}
MASTER_COVER_REFUSALS: Dict[str, str] = {
    topology.PANEL_DOMAIN: "same name",
    "not_a_name": "not a fully qualified domain name",
}
# A Worker owns no cover apex: the camouflage site it serves is rendered for its
# own camouflage name, which is also its REALITY SNI, so the payload it is
# installed from must carry no apex decision at all. These four functions are the
# whole decision the Master sources from modules/nginx.sh, so finding any of them
# defined in the Worker's payload is a Worker that could still decide an apex.
COVER_DECISION_FUNCTIONS: Sequence[str] = (
    "derive_cover_domain", "cover_domains_not_resolving", "cover_domains_resolve_here",
    "cover_domain_for",
)
WORKER_PAYLOAD = f"{topology.REPO_IN_CONTAINER}/gowave-node-auto.sh"
# One requirement, one case id: a cluster that refuses the apex has to leave no
# certificate, vhost or site claiming it on the Master, and a Worker that was
# never given the apex has to stay that way while the zone is steered.
COVER_UNRESOLVED_CASE_ID = "NGX-COVER-UNRESOLVED"
# The refusal case rewrites the fixture zone and runs the steered matrix on both
# roles, so its ceiling is a hang guard for those calls rather than a budget.
COVER_UNRESOLVED_TIMEOUT_SECONDS = 300
# Every probe steers the installed apex pair itself: the apex is a name the
# deployment selected rather than one a probe domain could carry.
COVER_FLUSH_SCRIPT = (
    "resolvectl flush-caches >/dev/null 2>&1 || "
    "systemd-resolve --flush-caches >/dev/null 2>&1 || true\n"
)
# The fixture reloads its zone on a poll and the resolver caches what it already
# answered, so a probe waits for the steered answers to be live before it reads.
COVER_PROBE_SETTLE_ATTEMPTS = 50
COVER_PROBE_SETTLE_SECONDS = "0.2"
COVER_SITE_INDEX = "/var/www/gowave-auto-nginx/cover-reality/index.html"
# The site the apex serves is measured as one tree: these are the documents the
# template ships, and the paths NGINX resolves each one from.
COVER_SITE_CASE_ID = "NGX-COVER-SITE"
# The site case reads one rendered tree and fetches each page and asset once, so
# its budget covers those fetches; a single fetch is only bounded against a hang.
COVER_SITE_TIMEOUT_SECONDS = 300
COVER_SITE_PROBE_TIMEOUT_SECONDS = 30
COVER_SITE_ROOT = "/var/www/gowave-auto-nginx/cover-reality"
COVER_SITE_DOCUMENTS: Sequence[str] = (
    "index.html", "404.html", "product/index.html", "demo/index.html",
    "guides/index.html", "principles/index.html",
)
COVER_SITE_PAGES: Sequence[str] = (
    "/", "/index.html", "/product/", "/demo/", "/guides/", "/principles/", "/404.html",
)
# What NGINX's own mime table answers for each asset kind the template ships.
COVER_SITE_ASSET_TYPES: Dict[str, str] = {
    ".html": "text/html",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".js": "application/javascript",
}
# A camouflage page may say the word "API" in prose, but it must never carry the
# panel's routes or the management addresses a scanner tries next.
COVER_SITE_LEAKS: Sequence[str] = (
    "/api", "127.0.0.1", "9443", "9444", "panel", "gowave", "xhttp", "trojan",
    "server-status", "/metrics",
)
COVER_VHOST_DIRS: Sequence[str] = ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d")
# The decoy is only reachable through a loopback listener, so the route case
# reads the stream map and that socket's bindings instead of the public surface.
DECOY_ROUTE_CASE_ID = "NGX-DECOY-ROUTE"
DECOY_ROUTE_TIMEOUT_SECONDS = 300
DECOY_LISTENER_PORT = 9443
# The product's own local ports, in the stream map's own numbering: the panel
# vhost, the REALITY and Vision inbounds, and the camouflage decoy.
DECOY_ROUTE_BACKENDS: Dict[str, int] = {"panel": 7443, "reality": 8443, "vision": 8444}
# A refused connection answers at once and a filtered one has to be waited out,
# so each attempt from a client network is bounded by its own short timeout.
DECOY_ROUTE_PATH_TIMEOUT_SECONDS = 5
# The ACME vhost on port 80 is what certbot's HTTP-01 renewal revalidates
# through, so it has to outlive a Worker re-provision and a domain change.
ACME80_CASE_ID = "NGX-WORKER-ACME80"
# The case re-provisions the Worker and then changes the domain on the Master,
# so its ceiling has to clear one re-apply budget rather than sit below it: a
# 900 s ceiling killed the case mid-reapply on a CI runner and left the
# in-container installer holding the mutation lock for VIS-06.
ACME80_TIMEOUT_SECONDS = 1500
# A Worker re-provision re-streams the whole payload, and the domain change
# re-issues two lineages, so each half is bounded on its own.
ACME80_REAPPLY_TIMEOUT_SECONDS = 1200
ACME80_DOMAIN_CHANGE_TIMEOUT_SECONDS = 420
ACME_WEBROOT = "/var/www/gowave-acme"
ACME_MASTER_VHOST = "/etc/nginx/conf.d/gowave-http.conf"
ACME_WORKER_VHOST = "/etc/nginx/conf.d/00-worker-acme-challenge.conf"
ACME_CHALLENGE_DIR = "/.well-known/acme-challenge"
# The token is the whole file: a 404, the redirect, or the decoy page all hash
# differently, so a served challenge cannot be mistaken for any of them.
ACME_CHALLENGE_TOKEN = "gowave-e2e-http01-token"
# The Worker's public 443 is a surface in its own right: the stream map reads the
# SNI before NGINX or a transport sees a byte, so a scanning client meets the
# site, the refusals and the handshake behaviour installed for its own name.
WORKER_EDGE_CASE_ID = "MN-WORKER-EDGE"
LOG_SAFE_BOTH_CASE_ID = "MN-LOG-SAFE"
WORKER_EDGE_TIMEOUT_SECONDS = 480
WORKER_EDGE_PROBE_TIMEOUT_SECONDS = 30
WORKER_EDGE_PATH_TIMEOUT_SECONDS = 5
WORKER_EDGE_HTTPS_VHOST = "/etc/nginx/conf.d/gowave-worker-https.conf"
WORKER_EDGE_DECOY_VHOST = "/etc/nginx/conf.d/gowave-worker-decoy.conf"
WORKER_EDGE_VISION_VHOST = "/etc/nginx/conf.d/gowave-worker-vision-fallback.conf"
WORKER_EDGE_STREAM = "/etc/nginx/stream-enabled/gowave-worker-stream.conf"
WORKER_EDGE_PRIMARY_PORT = 7443
WORKER_EDGE_REALITY_PORT = 8443
WORKER_EDGE_VISION_PORT = 8444
# A management path is closed before static handling, so the exact block is the
# refusal: a second `/api/` location would be the route that publishes it.
WORKER_EDGE_API_BLOCK = (
    "location ^~ /api/ {\n"
    "        access_log /var/log/nginx/gowave-http-refusal.log gowave_worker_refusal;\n"
    "        return 444;\n"
    "    }"
)
WORKER_EDGE_MANAGEMENT_PATHS: Sequence[str] = (
    "/api/", "/api/sub/", "/api/nodes", "/api/auth/login",
)
# Ordinary paths a scanner tries next: they are unknown to the site, so the
# brand's own 404 page answers them instead of a server default.
WORKER_EDGE_SCANNER_PATHS: Sequence[str] = ("/metrics", "/server-status")
WORKER_EDGE_UNKNOWN_PATH = "/this-page-does-not-exist"
WORKER_EDGE_TRANSPORT_BLOCKS: Sequence[str] = (
    "location ^~ /xhttp-down/ {",
    "location = /ws {",
    "location /trojan-grpc {",
)
# The name a scanning client offers when the product never configured it. It is
# written into the fixture zone for the length of the case, because the fallback
# can only be read as "this host answered an unknown name" if the name resolves
# to this host.
WORKER_EDGE_UNMAPPED_SNI = f"probe-worker.{topology.COVER_APEX}"
# A TLS record header announcing a handshake body it does not carry: the stream
# listener reads it for an SNI, finds none, and the fallback closes the
# handshake. What a malformed client receives is a closure, never an HTTP answer.
MALFORMED_CLIENT_HELLO = b"\x16\x03\x01\x02\x00\x00\xf8\x01\x00\x00\xf4\x03\x03"
# Re-provisioning an installed Worker rewrites the edge it serves, so the case
# simulates the identity a legacy host still carried, refuses the migration until
# it is confirmed and observes the adopted edge from the client. Two payload
# streams and three client reads are its budget.
WORKER_MIGRATION_CASE_ID = "MN-MIGRATE"
WORKER_MIGRATION_TIMEOUT_SECONDS = 1200
WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS = 1200

# MN-WORKER-RESUME: a resumed run re-verifies each Worker's TLS and security state
# without reinstalling it. A Worker whose TLS verification fails is held as
# indeterminate without repeating registration or affecting siblings; a Worker
# whose security report readback fails is held the same way. The Panel is
# verified first, and the run returns 0 only when every planned Worker passes
# both checks, 2 when any Worker fails or cannot be confirmed.
WORKER_RESUME_CASE_ID = "MN-WORKER-RESUME"
WORKER_RESUME_TIMEOUT_SECONDS = 900
# MN-RESUME-IDENTITY: a resume holds the replaced Worker and leaves its sibling
# on its own checkpoint key, without registering or reinstalling either.
RESUME_IDENTITY_CASE_ID = "MN-RESUME-IDENTITY"
RESUME_IDENTITY_TIMEOUT_SECONDS = 600

# MN-COMPOSED-MIXED: a full mixed-topology deployment (Panel + local Node + 1 remote
# Worker) with country entry, failure, retry, interruption and restart.
# The case runs the real multi-node install, then simulates a Worker onboarding
# failure, retries it, sends SIGTERM during the retry to test interruption,
# restarts and verifies the final Panel readback and preserved identities.
COMPOSED_MIXED_CASE_ID = "MN-COMPOSED-MIXED"
COMPOSED_MIXED_TIMEOUT_SECONDS = 1800

# The names the domain change installs, inside the fixture's own zone so the
# product's resolution precondition and certbot's HTTP-01 both still hold.
ACME_NEW_PANEL_DOMAIN = "panel2.testbed.internal"
ACME_NEW_REALITY_DOMAIN = "reality2.testbed.internal"

# VIS-06: a compensation that could not finish is reported, not called clean.
#
# The scenario needs two faults at once: a Vision provisioning stage that fails,
# and the Panel-side rollback of that same transaction that fails too. The first
# is a Vision name the fixture resolver answers with NXDOMAIN, which is how
# VIS-05 fails a host's own stage. The second is the product's own durable
# ledger: once the transaction is at NODE_ADD_VERIFYING the actions it recorded
# are removed from the journal, so `rollback_provisioning` refuses to delete
# what it can no longer enumerate and leaves the journal asking for an operator.
#
# It is a *second* node, addressed to the Worker the run already provisioned,
# because `state.json` refuses a name it has registered and because the payload
# it re-streams is the same operator path a new Worker takes. The Panel keys a
# node by its address, so the second record reaches the same host through an
# alias the case adds to the Worker's interface. The case is placed after every
# case that reads a healthy cluster: the Worker it fails is torn down by the very
# compensation being observed.
VIS_COMPENSATION_CASE_ID = "VIS-06"
SECOND_WORKER_NODE_NAME = "worker-2"
SECOND_WORKER_DOMAIN = "worker-two.testbed.internal"
SECOND_WORKER_REALITY_DOMAIN = "worker-two-reality.testbed.internal"
# Asked for and never answered: the name sits inside the fixture zone's suffix
# with no record behind it, so HTTP-01 cannot validate it and the stage that runs
# last on the Worker is the one that fails.
SECOND_WORKER_VISION_DOMAIN = "worker-two-vision.testbed.internal"
NODE_ADD_RECOVERY_ROOT = "/var/lib/gowave-auto-nginx/recovery"
NODE_ADD_JOURNAL = f"{NODE_ADD_RECOVERY_ROOT}/journal.json"
NODE_ADD_STATE = "/var/lib/gowave-auto-nginx/state.json"
# The injection is a detached process on the Master rather than an argument or a
# stream: the dispatch stays the product's own command.
LEDGER_WATCH_PATH = "/root/gowave-e2e-ledger-watch.py"
LEDGER_WATCH_LOG = "/root/gowave-e2e-ledger-watch.log"
LEDGER_WATCH_SECONDS = 1800
# The refusal `rollback_provisioning` prints when it cannot enumerate the actions
# of a transaction that had already started mutating the API.
LEDGER_REFUSAL = (
    "Transaction entered APPLYING/VERIFYING without a durable action ledger; "
    "API side effects may exist and automatic rollback is unsafe."
)
VISION_STAGE_LINE = (
    f"Acquiring Let's Encrypt TLS certificate for Vision ({SECOND_WORKER_VISION_DOMAIN})..."
)
REMOTE_FAILURE_LINE = (
    "Remote Worker deployment failed; rolling back Worker host configuration "
    "and Panel API entities."
)
REMOTE_CRITICAL = "CRITICAL: Remote Worker host rollback failed; manual inspection required."
API_CRITICAL = "CRITICAL: API rollback incomplete; recovery journal requires operator attention."
AGGREGATE_CRITICAL = (
    f"CRITICAL: Rollback failed for Worker '{SECOND_WORKER_NODE_NAME}'; "
    "recovery journal retained."
)
SUCCESS_LINE = f"Worker '{SECOND_WORKER_NODE_NAME}' successfully added and deployed."

# Both archive types are separate contracts and both are unencrypted and
# secret-bearing, so this case records what each archive carries -- member paths,
# declared checksums, environment key names and where private keys sit -- and
# never reads out a value the archive protects.
BACKUP_CASE_ID = "MN-BACKUP"
BACKUP_TIMEOUT_SECONDS = 600
BACKUP_READ_TIMEOUT_SECONDS = 180
# One archive type per role, because that is the role each one restores.
BACKUP_TYPES: Dict[str, str] = {"master": "panel", "worker": "node"}
# A Panel archive is the Panel, not the host: the database, the environment, the
# installation state, the managed NGINX tree and the lineages it renews.
BACKUP_PANEL_REQUIRED_PATHS = (
    "opt/gowave/gowave.db",
    "opt/gowave/.env",
    "var/lib/gowave-auto-nginx/state.json",
)
BACKUP_PANEL_REQUIRED_PREFIXES = (
    "etc/nginx/conf.d/gowave-",
    "etc/nginx/stream-enabled/gowave-",
    "etc/letsencrypt/live/",
    "etc/letsencrypt/archive/",
    "etc/letsencrypt/renewal/",
)
# The Worker archive is its `.env` credentials only; it is not a system image and
# it does not carry the Panel's database.
BACKUP_NODE_PATHS = ("opt/gowave-node/.env",)
# The key whose presence makes each archive secret-bearing. Only the name is read.
BACKUP_SECRET_KEYS: Dict[str, str] = {"panel": "APP_SECRET", "node": "SECRET_KEY"}
# A restore is only proven by what it undoes: this case creates a client and a
# Worker environment edit, backs the role up, destroys both, and asks the
# product's own restore to bring them back byte for byte.
RESTORE_CASE_ID = "MN-RESTORE"
RESTORE_CASE_TIMEOUT_SECONDS = 1800
RESTORE_STEP_TIMEOUT_SECONDS = 240
RESTORE_COMMAND_TIMEOUT_SECONDS = 300
# The marker an injected Worker environment edit leaves behind. It names nothing
# the node reads, so the running node is undisturbed until the restore replaces
# the file.
RESTORE_SENTINEL_KEY = "GOWAVE_E2E_RESTORE_SENTINEL"
RESTORE_NODE_ENV = "/opt/gowave-node/.env"
# The archives are unencrypted, so they live on a run-owned volume: the case
# proves the directory is that volume and that no archive reaches an artifact.
BACKUP_VOLUME_CASE_ID = "MN-BACKUP-VOL"
BACKUP_VOLUME_TIMEOUT_SECONDS = 600
# An archive keeps the product's own 0600 file mode; the volume around it is
# root-only, because the payloads inside are readable by whoever reads the file.
BACKUP_VOLUME_DIRECTORY_MODE = "700"
# Nothing an artifact may contain: an archive is gzip, a private key announces
# itself, and a secret-bearing variable is written as a name plus a value.
ARTIFACT_FORBIDDEN_MARKERS = ("BEGIN PRIVATE KEY", "SECRET_KEY=", "APP_SECRET=")
ARTIFACT_ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz")
# A restore refuses an archive it cannot honour -- and refuses it before it stops
# a service, takes a snapshot or writes a single live file.
REJECT_CASE_ID = "MN-BACKUP-BAD"
REJECT_CASE_TIMEOUT_SECONDS = 1800
REJECT_COMMAND_TIMEOUT_SECONDS = 300
# The database the archive carries, and the line the product's own preflight
# prints when the copy it staged is not the database it claims to be.
REJECT_DATABASE_MEMBER = "files/opt/gowave/gowave.db"
REJECT_DATABASE_PATH = "opt/gowave/gowave.db"
REJECT_INTEGRITY_PREFIX = "Pre-restore check failed: staged database integrity check returned:"
# Each variant breaks exactly one promise the format makes, so the case can name
# the promise that was broken rather than "some error happened". The last one
# breaks a promise about the content rather than the container: the archive is
# well formed and its manifest names the digest of what it carries, so the only
# gate left is the database the restore would apply.
REJECT_VARIANTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("truncated", ("not a readable Format v1 tar.gz", "could not be read back")),
    ("garbage", ("not a readable Format v1 tar.gz",)),
    ("checksum", ("Checksum mismatch for member opt/gowave/.env",)),
    ("incomplete", ("Missing archive member declared in meta.json: opt/gowave/.env",)),
    ("no-database", ("missing its required member: opt/gowave/gowave.db",)),
    ("wrong-type", ("Backup type mismatch",)),
    ("sqlite", (REJECT_INTEGRITY_PREFIX,)),
)
CLUSTER_TIMEOUT_SECONDS = 300
WORKER_STATE_TIMEOUT_SECONDS = 300
VISION_PROBE_TIMEOUT_SECONDS = 120
SSH_TRUST_TIMEOUT_SECONDS = 240
# The pair-wide lock cases open their own SSH sessions into both containers and
# pay a refusal, a reacquisition or a repair per shape, so they are bounded by the
# number of host round trips rather than by a service's readiness.
LOCK_TIMEOUT_SECONDS = 600
LOCK_PATH_TIMEOUT_SECONDS = 900
# The transaction id only has to satisfy the product's own format; it names a
# leftover snapshot the case plants on the Worker to observe a remote effect.
SSH_ROTATION_TX_ID = "worker_install_sshkey_rotation"
# The Worker's SSH daemon is what the controller speaks to; the node itself is a
# unit and a control port, so the two can be faulted separately.
SSH_DOWN_CASE_ID = "MN-SSH-DOWN"
SSH_UNIT = "ssh.service"
# Ubuntu 24.04 ships socket activation alongside the daemon: `ssh.socket` owns
# port 22 and starts an `ssh@…service` instance per connection, so stopping the
# service alone leaves the port answering and prints that its triggering unit is
# still active. Both units are the fault; neither is the node.
SSH_SOCKET_UNIT = "ssh.socket"
SSH_DOWN_TX_ID = "worker_install_sshdown"
SSH_DOWN_TIMEOUT_SECONDS = 900
# OpenSSH names the reason it never reached a listener; each of these is a
# transport failure rather than the host-key verification SSHKEY measures.
SSH_CONNECT_FAILURES: Tuple[str, ...] = (
    "ssh: connect to host",
    "Connection refused",
    "Connection timed out",
    "No route to host",
    "Network is unreachable",
)
WORKER_REPORT_TIMEOUT_SECONDS = 120
# A stopped node is only reported offline once the Panel's own heartbeat window
# has expired, and a node that starts again has to re-register and re-apply its
# users before it carries a payload, so both waits are bounded but generous.
OUTAGE_TIMEOUT_SECONDS = 420
RESTART_TIMEOUT_SECONDS = 420
RECOVERY_INTERVAL_SECONDS = 5
WORKER_UNIT = "gowave-node.service"
# A stop waits for the unit's own TimeoutStopSec before the cgroup is killed, so
# the action's own budget is wider than the readiness windows above.
WORKER_SERVICE_TIMEOUT_SECONDS = 300
# The lifecycle cases drive one real tuple rather than the whole matrix: the
# engine is the one whose single-transfer path the probe already reports on.
LIFECYCLE_CLIENT = "xray"
# Each lifecycle case pays for the Panel's two connection windows, the Master's
# control dial and a baseline/recovery transfer besides the bounded waits above;
# the case budget has to cover all of them or a slow engine start would read as a
# product failure.
OUTAGE_CASE_TIMEOUT_SECONDS = (
    2 * OUTAGE_TIMEOUT_SECONDS + 3 * aio.DATA_PLANE_TIMEOUT_SECONDS
)
RESTART_CASE_TIMEOUT_SECONDS = (
    2 * RESTART_TIMEOUT_SECONDS + 3 * aio.DATA_PLANE_TIMEOUT_SECONDS
)
# The subscription cases build the engine image on first use, fetch five
# representations from the Panel, and run Xray and Mihomo over each of them.
SUB_SERVED_TIMEOUT_SECONDS = 900
SUB_SHARE_LINK_TIMEOUT_SECONDS = 600
# The configuration contract runs three probes per role and, on restore, waits
# for that role's master to replace its workers.
NGX_CONFIG_CASE_TIMEOUT_SECONDS = 2 * aio.NGX_CONFIG_TIMEOUT_SECONDS
# The public certificate contract costs four client handshakes per role, and a
# cluster has two roles with two independent lineages.
TLS_CASE_TIMEOUT_SECONDS = 2 * aio.TLS_TIMEOUT_SECONDS

# The name the installer gives the node the Panel runs on. Without it, a cluster
# audit could be satisfied by any two nodes rather than the ones the product
# provisions.
LOCAL_NODE_NAME = "local-node"

NODE_ADD_TIMEOUT_SECONDS = topology.NODE_ADD_TIMEOUT_SECONDS
NODE_HEALTH_TIMEOUT_SECONDS = 600
NODE_HEALTH_INTERVAL_SECONDS = 5

# A duplicate name at a second address is refused from `state.json` before the
# Panel client is constructed, so the case is one more `node add` against a pair
# that is already committed: the bound covers the operator's command reaching its
# own first check, not a Worker install. The same name at the *same* address is
# the retry of a known identity and is deliberately accepted by the product.
DUPLICATE_ADD_CASE_ID = "MN-DUP-ADD"
DUPLICATE_ADD_TIMEOUT_SECONDS = 300
# Two file reads and two Panel reads surround the refused command, each bounded
# by the probe's own timeout rather than by the deployment's.
DUPLICATE_ADD_CASE_TIMEOUT_SECONDS = 900
DUPLICATE_ADD_REFUSAL = "state.json already registers the name"

# The name a node carries and the country the record stores are two answers of
# one onboarding, and both are proven against the live Panel rather than against
# a value the case typed. ``MN-NODE-NAME`` drives the shipped reader against the
# live inventory, then writes the country through the shipped client and reads
# it back from ``GET /api/nodes`` before restoring it.
NODE_NAME_CASE_ID = "MN-NODE-NAME"
NODE_NAME_COUNTRY = "NL"
NODE_NAME_CASE_TIMEOUT_SECONDS = 300
NODE_NAME_READER = r"""set -Eeuo pipefail
source REPO_PLACEHOLDER/gowave-auto.sh
trap - ERR
work=$(mktemp -d)
export GOWAVE_STATE_DIR="$work/state"
mkdir -p "$GOWAVE_STATE_DIR"
# The reader asks the Panel for its inventory, so the credentials the deployment
# wrote are the ones it uses. One invocation answers one prompt sequence.
answer=$(printf 'ANSWERS_PLACEHOLDER' | wizard_read_node_name 'COUNTRY_PLACEHOLDER' 'ADDRESS_PLACEHOLDER' 2>"$work/err")
printf 'NAME\t%s\n' "$answer"
printf 'HOLDER\t%s\n' "$(grep -o 'already used by [^.]*' "$work/err" || true)"
rm -rf -- "$work"
"""
NODE_NAME_FIXTURE = r"""python3 - 'MODE_PLACEHOLDER' <<'PY'
import json
import sys

REPO = "REPO_PLACEHOLDER"
CREDENTIALS = "/root/gowave-credentials.txt"
NAME = "NAME_PLACEHOLDER"
COUNTRY = "COUNTRY_PLACEHOLDER"
RESTORE = "RESTORE_PLACEHOLDER"
FIXTURE = "COUNTRY_PLACEHOLDER 1"

sys.path.insert(0, REPO)
from modules.api_client import GoWaveClient


def credentials():
    values = {}
    try:
        with open(CREDENTIALS, encoding="utf-8") as handle:
            for line in handle:
                key, separator, value = line.partition("=")
                if separator and not key.lstrip().startswith("#"):
                    values[key.strip()] = value.strip()
    except OSError:
        pass
    return values.get("ADMIN_USERNAME", ""), values.get("ADMIN_PASSWORD", "")


def find(client, name):
    return next((node for node in client.list_nodes() if node.get("name") == name), None)


def country_of(client, node_uuid):
    return next((str(node.get("countryCode") or "") for node in client.list_nodes()
                 if node.get("uuid") == node_uuid), "")


client = GoWaveClient("http://127.0.0.1:3000")
client.login(*credentials())
# The deployment's own Worker lends its profile and inbounds; it is never written
# to, so nothing this case does can reach the node the later cases read.
worker = find(client, NAME)
profile = (worker or {}).get("configProfile") or {}
inbounds = [entry.get("uuid") for entry in profile.get("activeInbounds") or []]
mode = sys.argv[1]

if mode == "create":
    record = find(client, FIXTURE)
    if record is None:
        client.associate_node(
            FIXTURE, "198.51.100.250", 3002,
            profile.get("activeConfigProfileUuid"), inbounds,
            country_code=RESTORE,
        )
        record = find(client, FIXTURE)
    print(json.dumps({
        "fixture_uuid": (record or {}).get("uuid"),
        "fixture_country": country_of(client, (record or {}).get("uuid")),
        "worker_name": (worker or {}).get("name"),
        "worker_country": country_of(client, (worker or {}).get("uuid")),
    }))
elif mode == "finish":
    record = find(client, FIXTURE)
    if record is None:
        print(json.dumps({"error": "the fixture record is gone"}))
        raise SystemExit(1)
    fixture_profile = record.get("configProfile") or {}
    fixture_inbounds = [entry.get("uuid") for entry in fixture_profile.get("activeInbounds") or []]

    def write(code):
        # The same call a repeated onboarding makes: an unchanged node fills only
        # the country, which is the field this case is about.
        client.associate_node(
            record["name"], record["address"], record["port"],
            fixture_profile.get("activeConfigProfileUuid"), fixture_inbounds,
            existing_node_uuid=record["uuid"], country_code=code,
        )
        return country_of(client, record["uuid"])

    after = write(COUNTRY)
    restored = write(RESTORE)
    client.delete_node(record["uuid"])
    print(json.dumps({"after": after, "restored": restored, "deleted": True}))
else:
    # The throwaway record leaves the inventory even when the case failed above:
    # every later case reads the Panel's node list.
    record = find(client, FIXTURE)
    deleted = False
    if record is not None:
        client.delete_node(record["uuid"])
        deleted = True
    print(json.dumps({"deleted": deleted}))
PY
"""

# The two wizard-orchestration cases below run no Worker deployment: one stubs
# the SSH onboarding at that boundary and the other points the flow at an
# address nothing answers on. The ceiling is a hang guard, not a deployment
# budget, so it stays far below the `node add` allowance.
WIZARD_OFFLINE_TIMEOUT_SECONDS = 300

NODE_PORT = 3002

# The node prepends its own stats/traffic API to whatever the Panel assigned it
# (gowave-node internal/xray/config.go), so the config it loads carries exactly
# one inbound the Panel never declares, and it must be a unix-socket listener
# rather than a port the outside world can reach.
NODE_API_INBOUND_TAG = "GOWAVE_NODE_API_INBOUND"

# The configuration a node applied is not necessarily a file. From 1.1.7 the
# node hands the Panel's config to Xray over its runtime socket and keeps no
# copy on disk, but it publishes the socket and the token that reach it in
# `<runtime>/connection.json` (mode 0600) and serves `GET /internal/get-config`
# from that listener. The runtime file stays as the fallback for a release that
# writes one, and every report names the side that answered, so a probe can
# never be satisfied by a path the harness remembers.
NODE_STATE_HELPERS = r'''
import http.client
import socket
import urllib.parse

RUNTIME_DIR = "/run/gowave-node"
DISCOVERY_FILE = os.path.join(RUNTIME_DIR, "connection.json")
CONFIG_FILE = os.path.join(RUNTIME_DIR, "xray.json")
INTERNAL_CONFIG_PATH = "/internal/get-config"


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a filesystem or abstract unix socket, which http.client lacks."""

    def __init__(self, address, timeout=15):
        super().__init__("localhost", timeout=timeout)
        self._address = address

    def connect(self):
        target = self._address if self._address.startswith("/") else "\0" + self._address
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(target.encode())
        self.sock = sock


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def node_internal_config(address, token):
    """The applied config from the node's own route, or the reason it is absent."""
    connection = UnixHTTPConnection(address)
    try:
        connection.request(
            "GET", INTERNAL_CONFIG_PATH + "?" + urllib.parse.urlencode({"token": token}),
        )
        response = connection.getresponse()
        body = response.read()
        status = response.status
    except (OSError, http.client.HTTPException) as error:
        return None, "%s: %s" % (type(error).__name__, error)
    finally:
        connection.close()
    if status != 200:
        return None, "GET %s answered %s: %s" % (
            INTERNAL_CONFIG_PATH, status, body[:200].decode("utf-8", "replace"),
        )
    try:
        config = json.loads(body.decode("utf-8", "replace"))
    except json.JSONDecodeError as error:
        return None, "the internal route answered non-JSON: %s" % error
    if not isinstance(config, dict):
        return None, "the internal route answered %s, not an object" % type(config).__name__
    return config, ""


def applied_config():
    """What the node applied, read from the node, and which side answered."""
    report = {"source": "", "config": None, "error": "", "discovery": {}}
    raw = read_text(DISCOVERY_FILE)
    if raw.strip():
        try:
            discovery = json.loads(raw)
        except json.JSONDecodeError as error:
            report["error"] = "connection.json is not JSON: %s" % error
        else:
            address = str(discovery.get("socket") or "")
            token = str(discovery.get("token") or "")
            report["discovery"] = {
                "socket": address,
                "token_present": bool(token),
                "pid": discovery.get("pid"),
            }
            if address and token:
                config, error = node_internal_config(address, token)
                if config is not None:
                    report.update({"source": "internal", "config": config})
                    return report
                report["error"] = error
            else:
                report["error"] = "connection.json names no socket and no token"
    raw = read_text(CONFIG_FILE)
    if raw.strip():
        try:
            config = json.loads(raw)
        except json.JSONDecodeError as error:
            report["error"] = "xray.json is not JSON: %s" % error
        else:
            if isinstance(config, dict):
                report.update({"source": "file", "config": config, "error": ""})
                return report
            report["error"] = "xray.json is %s, not an object" % type(config).__name__
    if not report["error"]:
        report["error"] = "neither %s nor %s exists" % (DISCOVERY_FILE, CONFIG_FILE)
    return report


def inbound_facts(config):
    """The inbounds, outbounds and API entry of one applied configuration."""
    inbounds = []
    for entry in config.get("inbounds") or []:
        if not isinstance(entry, dict):
            continue
        stream = entry.get("streamSettings")
        stream = stream if isinstance(stream, dict) else {}
        inbounds.append({
            "tag": str(entry.get("tag") or ""),
            "type": str(entry.get("protocol") or ""),
            "port": entry.get("port"),
            "listen": str(entry.get("listen") or ""),
            "network": str(stream.get("network") or "tcp"),
            "security": str(stream.get("security") or "none"),
        })
    outbounds = config.get("outbounds")
    api = config.get("api")
    api = api if isinstance(api, dict) else {}
    services = api.get("services")
    return {
        "inbounds": inbounds,
        "outbound_count": len(outbounds) if isinstance(outbounds, list) else 0,
        "api": {
            "tag": str(api.get("tag") or ""),
            "listen": str(api.get("listen") or ""),
            "services": [str(service) for service in services] if isinstance(services, list) else [],
        },
    }
'''


# Everything the Worker can say about the Master it was told to trust. The
# address arrives in the Worker's own firewall rule and in the peer of the live
# control-plane connection, so the proof does not depend on a value the harness
# passed to itself.
WORKER_CONTROL_SCRIPT = r"""
printf '== node service ==\n'
systemctl is-active gowave-node.service 2>/dev/null || true
printf '== listeners ==\n'
ss -Hltn 2>/dev/null | awk '{ print $4 }' | grep -F 'NODE_PORT_PLACEHOLDER' || true
printf '== established peers ==\n'
ss -Htn state established 2>/dev/null || true
printf '== firewall ==\n'
ufw status 2>/dev/null || true
"""


def worker_control_script() -> str:
    return WORKER_CONTROL_SCRIPT.replace("NODE_PORT_PLACEHOLDER", f":{NODE_PORT}")


# What the Worker says about itself, read through the product's own surfaces: the
# CLI's version and status commands, the config the node actually loaded, and the
# settings file it was installed with. Nothing here is written by the harness, and
# the Panel secret in `/opt/gowave-node/.env` is never read out.
WORKER_CORE_BINARY = "/opt/gowave-node/rw-core"
WORKER_STATE_SCRIPT = r"""
python3 - <<'PY'
import json
import os
import subprocess

BINARY = "/opt/gowave-node/gowave-node"
CORE = "/opt/gowave-node/rw-core"
ENV_FILE = "/opt/gowave-node/.env"
NODE_STATE_HELPERS_PLACEHOLDER


def mode(path):
    try:
        return oct(os.stat(path).st_mode & 0o777)
    except OSError:
        return ""


def run(*arguments):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as error:
        return {"returncode": None, "stdout": "", "stderr": str(error)}
    return {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }


def options(path):
    # The settings that describe the Worker's own serving identity. Everything
    # else in this file, the Panel secret above all, stays unread.
    wanted = {"NODE_PORT", "GOWAVE_NODE_RUNTIME_DIR"}
    found = {}
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in wanted:
            found[key] = value.strip().strip('"').strip("'")
    return found


state = applied_config()
applied = {
    "parsed": False,
    "inbounds": [],
    "outbound_count": 0,
    "api": {},
    "source": state["source"],
    "error": state["error"],
    "discovery": state["discovery"],
}
if isinstance(state.get("config"), dict):
    applied.update(inbound_facts(state["config"]))
    applied["parsed"] = True

print(json.dumps({
    "binary": {"path": BINARY, "executable": os.access(BINARY, os.X_OK)},
    "version": run(BINARY, "version"),
    "status": run(BINARY, "status"),
    "paths": {
        "runtime_dir": {"mode": mode(RUNTIME_DIR)},
        "config": {"path": CONFIG_FILE, "mode": mode(CONFIG_FILE)},
        "discovery": {"path": DISCOVERY_FILE, "mode": mode(DISCOVERY_FILE)},
        "env": {"path": ENV_FILE, "mode": mode(ENV_FILE)},
        "core": {"path": CORE, "executable": os.access(CORE, os.X_OK)},
    },
    "options": options(ENV_FILE),
    "applied": applied,
}, sort_keys=True))
PY
"""


def worker_state_script() -> str:
    """The Worker self-report with the shared applied-config reader spliced in."""
    return WORKER_STATE_SCRIPT.replace("NODE_STATE_HELPERS_PLACEHOLDER", NODE_STATE_HELPERS)


# What one node provisioned for one Vision domain, read from that node itself:
# the certificate lineage the product asked the ACME fixture for, the NGINX
# stream route and vhost that carry the domain's name, and the config the node
# loaded. The probe is handed the domain it must report on, including when the
# run did not configure it, so an unconfigured node is proven to have no
# endpoint under that name rather than merely having no endpoint at all.
NODE_VISION_SCRIPT = r"""python3 - VISION_DOMAIN_PLACEHOLDER VISION_PORT_PLACEHOLDER <<'PY'
import glob
import json
import os
import subprocess
import sys

domain = sys.argv[1]
port = int(sys.argv[2])
LIVE = "/etc/letsencrypt/live"
RENEWAL = "/etc/letsencrypt/renewal"
NGINX_STREAM = "/etc/nginx/stream-enabled"
NGINX_CONF = "/etc/nginx/conf.d"
NODE_STATE_HELPERS_PLACEHOLDER


def openssl(*arguments):
    try:
        result = subprocess.run(
            ("openssl",) + arguments, capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False, ""
    return result.returncode == 0, result.stdout


def certificate():
    lineage = os.path.join(LIVE, domain)
    cert = os.path.join(lineage, "cert.pem")
    key = os.path.join(lineage, "privkey.pem")
    present = os.path.isfile(cert) and os.path.isfile(key)
    facts = {
        "lineage": lineage,
        "present": present,
        "host_ok": False,
        "valid": False,
        "issuer": "",
        "renewal_server": "",
    }
    if present:
        host_ok, _ = openssl("x509", "-in", cert, "-noout", "-checkhost", domain)
        valid, _ = openssl("x509", "-in", cert, "-noout", "-checkend", "86400")
        issued, issuer = openssl("x509", "-in", cert, "-noout", "-issuer")
        facts["host_ok"] = host_ok
        facts["valid"] = valid
        facts["issuer"] = " ".join(issuer.split()) if issued else ""
    renewal = os.path.join(RENEWAL, domain + ".conf")
    if os.path.isfile(renewal):
        with open(renewal, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                name, separator, value = line.partition("=")
                if separator and name.strip() == "server":
                    facts["renewal_server"] = value.strip()
                    break
    return facts


def read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.readlines()
    except OSError:
        return []


def nginx():
    routes = []
    targets = []
    for path in sorted(glob.glob(os.path.join(NGINX_STREAM, "*.conf"))):
        for line in read(path):
            fields = line.split()
            if len(fields) < 2:
                continue
            if fields[0] == domain:
                routes.append({"file": os.path.basename(path), "target": fields[1]})
            if fields[1] == "127.0.0.1:%d;" % port:
                targets.append(os.path.basename(path))
    vhosts = []
    for path in sorted(glob.glob(os.path.join(NGINX_CONF, "*.conf"))):
        for line in read(path):
            stripped = line.strip()
            if not stripped.startswith("server_name "):
                continue
            names = [name.rstrip(";") for name in stripped.split()[1:]]
            if domain in names:
                vhosts.append(os.path.basename(path))
                break
    return {
        "stream_routes": routes,
        "stream_vision_targets": sorted(set(targets)),
        "vhost_files": vhosts,
        "vision_named_files": [
            os.path.basename(path)
            for path in sorted(glob.glob(os.path.join(NGINX_CONF, "*vision*")))
        ],
    }


def applied():
    state = applied_config()
    facts = {"parsed": False, "inbounds": [], "source": state["source"], "error": state["error"]}
    if isinstance(state.get("config"), dict):
        facts.update(inbound_facts(state["config"]))
        facts["parsed"] = True
    return facts


print(json.dumps({
    "domain": domain,
    "port": port,
    "certificate": certificate(),
    "nginx": nginx(),
    "applied": applied(),
}, sort_keys=True))
PY
"""


def node_vision_script(domain: str, port: int) -> str:
    """The probe for one node and one Vision name, with both values quoted."""
    return (
        NODE_VISION_SCRIPT
        .replace("NODE_STATE_HELPERS_PLACEHOLDER", NODE_STATE_HELPERS)
        .replace("VISION_DOMAIN_PLACEHOLDER", shlex.quote(domain))
        .replace("VISION_PORT_PLACEHOLDER", str(int(port)))
    )


ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
VERSION_PATTERN = re.compile(r"\d+\.\d+(?:\.\d+)?")


def strip_ansi(text: str) -> str:
    """Drop the colours the product's status CLI writes even into a pipe."""
    return ANSI_PATTERN.sub("", text or "")


def version_number(text: str) -> str:
    """The numeric part of a version string, so ``v1.0.5 (Go)`` meets ``1.0.5``."""
    match = VERSION_PATTERN.search(str(text or ""))
    return match.group(0) if match else ""


def parse_node_version(output: str) -> str:
    """``gowave-node version`` prints one line: ``gowave-node v1.0.5``."""
    for line in strip_ansi(output).splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].startswith("gowave-node"):
            return fields[1]
    return ""


def parse_node_status(output: str) -> Dict[str, Any]:
    """The self-report ``gowave-node status`` prints, label by label.

    The CLI is the product's own runtime check, so its verdict — not the unit's
    active state and not a socket the harness opened — is what the case reads.
    """
    labels: Dict[str, str] = {}
    for line in strip_ansi(output).splitlines():
        stripped = line.strip().lstrip("\u25cf\u25cb").strip()
        label, separator, value = stripped.partition(":")
        if not separator or not value.strip():
            continue
        key = label.strip().lower()
        if key.startswith("daemon"):
            labels["daemon"] = value.strip()
        elif key.startswith("systemd"):
            labels["service"] = value.split("(")[0].strip()
        elif key.startswith("xray core"):
            labels["core"] = value.strip()
        elif key.startswith("node version"):
            labels["version"] = value.strip()
    return {
        "daemon_running": labels.get("daemon", "").upper().startswith("RUNNING"),
        "daemon": labels.get("daemon", ""),
        "service": labels.get("service", ""),
        "core": labels.get("core", ""),
        "version": labels.get("version", ""),
    }


def inbound_key(spec: Dict[str, Any]) -> tuple:
    """One inbound declaration reduced to the fields both sides must agree on."""
    port = spec.get("port")
    return (
        str(spec.get("tag") or ""),
        str(spec.get("type") or "").lower(),
        "" if port in (None, "") else str(port),
        str(spec.get("network") or "").lower(),
        str(spec.get("security") or "").lower(),
    )


def vision_identity(data: Dict[str, Any], product_root: Optional[Path] = None) -> Dict[str, Any]:
    """The Vision inbound's identity, taken from the matrix and its shipped template.

    The inbound is identified by the fields the node loads — protocol, internal
    port, transport and security layer — not by its tag. The Panel names the tag
    after the node it provisions, so a case that matched the tag would accept a
    node carrying another node's inbound.
    """
    entry = matrix_data.inbound(data, matrix_data.VISION_INBOUND)
    template = json.loads(
        ((product_root or matrix_data.REPO_ROOT) / str(entry["template"])).read_text(encoding="utf-8")
    )
    stream = template.get("streamSettings")
    stream = stream if isinstance(stream, dict) else {}
    return {
        "id": str(entry.get("id") or ""),
        "type": str(template.get("protocol") or "").lower(),
        "port": int(template.get("port")),
        "network": str(stream.get("network") or "tcp").lower(),
        "security": str(stream.get("security") or "none").lower(),
    }


def vision_matches(spec: Dict[str, Any], identity: Dict[str, Any]) -> bool:
    """Whether one inbound declaration is the Vision inbound of this matrix."""
    port = spec.get("port")
    return (
        str(spec.get("type") or "").lower(),
        "" if port in (None, "") else str(port),
        str(spec.get("network") or "").lower(),
        str(spec.get("security") or "").lower(),
    ) == (
        identity["type"], str(identity["port"]), identity["network"], identity["security"],
    )


def describe_inbounds(specs: Sequence[Dict[str, Any]]) -> str:
    """A compact, credential-free inbound listing for a failure message."""
    described = [
        "{tag}({type}/{network}/{security}@{port})".format(
            tag=spec.get("tag") or "untagged",
            type=spec.get("type") or "?",
            network=spec.get("network") or "?",
            security=spec.get("security") or "?",
            port=spec.get("port") or "?",
        )
        for spec in specs
    ]
    return ", ".join(described) or "none"


def node_api_inbounds(inbounds: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The node's own stats/traffic listener, which the Panel never declares."""
    return [entry for entry in inbounds if entry.get("tag") == NODE_API_INBOUND_TAG]


def serving_inbounds(inbounds: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The inbounds that serve clients, i.e. the ones the Panel assigns."""
    return [entry for entry in inbounds if entry.get("tag") != NODE_API_INBOUND_TAG]


def has_unix_api(api: Dict[str, Any]) -> bool:
    """Whether the node's own API listens on a unix socket, as the node decides it.

    ``gowave-node`` prepends the API inbound only for a unix API socket, so the
    expectation has to come from the config's own ``api`` object rather than from
    the harness assuming the default path.
    """
    listen = str(api.get("listen") or "")
    return ":" not in listen or listen.startswith("unix:")


def panel_node(cluster: Dict[str, Any], name: str, case_id: str) -> Dict[str, Any]:
    """The registry record for one node, refused by name when it is absent."""
    records = (cluster.get("nodes") or {}).get("records") or []
    node = next((record for record in records if record.get("name") == name), None)
    require(
        case_id,
        node is not None,
        f"the Panel registry lists no node named {name!r}; observed "
        f"{sorted(str(record.get('name') or '') for record in records)}",
    )
    return node


def normalize_peer_host(host: str) -> str:
    """The peer's address as plain IPv4 when the kernel reported a mapped socket.

    ``ss`` prints a dual-stack connection as ``[::ffff:10.89.0.10]:port``: the node
    binds ``::`` and accepts IPv4, so a Master-to-Worker control connection is an
    IPv6 socket whose peer is the Master's IPv4 address in mapped form. Comparing
    that text to the plan's ``10.89.0.10`` would fail on notation rather than on
    routing, so the mapped address is unwrapped before anything compares it.
    """
    candidate = host.strip("[]")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return host
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else candidate


def parse_worker_control(output: str) -> Dict[str, Any]:
    """Split the Worker's report into the sections the cases assert on."""
    sections: Dict[str, List[str]] = {}
    current = ""
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("==") and stripped.endswith("=="):
            current = stripped.strip("= ").strip()
            sections[current] = []
            continue
        if current and line.strip():
            sections[current].append(line.strip())
    peers: List[str] = []
    for line in sections.get("established peers", []):
        # ss -tn columns: Recv-Q Send-Q Local:Port Peer:Port. The node port is the
        # local end; the peer carries an ephemeral port, so matching on the peer
        # suffix would never match a control-plane connection.
        fields = line.split()
        if len(fields) < 4:
            continue
        local, peer = fields[2], fields[3]
        if not local.endswith(f":{NODE_PORT}"):
            continue
        host = normalize_peer_host(peer.rsplit(":", 1)[0])
        if host not in peers:
            peers.append(host)
    return {
        "node_service": " ".join(sections.get("node service", [])).strip(),
        "listeners": sections.get("listeners", []),
        "peers": peers,
        "firewall": sections.get("firewall", []),
    }


def firewall_master_sources(rules: Sequence[str]) -> List[str]:
    """The addresses the Worker's own firewall allows to reach the node port.

    ``ufw status`` prints the rule as a table — port, verdict, source, comment —
    so the source is the token after the verdict, and the port is the one the
    verdict belongs to. A rule that allows *Anywhere* has no source and is not
    reported here at all.
    """
    sources: List[str] = []
    for line in rules:
        if "GoWave Auto NGINX" not in line:
            continue
        fields = line.split()
        for index, field in enumerate(fields):
            if field not in ("ALLOW", "LIMIT"):
                continue
            if index == 0 or index + 1 >= len(fields):
                break
            port = fields[index - 1].split("/")[0]
            if port != str(NODE_PORT):
                break
            source = fields[index + 1]
            if source != "Anywhere" and source not in sources:
                sources.append(source)
            break
    return sources


class MultiNodeProduct:
    """The Master install, the Worker provisioning, and the probes over both."""

    def __init__(
        self, podman: Any, distribution: str = "ubuntu-24.04",
        vision: bool = False, worker_vision: bool = False,
    ) -> None:
        self.podman = podman
        self.context = podman.context
        self.distribution = distribution
        # The optional Vision inbound is configured per node, which is what makes
        # the Multi-Node matrix 16, 18 or 20 positive cases.
        self.vision = vision
        self.worker_vision = worker_vision
        self.matrix = matrix_data.load()
        self.master = aio.AioProduct(
            podman, distribution, vision=vision, install_case_id=INSTALL_CASE_ID,
        )
        # The data-plane body is shared with the All-in-One suite, but its case ids
        # belong to this topology: a cluster case names its node, because both
        # nodes serve the same transport/security pairs.
        self.master.case_topology = matrix_data.MULTI_NODE
        # The product tree a host-side case sources resources from: the verified
        # archive in runtime mode, this checkout otherwise. It is not the harness
        # root, which carries only test helpers.
        self.repo = self.master.repo
        # The default client's subscription carries every node in its squad, so
        # the Panel publishes both nodes' inbounds, not only the Master's.
        self.master.subscription_inbounds_override = (
            matrix_data.inbounds(self.matrix, vision=vision)
            + matrix_data.inbounds(self.matrix, vision=worker_vision)
        )
        self.topology: Optional[topology.MultiNodeTopology] = None
        self.node_add_outcome: Optional[topology.InstallOutcome] = None
        self.mtls_positive_facts: Optional[Dict[str, Any]] = None
        self.mtls_negative_facts: Optional[Dict[str, Any]] = None
        self.denial_facts_cache: Optional[Dict[str, Any]] = None
        self.worker_state_cache: Optional[Dict[str, Any]] = None
        self._data_plane_sources: Dict[str, str] = {}
        self.worker_report_timeout = WORKER_REPORT_TIMEOUT_SECONDS
        self.worker_report_interval = NODE_HEALTH_INTERVAL_SECONDS
        self.trust: Dict[str, Any] = {}

    # ------------------------------------------------------------- identities
    @property
    def combination(self) -> str:
        """The matrix key that names this run's per-node Vision configuration."""
        return matrix_data.combination(
            matrix_data.MULTI_NODE, self.vision, self.worker_vision,
        )

    @property
    def positive_case_count(self) -> int:
        return matrix_data.positive_count(
            self.matrix, matrix_data.MULTI_NODE, self.vision, self.worker_vision,
        )

    @property
    def expected_inbound_total(self) -> int:
        """Inbounds the Panel should report across its nodes.

        Each node is issued its own profile, and the optional Vision inbound is
        configured per node, so one node can carry five inbounds while the other
        carries four.
        """
        return self.master_inbound_count + self.worker_inbound_count

    @property
    def master_inbound_count(self) -> int:
        return len(matrix_data.inbounds(self.matrix, vision=self.vision))

    @property
    def worker_inbound_count(self) -> int:
        return len(matrix_data.inbounds(self.matrix, vision=self.worker_vision))

    def expected_egress_sources(self) -> List[str]:
        """The node addresses this cluster's served payloads have to leave from.

        A subscription issued by a cluster names both nodes, so a transfer set
        that lost one of them would otherwise pass while only the other node was
        proven — the same reason the revocation case counts what the Panel served
        rather than one install's own inbounds.
        """
        host = self.require_worker()
        return [host.plan.data_target_ip, str(host.plan.data_worker_ip)]

    def declare_data_plane(self, case_ids: Sequence[str]) -> None:
        """Record the declared matrix cases; the registry lives on the Master product.

        The shared data-plane body runs against that product, so keeping one
        registry means the count case reads exactly what the cases recorded.
        """
        self.master.declare_data_plane(case_ids)

    def record_data_plane(self, case_id: str, status: str) -> None:
        self.master.record_data_plane(case_id, status)

    def record_data_plane_source(self, case_id: str, source_ip: str) -> None:
        """Record the address a matrix case's payload actually left from.

        The count case says the tuples ran; this registry says where each one
        left from, so a cluster cannot attribute a Worker tuple to the Master.
        """
        self.data_plane_sources[case_id] = source_ip

    @property
    def declared_data_plane(self) -> List[str]:
        return self.master.declared_data_plane

    @property
    def data_plane_results(self) -> Dict[str, str]:
        return self.master.data_plane_results

    @property
    def data_plane_sources(self) -> Dict[str, str]:
        return self._data_plane_sources

    # ------------------------------------------------------------------ setup
    def install(self) -> Dict[str, Any]:
        """Create every role and install the Master through the real operator."""
        host = topology.MultiNodeTopology(
            self.podman,
            distribution=self.distribution,
            vision_domain=topology.VISION_DOMAIN if self.vision else None,
            worker_vision_domain=topology.WORKER_VISION_DOMAIN if self.worker_vision else None,
        )
        host.create()
        # Every role the run declares must exist before the install is asked to
        # succeed: a missing vantage would turn later denials and probes into
        # evidence about nothing.
        host.require_roles()
        evidence = self.master.install(host=host)
        self.topology = host
        self.trust = host.pin_worker_trust()
        evidence.update({
            "worker_trust": self.trust,
            "vision_combination": self.combination,
            "expected_positive_cases": self.positive_case_count,
        })
        return evidence

    def require_installed(self) -> topology.MultiNodeTopology:
        if self.topology is None:
            raise CaseBlocked(
                f"{INSTALL_CASE_ID}: this case needs the Multi-Node install, and no install has run"
            )
        self.master.require_installed()
        return self.topology

    def require_worker(self) -> topology.MultiNodeTopology:
        host = self.require_installed()
        if self.node_add_outcome is None:
            raise CaseBlocked(
                f"{NODE_ADD_CASE_ID}: this case needs the Worker the operator registered"
            )
        if not self.node_add_outcome.ok:
            raise CaseBlocked(
                f"{NODE_ADD_CASE_ID}: the Worker provisioning failed with exit "
                f"{self.node_add_outcome.returncode}, so this case had nothing to verify"
            )
        return host

    def adopt(
        self, host: "topology.MultiNodeTopology", source_run_id: str = "",
        worker_registered: bool = False,
    ) -> None:
        """Attach a kept run's pair instead of installing and provisioning one.

        ``worker_registered`` is read from the kept run's own result, so a cell that
        never registered its Worker blocks the cases that need one rather than
        pretending the registration happened.
        """
        self.master.adopt(host, source_run_id)
        self.topology = host
        if worker_registered:
            self.node_add_outcome = topology.InstallOutcome(
                returncode=0,
                stdout="",
                stderr="",
                duration=0.0,
                command=(
                    f"adopted from run {source_run_id}" if source_run_id
                    else "adopted kept Worker"
                ),
            )

    # --------------------------------------------------------------- node add
    def add_worker(self) -> Dict[str, Any]:
        """Register and deploy the Worker through the operator's own command.

        The release API is blocked in the Worker before the operator's command
        runs, so the core it serves is the one the pinned step placed: an install
        that fell back to the upstream download could not finish here.
        """
        host = self.require_installed()
        block = aio.require_host_blocked(
            NODE_ADD_CASE_ID, "the Worker",
            aio.hosts_block_facts(
                self.podman, host.worker_name, NODE_ADD_CASE_ID, role="Worker",
            ),
        )
        outcome = host.node_add()
        self.node_add_outcome = outcome
        require(
            NODE_ADD_CASE_ID,
            outcome.ok,
            f"the operator node add failed with exit {outcome.returncode}:\n{outcome.tail(6000)}",
        )
        expected_lineages = [host.worker_domain, host.worker_reality_domain]
        if getattr(host, "worker_vision_domain", None):
            expected_lineages.append(host.worker_vision_domain)
        renewal_dry_run = aio.collect_renewal_dry_run_evidence(
            self.podman, host.worker_name, NODE_ADD_CASE_ID,
            outcome.stdout or "", expected_lineages,
        )
        return {
            "node_add_returncode": outcome.returncode,
            "node_add_duration_seconds": round(outcome.duration, 1),
            "node_add_command": outcome.command,
            "worker_ip": host.plan.worker_ip,
            "worker_domain": host.worker_domain,
            "worker_reality_domain": host.worker_reality_domain,
            "core_host_block": block,
            "renewal_dry_run": renewal_dry_run,
        }

    def worker_core_binary(self, case_id: str) -> Dict[str, Any]:
        """What the Worker's core file reports, read by running it on the Worker.

        ``worker_core_version`` reads the node's own self-report; this runs the
        binary the node supervises, so one reading cannot stand in for the other.
        """
        host = self.require_worker()
        proc = self.podman.exec(
            host.worker_name, [WORKER_CORE_BINARY, "version"], check=False, timeout=120,
        )
        output = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        require(
            case_id,
            proc.returncode == 0 and bool(version_token(output)),
            f"the Worker's own {WORKER_CORE_BINARY} reports nothing usable (exit "
            f"{proc.returncode}): {output[:300]!r}",
        )
        return {
            "binary": WORKER_CORE_BINARY,
            "returncode": proc.returncode,
            "version": version_token(output),
            "output": output[:400],
        }

    def worker_core_control(self, case_id: str) -> Dict[str, Any]:
        """The same ``node add`` on a disposable host, with the block on and the pin off.

        A Worker that installs with the release API blocked proves the step placed
        a core, but not that the block is what made the step necessary: with
        ``XRAY_SERVER_VERSION=latest`` the step abstains, and the upstream
        installer is the one that has to buy a core. Blocked, it must fail and say
        which name it could not reach; unblocked it would succeed, which is how
        this probe's own reach is confirmed.

        The variable goes on the Master's command, not into the container's
        environment: the Master's shell is what forwards it to the Worker over the
        SSH stdin stream, so a variable set in the creation environment changes
        nothing. The disposable host, its trust pin, the zone records and the
        pair's registration files are all this case's own, and each is removed or
        restored before it returns; the trace the observed deployment left is
        checked to be the same bytes afterwards.
        """
        host = self.require_installed()
        master = host.target_name
        name = "worker-core-hole"
        address = str(host.plan.second_node_ip)
        worker_domain = SECOND_WORKER_DOMAIN
        reality_domain = SECOND_WORKER_REALITY_DOMAIN
        container = host.context.resource_name("worker-core-hole")
        environment = {"XRAY_SERVER_VERSION": "latest"}

        record_before = aio.probe_json(
            case_id, "the Master's registration record before the control",
            self.podman.exec_bash(master, duplicate_add_state_command(), check=False, timeout=120),
        )
        journal_before = self.podman.exec(master, ["cat", NODE_ADD_JOURNAL], check=False).stdout
        state_before = self.podman.exec(master, ["cat", NODE_ADD_STATE], check=False).stdout
        require(
            case_id,
            bool(journal_before) and bool(state_before),
            "the pair has no registration record to put back: "
            f"{NODE_ADD_JOURNAL} and {NODE_ADD_STATE} must both exist",
        )
        zone_before = json.loads(host.dns_zone_file().read_text(encoding="utf-8"))
        known_hosts_path = "/root/.ssh/known_hosts"
        known_hosts_before = self.podman.exec(
            master, ["cat", known_hosts_path], check=False,
        ).stdout
        trace_before = self.argv_trace_digest(master)

        evidence: Dict[str, Any] = {
            "node_name": name,
            "node_address": address,
            "worker_domain": worker_domain,
            "worker_reality_domain": reality_domain,
            "operator_environment": environment,
            "journal_state_before": record_before.get("journal_state"),
            "argv_trace_untouched": False,
        }

        def stop_host() -> None:
            self.podman.stop(container)
            self.podman.remove(container)

        def restore_records() -> Dict[str, Any]:
            for path, content in (
                (NODE_ADD_JOURNAL, journal_before), (NODE_ADD_STATE, state_before),
                (known_hosts_path, known_hosts_before),
            ):
                self.podman.exec(
                    master,
                    ["bash", "-c", f"umask 077; cat > {shlex.quote(path)}"],
                    input_text=content,
                    timeout=120,
                )
            return aio.probe_json(
                case_id, "the Master's registration record after the control",
                self.podman.exec_bash(
                    master, duplicate_add_state_command(), check=False, timeout=120,
                ),
            )

        try:
            evidence["control_host"] = host.start_secondary_worker(
                container, address, (worker_domain, reality_domain),
            )
            evidence["control_host"]["trust"] = host.pin_secondary_trust(container, address)

            zone = copy.deepcopy(zone_before)
            records = zone.setdefault("records", {})
            records[worker_domain] = {"A": [address]}
            records[reality_domain] = {"A": [address]}
            records.pop(SECOND_WORKER_VISION_DOMAIN, None)
            host.write_dns_zone(zone)
            resolution = aio.probe_json(
                case_id, "the Master's answer for the control host's names",
                self.podman.exec_bash(master, name_resolution_command(), check=False, timeout=120),
            )
            evidence["control_host"]["resolved"] = resolution
            require(
                case_id,
                address in (resolution.get(worker_domain) or []),
                f"the control host's name {worker_domain} does not answer with {address}: "
                f"{resolution.get(worker_domain)!r}",
            )
            evidence["core_host_block"] = aio.require_host_blocked(
                case_id, "the control host",
                aio.hosts_block_facts(self.podman, container, case_id, role="control host"),
            )

            script = host.node_add_script(
                name, environment=environment, address=address,
                worker_domain=worker_domain, reality_domain=reality_domain,
                vision_domain="",
            )
            require(
                case_id,
                "XRAY_SERVER_VERSION=latest" in script,
                f"the control command does not carry the opt-out: {script}",
            )
            started = time.monotonic()
            proc = self.podman.exec_bash(
                master, script, check=False, timeout=topology.NODE_ADD_TIMEOUT_SECONDS,
            )
            outcome = topology.InstallOutcome(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                duration=time.monotonic() - started,
                command=script,
            )
            self.context.evidence_text("mn-core-hole-control.stdout.log", outcome.stdout)
            self.context.evidence_text("mn-core-hole-control.stderr.log", outcome.stderr)
            combined = f"{outcome.stdout}\n{outcome.stderr}"
            named = [
                line.strip() for line in combined.splitlines()
                if aio.PINNED_CORE_BLOCKED_HOST in line
            ]
            evidence.update({
                "control_command": script,
                "control_returncode": outcome.returncode,
                "control_duration_seconds": round(outcome.duration, 1),
                "control_matched_lines": named[-4:],
            })
            require(
                case_id,
                not outcome.ok,
                "the control's node add succeeded with the release API blocked and the pin "
                f"opted out, so nothing proved the block was in force: {outcome.tail(2000)}",
            )
            require(
                case_id,
                bool(named),
                f"the control's node add failed with exit {outcome.returncode} without naming "
                f"{aio.PINNED_CORE_BLOCKED_HOST}, so the failure is not the block: "
                f"{outcome.tail(2000)}",
            )
            core_path = self.podman.exec(
                container,
                ["bash", "-c", f"test -e {WORKER_CORE_BINARY} && echo present || echo absent"],
                check=False, timeout=60,
            )
            evidence["control_core_path"] = (core_path.stdout or "").strip()
            require(
                case_id,
                evidence["control_core_path"] == "absent",
                f"the control host holds {WORKER_CORE_BINARY} although its installer failed at "
                f"the release API: {evidence['control_core_path']!r}",
            )
        except BaseException as primary:
            # A control that failed before its own cleanup would leave a third
            # node's records in the pair the remaining cases read.
            try:
                stop_host()
                host.write_dns_zone(zone_before)
                restore_records()
            except Exception as secondary:
                raise AssertionError(
                    f"{primary} — and the cleanup after it failed as well: {secondary}"
                ) from primary
            raise

        stop_host()
        host.write_dns_zone(zone_before)
        record_after = restore_records()
        trace_after = self.argv_trace_digest(master)
        evidence["argv_trace_untouched"] = trace_after == trace_before
        inventory_after = panel_inventory(self.panel_surface(case_id).get("surface") or {})
        restored = self.wait_for_nodes(case_id, expected=2)
        evidence["cleanup"] = {
            "container_removed": container not in {
                str(item.get("name") or "") for item in self.podman.run_containers()
            },
            "state_digest_restored": record_after.get("state_digest")
            == record_before.get("state_digest"),
            "journal_digest_restored": record_after.get("journal_digest")
            == record_before.get("journal_digest"),
            "known_hosts_restored": self.podman.exec(
                master, ["cat", known_hosts_path], check=False,
            ).stdout == known_hosts_before,
            "argv_trace_untouched": evidence["argv_trace_untouched"],
            "nodes_after": restored.get("nodes", {}),
        }
        evidence["panel_inventory_after"] = inventory_after
        require(
            case_id,
            evidence["cleanup"]["state_digest_restored"]
            and evidence["cleanup"]["journal_digest_restored"],
            f"the pair's registration files are not the ones this control started with: "
            f"{evidence['cleanup']}",
        )
        require(
            case_id,
            evidence["cleanup"]["known_hosts_restored"],
            "the Master's known_hosts still carries the control host's address",
        )
        require(
            case_id,
            evidence["argv_trace_untouched"],
            f"the control's dispatch changed the trace the observed deployment left: it was "
            f"{trace_before!r} and is now {trace_after!r}",
        )
        return evidence

    def argv_trace_digest(self, master: str) -> str:
        """The digest of the Master-side trace, or ``missing`` when there is none."""
        proc = self.podman.exec(
            master,
            ["bash", "-c",
             f"sha256sum {shlex.quote(argv_probe.TRACE_PATH)} 2>/dev/null || echo missing"],
            check=False, timeout=60,
        )
        return (proc.stdout or "").strip()

    # ---------------------------------------------------------------- probes
    def panel_surface(self, case_id: str) -> Dict[str, Any]:
        return aio.panel_probe(self.master, case_id, "surface")

    def panel_cluster(self, case_id: str) -> Dict[str, Any]:
        return aio.panel_probe(self.master, case_id, "cluster")

    def cluster_facts(self, case_id: str) -> Dict[str, Any]:
        """The Panel's cluster structure, refused by name when the probe returned none."""
        facts = self.panel_cluster(case_id)
        cluster = facts.get("cluster")
        if not isinstance(cluster, dict):
            raise CaseBlocked(
                f"{case_id}: the Panel probe returned no cluster structure; "
                f"observed {sorted(facts)}"
            )
        return cluster

    def worker_state(self, case_id: str) -> Dict[str, Any]:
        """What the Worker says about itself, collected once per run.

        The report is read from the product's own CLI and its own applied config,
        so no case here can be satisfied by a value the harness wrote.
        """
        host = self.require_worker()
        if self.worker_state_cache is None:
            result = self.podman.exec_bash(
                host.worker_name, worker_state_script(), check=False,
                timeout=WORKER_STATE_TIMEOUT_SECONDS,
            )
            require(
                case_id,
                result.returncode == 0,
                f"the Worker state probe exited {result.returncode}: "
                f"{(result.stderr or result.stdout or '').strip()[-2000:]}",
            )
            parsed: Optional[Dict[str, Any]] = None
            try:
                candidate = json.loads(result.stdout or "")
            except json.JSONDecodeError:
                candidate = None
            if isinstance(candidate, dict):
                parsed = candidate
            require(
                case_id,
                parsed is not None,
                f"the Worker state probe did not print a JSON object: "
                f"{(result.stdout or '')[:400]}",
            )
            self.worker_state_cache = parsed
        return self.worker_state_cache

    def worker_core_version(self, case_id: str) -> str:
        """The Xray core the Worker's own status reports, or an empty string.

        A Worker tuple has to compare the client core with the core that served
        it. The Master's core is read by the install, but the Worker's is not, so
        it is read here from the same cached self-report the state case uses.

        The self-report is a whole sentence — ``Xray 26.11.9 (Xray, Penetrates
        Everything.) 676eaf6 (go1.27.3 linux/amd64)`` — while the install reads
        the Master's core as the version token alone. Both sides are reduced by
        the rule in ``tools/live_vps/versions.py``, so the tuple compares the
        versions the two reports name rather than the shapes they arrive in.
        """
        status = self.worker_state(case_id).get("status") or {}
        return version_token(parse_node_status(str(status.get("stdout") or "")).get("core") or "")

    def node_vision_facts(
        self, case_id: str, node: str, domain: str, port: int,
    ) -> Dict[str, Any]:
        """Read one node's certificate, NGINX routing and applied config for a Vision name.

        The probe runs inside the node's own container and reads only files the
        product wrote, so what it reports is the deployment rather than what the
        installer intended to deploy.
        """
        host = self.require_worker() if node == "worker" else self.require_installed()
        container = host.worker_name if node == "worker" else host.target_name
        result = self.podman.exec_bash(
            container, node_vision_script(domain, port), check=False,
            timeout=VISION_PROBE_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            result.returncode == 0,
            f"the {node} Vision probe exited {result.returncode}: "
            f"{(result.stderr or result.stdout or '').strip()[-2000:]}",
        )
        try:
            facts = json.loads(result.stdout or "")
        except json.JSONDecodeError:
            facts = None
        require(
            case_id,
            isinstance(facts, dict),
            f"the {node} Vision probe did not print a JSON object: "
            f"{(result.stdout or '')[:400]}",
        )
        return facts

    def remote_finalize(
        self, known_hosts: str, transaction: str,
        timeout: int = SSH_TRUST_TIMEOUT_SECONDS,
    ) -> Any:
        """Run the product's own remote-finalize SSH operation on the Worker.

        ``remote_finalize`` is the controller's documented Worker operation: it
        requires a pinned host key, connects with ``StrictHostKeyChecking=yes``
        against exactly that file, and deletes the named ACME recovery snapshot.
        Because the deletion is observable on the Worker, its presence or absence
        tells an executed remote command from a refused connection.
        """
        host = self.require_installed()
        script = (
            f"ACME_TX_ID={shlex.quote(transaction)} "
            f"SSH_KNOWN_HOSTS={shlex.quote(known_hosts)} "
            f"bash {topology.REPO_IN_CONTAINER}/gowave-node-auto.sh remote_finalize "
            f"{shlex.quote(host.plan.worker_ip)} 22 root"
        )
        return self.podman.exec_bash(
            host.target_name, script, check=False, timeout=timeout,
        )

    def worker_control_facts(self, case_id: str, timeout: int = 120) -> Dict[str, Any]:
        host = self.require_installed()
        result = self.podman.exec_bash(host.worker_name, worker_control_script(), check=False,
                                       timeout=timeout)
        require(
            case_id,
            result.returncode == 0,
            f"the Worker control probe exited {result.returncode}: "
            f"{(result.stderr or result.stdout or '').strip()[-2000:]}",
        )
        return parse_worker_control(result.stdout or "")

    def direct_egress_facts(
        self, vantage: str, timeout: int = EGRESS_TIMEOUT_SECONDS,
    ) -> Dict[str, Any]:
        """Try to deliver a payload straight at the endpoint from one client role.

        Neither the Control Machine nor the pinned-engine client owns a node
        identity, so the endpoint has to refuse the payload by source. Running the
        same attempt from both roles is what separates "the product's egress is
        attributable" from "one container happens to sit outside the allowlist".
        """
        host = self.require_worker()
        return aio.probe_json(
            EGRESS_CASE_ID,
            f"the {vantage} direct-egress probe",
            host.direct_egress_facts(vantage, timeout=timeout),
        )

    def wait_for_nodes(self, case_id: str, expected: int) -> Dict[str, Any]:
        """Wait until the Panel reports every node it owns as connected.

        Registration and connection are separate events: the Panel stores the
        node first and only calls it connected once the node answers on its own
        control port. Polling is bounded, so a node that never connects fails the
        case instead of hanging the suite.
        """
        observed: Dict[str, Any] = {}

        def connected() -> bool:
            facts = self.panel_surface(case_id)
            surface = facts.get("surface") or {}
            nodes = surface.get("nodes") or {}
            observed["nodes"] = {
                key: nodes.get(key)
                for key in ("count", "connected_count", "inbound_count", "inbound_types")
            }
            return (
                nodes.get("count") == expected
                and nodes.get("connected_count") == expected
            )

        ready = wait_until(
            connected,
            NODE_HEALTH_TIMEOUT_SECONDS,
            f"{case_id} node health",
            interval_seconds=NODE_HEALTH_INTERVAL_SECONDS,
        )
        require(
            case_id,
            ready,
            f"the Panel never reported {expected} connected nodes within "
            f"{NODE_HEALTH_TIMEOUT_SECONDS}s: {observed}",
        )
        return observed

    def wait_for_worker_report(self, case_id: str) -> Dict[str, Any]:
        """Wait until the Panel holds a version report from the Worker.

        A node's versions are stored by the heartbeat that first reaches the
        Panel, so a read taken between registration and that heartbeat finds the
        connection flag without the self-report behind it.
        """
        observed: Dict[str, Any] = {}

        def reported() -> bool:
            record = panel_node(self.cluster_facts(case_id), topology.WORKER_NODE_NAME, case_id)
            observed.clear()
            observed.update(record)
            versions = record.get("versions") or {}
            return bool(versions.get("node"))

        ready = wait_until(
            reported, self.worker_report_timeout, f"{case_id} Worker self-report",
            interval_seconds=self.worker_report_interval,
        )
        require(
            case_id,
            ready,
            f"the Panel never recorded a node version for {topology.WORKER_NODE_NAME!r} "
            f"within {self.worker_report_timeout}s; last record {observed.get('versions')}",
        )
        return observed

    # ------------------------------------------------------------------- mTLS
    def mtls_positive(self) -> Dict[str, Any]:
        """The product's own verifier, run on the Master against the Worker.

        One run answers MTLS-01 and MTLS-02, but neither case may lean on the
        other's conclusion: the handshake and the HTTP outcome are separate
        observations, and a 401 is a successful handshake with no health answer.
        """
        host = self.require_worker()
        if self.mtls_positive_facts is None:
            self.mtls_positive_facts = mtls.run_positive(
                self.podman, host.target_name, host.plan.worker_ip,
            )
        return self.mtls_positive_facts

    def mtls_negatives(self) -> Dict[str, Any]:
        """Every negative mTLS control, run once on the Master and shared."""
        host = self.require_worker()
        if self.mtls_negative_facts is None:
            self.mtls_negative_facts = mtls.run_negatives(
                self.podman, host.target_name, host.plan.worker_ip,
            )
        return self.mtls_negative_facts

    def mtls_negative_report(self, case_id: str) -> Dict[str, Any]:
        """The negative controls' report, or a block when they produced none.

        A probe that could not run says nothing about the product, so it blocks
        instead of inventing one failure per case that reads it.
        """
        facts = self.mtls_negatives()
        if facts["returncode"] != 0 or not facts["report"]:
            raise CaseBlocked(
                f"{case_id}: the negative mTLS controls produced no report "
                f"(exit {facts['returncode']}): {facts['tail'] or 'no output'}"
            )
        return facts["report"]

    def mtls_negative_outcome(self, case_id: str, key: str) -> Dict[str, Any]:
        """One negative control's outcome, refused by name when it is missing."""
        report = self.mtls_negative_report(case_id)
        outcome = report.get(key)
        require(
            case_id,
            isinstance(outcome, dict),
            f"the negative controls reported nothing for {key!r}; observed {sorted(report)}",
        )
        return outcome

    # --------------------------------------------------------------- denial
    def denial_facts(self, case_id: str = MANAGEMENT_DENIAL_CASE_ID) -> Dict[str, Any]:
        """The untrusted and trusted management paths, measured once.

        FW-01 and FW-02 read the same observations — the Master's working path,
        the untrusted attempts, and what the Worker recorded about them — so a
        second collection would let the two cases describe different instants.
        A failed probe blocks instead of reporting a refusal, because "the probe
        could not run" and "the Worker said no" are not the same finding.
        """
        host = self.require_worker()
        if self.denial_facts_cache is not None:
            return self.denial_facts_cache

        master_address = host.plan.target_ip
        untrusted_address = host.plan.untrusted_ip
        # Both attempts dial the Worker, not the Master: the trust material the
        # operator set up names the Worker's run address, and the control port
        # the firewall scopes is the Worker's.
        worker_address = host.plan.worker_ip
        require(
            case_id,
            master_address != untrusted_address,
            f"the untrusted role runs at {untrusted_address}, the same address the Master "
            f"uses ({master_address}); a denial from that vantage would prove nothing",
        )

        positive = self.mtls_positive()
        require(
            case_id,
            positive.get("returncode") == 0,
            f"the Master's own mTLS verifier exited {positive.get('returncode')}, so a "
            f"refusal seen from the untrusted role could not be told from a control plane "
            f"that was down: {positive.get('tail') or 'no output'}",
        )
        trusted = denial.run_trusted_ssh(self.podman, host.target_name, worker_address)
        probe = denial.run_untrusted_probe(self.podman, host.untrusted_name, worker_address)
        if not probe.get("management"):
            raise CaseBlocked(
                f"{case_id}: the untrusted probe produced no report (exit "
                f"{probe.get('returncode')}): {probe.get('detail') or 'no output'}"
            )
        observed: List[str] = []
        journal_tail: List[str] = []

        def logged() -> bool:
            # sshd writes the refusal when the connection ends, so the line can
            # trail the probe by a moment; the deadline is what makes that a poll
            # rather than an assumption.
            report = denial.sshd_observation(
                self.podman, host.worker_name, untrusted_address,
            )
            observed[:] = report["matches"]
            journal_tail[:] = report["tail"]
            return bool(observed)

        wait_until(
            logged, denial.SSHD_OBSERVATION_TIMEOUT_SECONDS,
            f"{case_id} Worker sshd observation", interval_seconds=2,
        )
        firewall = denial.worker_firewall(self.podman, host.worker_name)
        require(
            case_id,
            firewall.get("iptables_returncode") == 0,
            f"the Worker's firewall rules could not be read (exit "
            f"{firewall.get('iptables_returncode')}): "
            f"{firewall.get('iptables_error') or firewall.get('detail') or 'no output'}",
        )
        require(
            case_id,
            firewall["node_allow_sources"],
            "the Worker allows no source to reach the control port, so there is no allowed "
            "management path for the trusted half of this pair",
        )

        self.denial_facts_cache = {
            "master_address": master_address,
            "worker_address": worker_address,
            "untrusted_address": untrusted_address,
            "trusted_mtls": positive,
            "trusted_ssh": trusted,
            "untrusted": probe,
            "observed_source": untrusted_address if observed else "",
            "observed_lines": observed,
            "journal_tail": journal_tail,
            "firewall": firewall,
            "worker_name": host.worker_name,
            "untrusted_name": host.untrusted_name,
        }
        return self.denial_facts_cache

    def worker_address_facts(self, case_id: str) -> Dict[str, Any]:
        """What the Worker itself says about the Master address it was given."""
        host = self.require_installed()
        facts = self.worker_control_facts(case_id)
        sources = firewall_master_sources(facts["firewall"])
        master_address = host.plan.target_ip
        require(
            case_id,
            facts["node_service"] == "active",
            f"gowave-node.service on the Worker reports {facts['node_service']!r} instead of active",
        )
        require(
            case_id,
            facts["listeners"],
            f"the Worker listens on no control port; expected :{NODE_PORT}",
        )
        require(
            case_id,
            sources == [master_address],
            f"the Worker's firewall allows {sources or 'nobody'} to reach :{NODE_PORT} "
            f"instead of only the Master's run address {master_address}",
        )
        require(
            case_id,
            master_address in facts["peers"],
            f"no live Master-to-Worker connection arrives from {master_address}; "
            f"observed peers {facts['peers'] or 'none'}",
        )
        require(
            case_id,
            all(peer.startswith("10.") for peer in facts["peers"]),
            f"the Worker saw a control-plane peer outside the run network: {facts['peers']}",
        )
        return {
            "master_address": master_address,
            "firewall_sources": sources,
            "peers": facts["peers"],
            "listeners": facts["listeners"],
            "node_service": facts["node_service"],
        }

    # ------------------------------------------------- outage and restart
    def worker_record(self, case_id: str) -> Dict[str, Any]:
        """The Panel's registry record for the Worker, refused by name when absent."""
        self.require_worker()
        return panel_node(self.cluster_facts(case_id), topology.WORKER_NODE_NAME, case_id)

    def worker_tuple(self) -> Tuple[Dict[str, Any], str]:
        """The one Worker tuple the lifecycle cases drive, in matrix order.

        The fault cases need a real inbound to carry a payload before the fault
        and after it, so the tuple comes from the matrix the product is serving
        rather than from a port the harness picked.
        """
        inbounds = matrix_data.inbounds(self.matrix, vision=self.worker_vision)
        if not inbounds:
            raise CaseBlocked(
                f"{OUTAGE_CASE_ID}: the matrix declares no inbound for the Worker, so no "
                "payload could traverse it"
            )
        return inbounds[0], LIFECYCLE_CLIENT

    def master_tuple(self) -> Tuple[Dict[str, Any], str]:
        """The Master tuple the outage case keeps delivering through.

        It is the control that separates "the Worker is down" from "the cluster is
        down": the same Panel, the same subscription, one node still serving.
        """
        inbounds = matrix_data.inbounds(self.matrix, vision=self.vision)
        if not inbounds:
            raise CaseBlocked(
                f"{OUTAGE_CASE_ID}: the matrix declares no inbound for the Master, so the "
                "degraded half of the outage would have no control"
            )
        return inbounds[0], LIFECYCLE_CLIENT

    def node_transfer(
        self, case_id: str, node: str, inbound: Dict[str, Any], client: str,
        expect_refusal: bool = False,
    ) -> Dict[str, Any]:
        """One transfer through one node's tuple, refusal-tolerant when asked.

        ``expect_refusal`` is what makes a stopped node measurable: the probe
        returns the refusal instead of exiting, so the case can tell the product's
        degraded state from a probe that could not run at all.
        """
        return self.master.transfer_facts(
            case_id, str(inbound["id"]), client, node=node,
            expect_refusal=expect_refusal,
        )

    def wait_for_worker_connection(
        self, case_id: str, expected: bool, timeout_seconds: int,
    ) -> Dict[str, Any]:
        """Wait until the Panel reports the Worker connected (or not) and return its record.

        The Panel learns a connection state from the node's own traffic, so both
        directions lag the unit's state: a stopped node keeps its flag until the
        heartbeat window expires, and a started one is only connected once it
        answers. The deadline is what turns that lag into a poll.
        """
        observed: Dict[str, Any] = {}

        def matches() -> bool:
            record = self.worker_record(case_id)
            observed.clear()
            observed.update(record)
            return record.get("connected") is expected

        ready = wait_until(
            matches, timeout_seconds, f"{case_id} Worker connection",
            interval_seconds=RECOVERY_INTERVAL_SECONDS,
        )
        require(
            case_id,
            ready,
            f"the Panel still reports {topology.WORKER_NODE_NAME!r} as "
            f"{observed.get('connected')!r} after {timeout_seconds}s, expected "
            f"{'connected' if expected else 'offline'}",
        )
        return observed

    def wait_for_worker_peer(
        self, case_id: str, timeout_seconds: int = RESTART_TIMEOUT_SECONDS,
    ) -> Dict[str, Any]:
        """Wait until the Master's own dial to the Worker is live again.

        The Panel's connected flag is not that evidence. A short restart can
        complete inside one heartbeat, so the flag stays set while the Master's
        mTLS connection is still down; only the sockets on the Worker itself say
        when the control plane is back. Run 20261112T230625-a64b2235 measured
        exactly that gap: MN-OUTAGE had 10.89.0.10 among its peers after a 17.4 s
        recovery, while MN-RESTART read the peer set 1.2 s after the restart and
        found none — the node had re-registered, the Master had not re-dialled.
        """
        host = self.require_installed()
        master_address = host.plan.target_ip
        started_at = time.monotonic()
        seen: Dict[str, Any] = {}

        def dialled() -> bool:
            seen.clear()
            seen.update(self.worker_control_facts(case_id))
            return master_address in (seen.get("peers") or [])

        ready = wait_until(
            dialled, timeout_seconds, f"{case_id} Master control connection",
            interval_seconds=RECOVERY_INTERVAL_SECONDS,
        )
        require(
            case_id,
            ready,
            f"the Master's control connection to the Worker did not come back within "
            f"{timeout_seconds}s of the unit coming up again; the Worker observed "
            f"peers {seen.get('peers') or 'none'} from {master_address}",
        )
        facts = self.worker_address_facts(case_id)
        facts["peer_wait_seconds"] = round(time.monotonic() - started_at, 1)
        return facts

    def worker_service(self, action: str, case_id: str) -> Dict[str, Any]:
        """Run the operator's own systemctl action on the Worker's supervising unit.

        The action's exit code travels back with the state it left, because a
        shell that carried on after a failed stop would otherwise look like a
        completed outage. The caller decides what the state means: the outage case
        has to restore the unit even when its body fails, so it cannot assert here.
        """
        host = self.require_worker()
        script = (
            f"systemctl {action} {WORKER_UNIT} </dev/null; rc=$?\n"
            "echo '==returncode'\n"
            'printf \'%s\\n\' "$rc"\n'
            "echo '==active'\n"
            f"systemctl is-active {WORKER_UNIT} || true\n"
            "echo '==mainpid'\n"
            f"systemctl show {WORKER_UNIT} -p MainPID --value || true\n"
        )
        result = self.podman.exec_bash(
            host.worker_name, script, check=False, timeout=WORKER_SERVICE_TIMEOUT_SECONDS,
        )
        sections = aio.inventory_sections(result.stdout or "")
        raw = (sections.get("returncode") or [""])[0]
        returncode = int(raw) if raw.lstrip("-").isdigit() else None
        return {
            "action": action,
            "returncode": returncode,
            "state": (sections.get("active") or [""])[0],
            "main_pid": (sections.get("mainpid") or [""])[0],
            "detail": (result.stderr or "").strip()[-400:] if returncode != 0 else "",
        }

    def worker_main_pid(self, case_id: str) -> str:
        """The supervising unit's main PID, read on the Worker itself.

        A Panel that never noticed the blip would otherwise let a "restart" pass
        without one, so the process identity is observed where the process runs.
        """
        host = self.require_worker()
        result = self.podman.exec_bash(
            host.worker_name,
            f"systemctl show {WORKER_UNIT} -p MainPID --value || true",
            check=False, timeout=60,
        )
        require(
            case_id,
            result.returncode == 0,
            f"reading {WORKER_UNIT}'s main PID on the Worker exited {result.returncode}: "
            f"{(result.stderr or result.stdout or '').strip()[-400:]}",
        )
        return (result.stdout or "").strip()


def case_ssh_host_key(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-SSHKEY: a wrong or rotated Worker host key stops the controller before it acts.

    The controller sends nothing to the Worker except over OpenSSH with
    ``StrictHostKeyChecking=yes`` against the operator's pinned ``known_hosts``,
    so the trust has to hold in both directions: a key that is not the Worker's
    must abort the operation before its remote effect, and a real rotation must
    be adoptable only by re-pinning the new key.

    Both are proven through the product's own remote-finalize operation, whose
    effect — deleting a leftover ACME recovery snapshot — is observable on the
    Worker afterwards. The case plants that snapshot, so a refused connection and
    an executed command leave different evidence, and it re-pins before asserting
    so a failure cannot leave the product path unusable for the rest of the run.
    """
    host = product.require_installed()
    worker_ip = host.plan.worker_ip
    transaction = f"/var/lib/gowave-auto-nginx/recovery/{SSH_ROTATION_TX_ID}"
    sentinel = f"{transaction}/sentinel"
    known_hosts = "/root/.ssh/known_hosts"
    wrong_pin = "/root/.ssh/known_hosts-wrong-key"
    finalized = "Worker ACME recovery snapshot finalized."

    def snapshot_present() -> bool:
        return product.podman.exec(
            host.worker_name, ["test", "-f", sentinel], check=False,
        ).returncode == 0

    def pin(path: str, public_key: str) -> None:
        result = product.podman.exec(
            host.target_name,
            ["bash", "-c", f"umask 077; cat > {shlex.quote(path)}"],
            input_text=f"{worker_ip} {public_key}\n",
            timeout=120,
        )
        require(
            SSH_KEY_CASE_ID,
            result.returncode == 0,
            f"pinning a host key in {path} on the Master exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}",
        )

    prepared = product.podman.exec_bash(host.worker_name, f"""
set -eu
umask 077
install -d -m 0700 {shlex.quote(transaction)}
: > {shlex.quote(sentinel)}
test -f {shlex.quote(sentinel)}
""", check=False, timeout=120)
    require(
        SSH_KEY_CASE_ID,
        prepared.returncode == 0,
        f"planting the Worker's leftover ACME snapshot exited {prepared.returncode}: "
        f"{(prepared.stderr or '').strip()[-500:]}",
    )
    require(
        SSH_KEY_CASE_ID,
        snapshot_present(),
        f"the planted snapshot {sentinel} is not readable on the Worker",
    )

    decoy = product.podman.exec_bash(host.target_name, """
set -eu
umask 077
test -f /root/.ssh/mn-sshkey-decoy || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/mn-sshkey-decoy
cat /root/.ssh/mn-sshkey-decoy.pub
""", check=False, timeout=120)
    decoy_key = (decoy.stdout or "").strip()
    require(
        SSH_KEY_CASE_ID,
        decoy.returncode == 0 and decoy_key.startswith("ssh-ed25519 "),
        f"the Master did not produce an unrelated ed25519 key to pin instead: "
        f"{(decoy.stderr or decoy.stdout or '').strip()[-500:]}",
    )

    pin(wrong_pin, decoy_key)
    wrong = product.remote_finalize(wrong_pin, SSH_ROTATION_TX_ID)
    wrong_output = (wrong.stdout or "") + (wrong.stderr or "")
    wrong_survived = snapshot_present()

    before_key = product.podman.exec(
        host.worker_name, ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"], check=False,
    ).stdout.strip()
    rotation = product.podman.exec_bash(host.worker_name, """
set -eu
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
systemctl restart ssh.service
""", check=False, timeout=180)
    after_key = product.podman.exec(
        host.worker_name, ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"], check=False,
    ).stdout.strip()

    stale = product.remote_finalize(known_hosts, SSH_ROTATION_TX_ID)
    stale_output = (stale.stdout or "") + (stale.stderr or "")
    stale_survived = snapshot_present()

    # Pin the new key before any assertion, so a failed expectation cannot leave
    # the controller unable to reach the Worker it is still managing.
    re_pinned = after_key.startswith("ssh-ed25519 ")
    if re_pinned:
        pin(known_hosts, after_key)
    accepted = product.remote_finalize(known_hosts, SSH_ROTATION_TX_ID)
    accepted_output = (accepted.stdout or "") + (accepted.stderr or "")
    accepted_survived = snapshot_present()

    require(
        SSH_KEY_CASE_ID,
        wrong.returncode != 0,
        f"the controller connected while a different key was pinned for {worker_ip!r}: "
        f"{wrong_output.strip()[-800:]}",
    )
    require(
        SSH_KEY_CASE_ID,
        "Host key verification failed" in wrong_output,
        f"the wrong pin was refused without OpenSSH naming the verification failure: "
        f"{wrong_output.strip()[-800:]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        finalized not in wrong_output and wrong_survived,
        f"the remote script ran although the pinned host key was not the Worker's: "
        f"{wrong_output.strip()[-800:]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        rotation.returncode == 0,
        f"rotating the Worker's host keys exited {rotation.returncode}: "
        f"{(rotation.stderr or '').strip()[-500:]}",
    )
    require(
        SSH_KEY_CASE_ID,
        re_pinned and after_key != before_key,
        f"the Worker's ed25519 host key did not change, so the rotation was not "
        f"exercised: before {before_key.split()[:2]!r}, after {after_key.split()[:2]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        stale.returncode != 0,
        f"the stale pin was accepted after the Worker rotated its host key: "
        f"{stale_output.strip()[-800:]}",
    )
    require(
        SSH_KEY_CASE_ID,
        "Host key verification failed" in stale_output,
        f"the stale pin was refused without OpenSSH naming the verification failure: "
        f"{stale_output.strip()[-800:]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        finalized not in stale_output and stale_survived,
        f"the remote script ran under the stale pin after rotation: "
        f"{stale_output.strip()[-800:]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        accepted.returncode == 0,
        f"the re-pinned rotated key was rejected: "
        f"{(accepted.stderr or accepted.stdout or '').strip()[-800:]}",
    )
    require(
        SSH_KEY_CASE_ID,
        finalized in accepted_output,
        f"the re-pinned key did not reach the remote script: "
        f"{accepted_output.strip()[-800:]!r}",
    )
    require(
        SSH_KEY_CASE_ID,
        not accepted_survived,
        f"the remote script reported success but the planted snapshot {sentinel} is "
        f"still on the Worker",
    )

    def fingerprint(key: str) -> str:
        # The head of an ed25519 blob is the same for every key, so the tail is
        # what tells one host key from another in the evidence.
        fields = key.split()
        return f"{fields[0]} …{fields[1][-12:]}" if len(fields) > 1 else "none"

    return {
        "worker_ip": worker_ip,
        "known_hosts_entry": known_hosts,
        "wrong_key_refused": wrong.returncode != 0,
        "wrong_key_executed_remotely": not wrong_survived,
        "old_key_rejected": stale.returncode != 0,
        "old_key_executed_remotely": not stale_survived,
        "new_key_accepted": accepted.returncode == 0,
        "new_key_executed_remotely": not accepted_survived,
        "worker_host_key_before": fingerprint(before_key),
        "worker_host_key_after": fingerprint(after_key),
    }


def case_ssh_service_down(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-SSH-DOWN: a Worker whose sshd is down is still a node, and comes back.

    Everything the operator does to a Worker travels over OpenSSH, so losing the
    daemon must stop those operations before they act — and it must stop nothing
    else: the node keeps its unit and keeps carrying payload, because the control
    plane and the data plane never used that port. The fault is both units that
    can answer on 22, ``ssh.socket`` and ``ssh.service``: stopping the service
    alone leaves the socket activating a daemon on the next connection.

    The observation is the same one SSHKEY uses: the controller's remote-finalize
    operation deletes a leftover ACME snapshot on the Worker, so a refused
    connection and an executed command leave different evidence. The case restores
    the unit in a ``finally`` and then repeats the very operation that was
    refused, which is what separates "the daemon came back" from "the host is
    still unreachable".
    """
    host = product.require_installed()
    worker_ip = host.plan.worker_ip
    transaction = f"/var/lib/gowave-auto-nginx/recovery/{SSH_DOWN_TX_ID}"
    sentinel = f"{transaction}/sentinel"
    known_hosts = "/root/.ssh/known_hosts"
    finalized = "Worker ACME recovery snapshot finalized."

    def snapshot_present() -> bool:
        return product.podman.exec(
            host.worker_name, ["test", "-f", sentinel], check=False,
        ).returncode == 0

    def ssh_state(action: str) -> Dict[str, Any]:
        # The socket goes first on the way down: while it is active it would
        # start a fresh per-connection daemon, and on the way back up it is the
        # listener a client actually reaches.
        result = product.podman.exec_bash(
            host.worker_name,
            f"systemctl {action} {SSH_SOCKET_UNIT} </dev/null >/dev/null 2>&1 || true\n"
            f"systemctl {action} {SSH_UNIT} </dev/null >/dev/null 2>&1 || true\n"
            f"echo \"service=$(systemctl is-active {SSH_UNIT} 2>/dev/null || true)\"\n"
            f"echo \"socket=$(systemctl is-active {SSH_SOCKET_UNIT} 2>/dev/null || true)\"\n",
            check=False, timeout=120,
        )
        fields: Dict[str, str] = {}
        for line in (result.stdout or "").splitlines():
            key, separator, value = line.strip().partition("=")
            if separator:
                fields[key.strip()] = value.strip()
        return {
            "action": action,
            "service": fields.get("service", ""),
            "socket": fields.get("socket", ""),
            "detail": (result.stderr or "").strip()[-400:],
        }

    prepared = product.podman.exec_bash(host.worker_name, f"""
set -eu
umask 077
install -d -m 0700 {shlex.quote(transaction)}
: > {shlex.quote(sentinel)}
test -f {shlex.quote(sentinel)}
""", check=False, timeout=120)
    require(
        SSH_DOWN_CASE_ID,
        prepared.returncode == 0 and snapshot_present(),
        f"planting the Worker's leftover ACME snapshot exited {prepared.returncode}: "
        f"{(prepared.stderr or '').strip()[-500:]}",
    )

    product.master.subscription_payloads(SSH_DOWN_CASE_ID)
    inbound, client = product.worker_tuple()
    baseline = product.node_transfer(
        SSH_DOWN_CASE_ID, "worker", inbound, client, expect_refusal=True,
    )
    require(
        SSH_DOWN_CASE_ID,
        baseline.get("delivered")
        and baseline.get("status") == 200
        and baseline.get("request_id_match")
        and baseline.get("body_match"),
        f"the Worker never carried a payload before its sshd was stopped, so the "
        f"degraded state would not be attributable to the fault: "
        f"{baseline.get('reason', '')}",
    )
    require(
        SSH_DOWN_CASE_ID,
        baseline.get("source_ip") == host.plan.data_worker_ip,
        f"the baseline payload left from {baseline.get('source_ip')!r} instead of the "
        f"Worker's own data address {host.plan.data_worker_ip}",
    )

    stopped = ssh_state("stop")
    require(
        SSH_DOWN_CASE_ID,
        stopped.get("service") != "active" and stopped.get("socket") != "active",
        f"the Worker still answers for SSH after `systemctl stop {SSH_SOCKET_UNIT} {SSH_UNIT}`: "
        f"{SSH_UNIT}={stopped.get('service')!r} {SSH_SOCKET_UNIT}={stopped.get('socket')!r} "
        f"({stopped.get('detail') or 'no output'})",
    )

    refused: Dict[str, Any] = {}
    during: Dict[str, Any] = {}
    unit_during = ""
    refused_survived = True
    started: Dict[str, Any] = {}
    try:
        refused = product.remote_finalize(known_hosts, SSH_DOWN_TX_ID)
        refused_output = (refused.stdout or "") + (refused.stderr or "")
        refused_survived = snapshot_present()
        unit_during = (product.podman.exec_bash(
            host.worker_name, f"systemctl is-active {WORKER_UNIT} || true",
            check=False, timeout=60,
        ).stdout or "").strip()
        during = product.node_transfer(
            SSH_DOWN_CASE_ID, "worker", inbound, client, expect_refusal=True,
        )

        require(
            SSH_DOWN_CASE_ID,
            refused.returncode != 0,
            f"the controller's remote operation exited 0 while the Worker's "
            f"{SSH_SOCKET_UNIT} and {SSH_UNIT} were stopped: "
            f"{refused_output.strip()[-800:]}",
        )
        require(
            SSH_DOWN_CASE_ID,
            any(marker in refused_output for marker in SSH_CONNECT_FAILURES),
            f"the refused operation did not name a connection failure: "
            f"{refused_output.strip()[-800:]!r}",
        )
        # A host-key failure here would mean sshd answered after all, so the
        # refusal would be about the pin rather than about the daemon.
        require(
            SSH_DOWN_CASE_ID,
            "Host key verification failed" not in refused_output,
            f"the operation was refused by host-key verification, so a daemon was still "
            f"answering on 22: {refused_output.strip()[-800:]!r}",
        )
        require(
            SSH_DOWN_CASE_ID,
            finalized not in refused_output and refused_survived,
            f"the remote script ran although the Worker's sshd was stopped: "
            f"{refused_output.strip()[-800:]!r}",
        )
        require(
            SSH_DOWN_CASE_ID,
            unit_during == "active",
            f"{WORKER_UNIT} is {unit_during!r} on the Worker whose SSH was stopped, "
            "so losing SSH took the node with it",
        )
        require(
            SSH_DOWN_CASE_ID,
            during.get("delivered") is True
            and during.get("status") == 200
            and during.get("request_id_match")
            and during.get("body_match"),
            f"the Worker stopped carrying payload while only its sshd was down "
            f"(status {during.get('status')!r}): {during.get('reason', '')}",
        )
        require(
            SSH_DOWN_CASE_ID,
            during.get("source_ip") == host.plan.data_worker_ip,
            f"the payload during the fault left from {during.get('source_ip')!r} instead of "
            f"the Worker's data address {host.plan.data_worker_ip}",
        )
    finally:
        # The controller needs this daemon back whatever the checks above decided.
        started = ssh_state("start")

    require(
        SSH_DOWN_CASE_ID,
        started.get("service") == "active",
        f"`systemctl start {SSH_SOCKET_UNIT} {SSH_UNIT}` left the Worker's daemon "
        f"{started.get('service')!r} with its socket {started.get('socket')!r}: "
        f"{started.get('detail') or 'no output'}",
    )

    recovered = product.remote_finalize(known_hosts, SSH_DOWN_TX_ID)
    recovered_output = (recovered.stdout or "") + (recovered.stderr or "")
    recovered_survived = snapshot_present()
    require(
        SSH_DOWN_CASE_ID,
        recovered.returncode == 0,
        f"the same operation was still refused after {SSH_UNIT} was started: "
        f"{recovered_output.strip()[-800:]}",
    )
    require(
        SSH_DOWN_CASE_ID,
        finalized in recovered_output and not recovered_survived,
        f"the operation reported success without removing the planted snapshot {sentinel}: "
        f"{recovered_output.strip()[-800:]!r}",
    )

    return {
        "worker_ip": worker_ip,
        "ssh_unit_after_stop": stopped.get("service"),
        "ssh_socket_after_stop": stopped.get("socket"),
        "ssh_unit_after_start": started.get("service"),
        "ssh_socket_after_start": started.get("socket"),
        "refused_returncode": refused.returncode,
        "refusal_names_transport": str(
            any(marker in ((refused.stdout or "") + (refused.stderr or ""))
                for marker in SSH_CONNECT_FAILURES)
        ).lower(),
        "remote_effect_during_fault": str(not refused_survived).lower(),
        "worker_unit_with_sshd_down": unit_during,
        "worker_status_with_sshd_down": during.get("status"),
        "worker_source_ip_with_sshd_down": during.get("source_ip"),
        "recovered_returncode": recovered.returncode,
        "remote_effect_after_restore": str(not recovered_survived).lower(),
    }


def case_worker_registration(product: MultiNodeProduct) -> Dict[str, Any]:
    """WRK-04: the operator's node add registers and deploys the Worker.

    A total node count cannot tell a registered Worker from a second copy of the
    Master, so the case names both nodes and their endpoints, and it reads the
    Worker's own connection state from the Panel rather than inferring it.

    The release API is blocked in the Worker before that command runs, and the
    core is read there twice, so "the Worker serves the pinned core" is a fact
    about the Worker instead of an inference from the Master. A control on a
    disposable host repeats the command with the pin opted out: blocked, it must
    fail and name the host it could not reach.
    """
    host = product.require_installed()
    evidence = product.add_worker()
    observed = product.wait_for_nodes(NODE_ADD_CASE_ID, expected=2)
    facts = product.panel_surface(NODE_ADD_CASE_ID)
    surface = facts.get("surface") or {}
    hosts = surface.get("hosts") or {}
    nodes = surface.get("nodes") or {}
    names = nodes.get("names") or []
    endpoints = nodes.get("endpoints") or []
    connected = nodes.get("connected") or {}
    worker_endpoint = f"{host.plan.worker_ip}:{NODE_PORT}"
    require(
        NODE_ADD_CASE_ID,
        topology.WORKER_NODE_NAME in names,
        f"the Panel reports nodes {names or 'none'}, and none of them is the "
        f"registered Worker {topology.WORKER_NODE_NAME!r}",
    )
    require(
        NODE_ADD_CASE_ID,
        worker_endpoint in endpoints,
        f"the Panel reports endpoints {endpoints or 'none'} instead of registering the "
        f"Worker at {worker_endpoint}",
    )
    require(
        NODE_ADD_CASE_ID,
        connected.get(topology.WORKER_NODE_NAME) is True,
        f"the Panel reports the Worker as {connected.get(topology.WORKER_NODE_NAME)!r} "
        f"rather than connected; observed {connected}",
    )
    require(
        NODE_ADD_CASE_ID,
        nodes.get("inbound_count") == product.expected_inbound_total,
        f"the two nodes expose {nodes.get('inbound_count')!r} active inbounds in total, "
        f"expected {product.expected_inbound_total} for the {product.combination} Vision configuration",
    )
    require(
        NODE_ADD_CASE_ID,
        hosts.get("count", 0) >= 2,
        f"the Panel publishes {hosts.get('count')!r} hosts instead of one per node",
    )
    evidence.update({
        "panel_nodes": observed.get("nodes", {}),
        "panel_node_names": names,
        "panel_node_endpoints": endpoints,
        "panel_node_connected": connected,
        "worker_endpoint": worker_endpoint,
        "panel_hosts": {
            "count": hosts.get("count"),
            "security_layers": hosts.get("security_layers"),
            "fingerprints": hosts.get("fingerprints"),
        },
        "unauthenticated_nodes_status": surface.get("unauthenticated_nodes_status"),
    })
    # The Worker's core is read twice: as the node's own status reports it, and by
    # running the file the node supervises. One reading cannot stand for the other,
    # and the release API was blocked when the installer ran, so both have to name
    # the version the pin supplies. The reads follow the registration, because the
    # status the node reports is only settled once the Panel lists it as connected.
    core_expected = matrix_data.product(product.matrix).get("xray_version", "")
    core_reported = product.worker_core_version(NODE_ADD_CASE_ID)
    core_binary = product.worker_core_binary(NODE_ADD_CASE_ID)
    for label, reported in (("status", core_reported), ("binary", core_binary["version"])):
        require(
            NODE_ADD_CASE_ID,
            output_matches_expected_version(reported, core_expected),
            f"the Worker's {label} reports {reported!r} as the core it runs while this "
            f"deployment configured {core_expected!r}",
        )
    evidence.update({
        "worker_core_version_from_status": core_reported,
        "worker_core_version_from_binary": core_binary["version"],
        "worker_core_version_expected": core_expected,
        "worker_core_binary": core_binary,
    })
    # The positive outcome alone cannot say the blocked API was what made the step
    # necessary; the control runs the same command with the pin opted out.
    evidence["core_hole_control"] = product.worker_core_control(NODE_ADD_CASE_ID)
    return evidence


ENV_CONTRACT_UNDO_SCRIPT = """
import json, sys
sys.path.insert(0, {repo!r})
from modules.recovery import write_journal_atomically
from modules.api_client import rollback_provisioning

journal_path, state_path, credentials, node_name = sys.argv[1:5]

def read(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)

journal = read(journal_path)
# Only this case's own transaction is undone. A journal naming the pair's Worker
# is the record the later cases read, and undoing that one would delete the node
# the suite is about.
if journal.get("state") != "NODE_ADD_COMMITTED" or journal.get("node_name") != node_name:
    print(json.dumps({{
        "refused": True,
        "state": journal.get("state"),
        "node_name": journal.get("node_name"),
    }}, sort_keys=True))
    raise SystemExit(3)

# ``rollback_provisioning`` refuses a committed transaction by design. The label
# is moved to the state that compensation reads, the shipped undo path runs, and
# the case restores the journal's bytes afterwards, so nothing of this rewind
# survives it.
journal["state"] = "NODE_ADD_VERIFYING"
write_journal_atomically(journal_path, journal)
rolled_back = rollback_provisioning(journal_path, state_path, credentials)
print(json.dumps({{
    "refused": False,
    "rolled_back": bool(rolled_back),
    "state_after": read(journal_path).get("state"),
}}, sort_keys=True))
raise SystemExit(0 if rolled_back else 1)
"""


def env_contract_add_script(
    name: str, address: str, worker_domain: str, reality_domain: str,
) -> str:
    """The operator's own ``node add`` with every input taken from the environment.

    No positional argument is passed, so a Panel record carrying this name, address
    and domains is evidence that the seven variables, and not argv defaults,
    carried the values. The Vision name is exported empty on purpose: this node
    publishes no Vision inbound, and asking for the run's Vision name would make
    the second host compete with the Worker for a certificate that name answers for.
    """
    return (
        f"export GOWAVE_NODE_NAME='{name}'\n"
        f"export GOWAVE_NODE_IP='{address}'\n"
        f"export GOWAVE_WORKER_DOMAIN='{worker_domain}'\n"
        f"export GOWAVE_REALITY_DOMAIN='{reality_domain}'\n"
        "export GOWAVE_SSH_USER='root'\n"
        "export GOWAVE_SSH_PORT='22'\n"
        "export GOWAVE_VISION_DOMAIN=''\n"
        f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add\n"
    )


def env_contract_undo_command(node_name: str) -> str:
    arguments = " ".join(
        shlex.quote(value) for value in (
            NODE_ADD_JOURNAL, NODE_ADD_STATE, aio.CREDENTIALS_FILE, node_name,
        )
    )
    script = ENV_CONTRACT_UNDO_SCRIPT.format(repo=topology.REPO_IN_CONTAINER)
    return (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} "
        f"python3 - {arguments} <<'PY'\n{script}\nPY\n"
    )


def case_env_contract(product: MultiNodeProduct) -> Dict[str, Any]:
    """``MN-ENV-CONTRACT``: the environment contract alone registers a Worker.

    ``node add`` takes all seven inputs from ``GOWAVE_*`` variables. Nothing here is
    positional, so a Panel record carrying this case's name, address and domains is
    evidence that the variables reached the registration.

    The registration needs a host the pair does not hold. The Panel keys a node by
    its address, so re-registering the Worker's own address is refused — that
    refusal is ``MN-DUP-ADD``'s subject, and this case was reaching it by accident:
    it asked the Panel for ``worker-env`` at the Worker's address, got ``HTTP 400``,
    and left the failed transaction's journal behind for a dozen later cases to
    read.

    So the case starts a clean Worker of its own, registers it, and takes it back
    out again. The pair's inventory, its ``state.json`` and its recovery journal are
    what the later cases read, and each is asserted to be exactly what it was: the
    undo is the product's own ``rollback_provisioning``, reached by moving the
    journal from the committed label to the one that compensation reads, and the
    opened bytes of both record files are put back afterwards.
    """
    import time

    case_id = ENV_CONTRACT_CASE_ID
    host = product.require_installed()
    master = host.target_name
    env_worker_name = "worker-env"
    address = str(host.plan.second_node_ip)
    worker_domain = SECOND_WORKER_DOMAIN
    reality_domain = SECOND_WORKER_REALITY_DOMAIN
    container = host.context.resource_name("worker-env")

    surface_before = product.panel_surface(case_id).get("surface") or {}
    inventory_before = panel_inventory(surface_before)
    record_before = aio.probe_json(
        case_id, "the Master's registration record before the case",
        product.podman.exec_bash(master, duplicate_add_state_command(), check=False, timeout=120),
    )
    journal_before = product.podman.exec(
        master, ["cat", NODE_ADD_JOURNAL], check=False,
    ).stdout
    state_before = product.podman.exec(master, ["cat", NODE_ADD_STATE], check=False).stdout
    require(
        case_id,
        bool(journal_before) and bool(state_before),
        "the pair has no registration record to put back: "
        f"{NODE_ADD_JOURNAL} and {NODE_ADD_STATE} must both exist",
    )
    zone_before = json.loads(host.dns_zone_file().read_text(encoding="utf-8"))
    # The trust the harness pins for the second address is the case's own, and a
    # known_hosts entry for a container that no longer exists would be a key the
    # next case's pin of that address contradicts.
    known_hosts_path = "/root/.ssh/known_hosts"
    known_hosts_before = product.podman.exec(
        master, ["cat", known_hosts_path], check=False,
    ).stdout

    def stop_host() -> None:
        product.podman.stop(container)
        product.podman.remove(container)

    def restore_record() -> Dict[str, Any]:
        """Put the pair's record files back and report the digests that follow."""
        for path, content in (
            (NODE_ADD_JOURNAL, journal_before), (NODE_ADD_STATE, state_before),
            (known_hosts_path, known_hosts_before),
        ):
            product.podman.exec(
                master,
                ["bash", "-c", f"umask 077; cat > {shlex.quote(path)}"],
                input_text=content,
                timeout=120,
            )
        return aio.probe_json(
            case_id, "the Master's registration record after the case",
            product.podman.exec_bash(master, duplicate_add_state_command(), check=False, timeout=120),
        )

    evidence = {
        "env_worker_name": env_worker_name,
        "env_worker_address": address,
        "worker_endpoint": f"{address}:{NODE_PORT}",
        "node_add_command": "gowave-auto.sh node add (via environment variables)",
        "environment_contract_used": True,
        "panel_inventory_before": inventory_before,
    }

    try:
        evidence["second_worker"] = host.start_secondary_worker(
            container, address, (worker_domain, reality_domain),
        )
        evidence["second_worker"]["trust"] = host.pin_secondary_trust(container, address)

        zone = copy.deepcopy(zone_before)
        records = zone.setdefault("records", {})
        records[worker_domain] = {"A": [address]}
        records[reality_domain] = {"A": [address]}
        records.pop(SECOND_WORKER_VISION_DOMAIN, None)
        host.write_dns_zone(zone)
        resolution = aio.probe_json(
            case_id, "the Master's answer for the second node's names",
            product.podman.exec_bash(master, name_resolution_command(), check=False, timeout=120),
        )
        evidence["second_worker"]["resolved"] = resolution
        require(
            case_id,
            address in (resolution.get(worker_domain) or []),
            f"the second Worker's name {worker_domain} does not answer with {address}: "
            f"{resolution.get(worker_domain)!r}",
        )

        script = env_contract_add_script(
            env_worker_name, address, worker_domain, reality_domain,
        )
        started = time.monotonic()
        proc = product.podman.exec_bash(
            master, script, check=False, timeout=NODE_ADD_TIMEOUT_SECONDS,
        )
        outcome = topology.InstallOutcome(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration=time.monotonic() - started,
            command="gowave-auto.sh node add (via environment variables)",
        )
        product.context.evidence_text("mn-node-add-env-contract.stdout.log", outcome.stdout)
        product.context.evidence_text("mn-node-add-env-contract.stderr.log", outcome.stderr)
        evidence["node_add_returncode"] = outcome.returncode
        evidence["node_add_duration_seconds"] = (
            round(outcome.duration, 1) if outcome.duration else 0
        )
        require(
            case_id,
            outcome.ok,
            f"node add with environment contract failed with exit {outcome.returncode}:\n"
            f"{outcome.tail(6000)}",
        )

        observed = product.wait_for_nodes(case_id, expected=3)
        surface = product.panel_surface(case_id).get("surface") or {}
        nodes = surface.get("nodes") or {}
        hosts = surface.get("hosts") or {}
        names = nodes.get("names") or []
        endpoints = nodes.get("endpoints") or []
        connected = nodes.get("connected") or {}
        evidence["panel_nodes"] = observed.get("nodes", {})
        evidence["panel_node_names"] = names
        evidence["panel_node_endpoints"] = endpoints
        evidence["panel_node_connected"] = connected
        evidence["panel_hosts"] = {
            "count": hosts.get("count"),
            "security_layers": hosts.get("security_layers"),
            "fingerprints": hosts.get("fingerprints"),
        }
        evidence["unauthenticated_nodes_status"] = surface.get("unauthenticated_nodes_status")
        require(
            case_id,
            env_worker_name in names,
            f"the Panel reports nodes {names or 'none'}, and none of them is the "
            f"environment contract Worker {env_worker_name!r}",
        )
        require(
            case_id,
            evidence["worker_endpoint"] in endpoints,
            f"the Panel reports endpoints {endpoints or 'none'} instead of registering the "
            f"Worker at {evidence['worker_endpoint']}",
        )
        require(
            case_id,
            connected.get(env_worker_name) is True,
            f"the Panel reports the Worker as {connected.get(env_worker_name)!r} "
            f"rather than connected; observed {connected}",
        )
        require(
            case_id,
            hosts.get("count", 0) >= 3,
            f"the Panel publishes {hosts.get('count')!r} hosts instead of one per node",
        )
    except BaseException as primary:
        # A case that fails before its cleanup leaves a third node in a pair the
        # remaining cases read, so the undo runs on the failure path too, and its
        # own failure is reported beside the original one.
        try:
            stop_host()
            product.podman.exec_bash(
                master, env_contract_undo_command(env_worker_name),
                check=False, timeout=NODE_ADD_TIMEOUT_SECONDS,
            )
            host.write_dns_zone(zone_before)
            restore_record()
        except Exception as secondary:
            raise AssertionError(
                f"{primary} — and the cleanup after it failed as well: {secondary}"
            ) from primary
        raise

    stop_host()
    undo_proc = product.podman.exec_bash(
        master, env_contract_undo_command(env_worker_name),
        check=False, timeout=NODE_ADD_TIMEOUT_SECONDS,
    )
    try:
        undo = json.loads(undo_proc.stdout or "")
    except json.JSONDecodeError:
        undo = {"output": (undo_proc.stdout or undo_proc.stderr or "").strip()[-1500:]}
    require(
        case_id,
        undo.get("refused") is False and undo.get("rolled_back") is True,
        f"the product's compensation did not undo the registration (exit "
        f"{undo_proc.returncode}): {undo}",
    )
    host.write_dns_zone(zone_before)
    record_after = restore_record()
    require(
        case_id,
        record_after.get("state_digest") == record_before.get("state_digest"),
        f"the pair's state.json is not the file this case started with: {record_after}",
    )
    require(
        case_id,
        record_after.get("journal_digest") == record_before.get("journal_digest"),
        f"the pair's recovery journal is not the one this case started with: {record_after}",
    )
    require(
        case_id,
        record_after.get("journal_state") == record_before.get("journal_state")
        and record_after.get("journal_node_name") == record_before.get("journal_node_name"),
        f"the restored journal reads {record_after.get('journal_state')!r} for "
        f"{record_after.get('journal_node_name')!r} instead of "
        f"{record_before.get('journal_state')!r} for "
        f"{record_before.get('journal_node_name')!r}",
    )
    known_hosts_after = product.podman.exec(
        master, ["cat", known_hosts_path], check=False,
    ).stdout
    require(
        case_id,
        known_hosts_after == known_hosts_before,
        "the Master's known_hosts still carries the second address: "
        f"it was {known_hosts_before.strip().splitlines()[-3:]} and is now "
        f"{known_hosts_after.strip().splitlines()[-3:]}",
    )
    inventory_after = panel_inventory(product.panel_surface(case_id).get("surface") or {})
    require(
        case_id,
        inventory_after == inventory_before,
        f"the Panel's inventory is not what it was before the case: it was "
        f"{inventory_before} and is now {inventory_after}",
    )
    restored = product.wait_for_nodes(case_id, expected=2)
    evidence["cleanup"] = {
        "container_removed": container not in {
            str(item.get("name") or "") for item in product.podman.run_containers()
        },
        "undo": undo,
        "state_digest_restored": record_after.get("state_digest")
        == record_before.get("state_digest"),
        "journal_digest_restored": record_after.get("journal_digest")
        == record_before.get("journal_digest"),
        "known_hosts_restored": known_hosts_after == known_hosts_before,
        "inventory_restored": True,
        "nodes_after": restored.get("nodes", {}),
    }
    evidence["panel_inventory_after"] = inventory_after
    return evidence


def partial_success_script(success_name: str, failed_name: str, success_address: str) -> str:
    """The wizard's own onboarding loop, given one Worker that fails and one that does not.

    ``wizard_onboard_nodes`` is the subject: it is the code that decides whether a
    single failed Worker is fatal, prints the per-node summary and offers the
    retry. Only the SSH hop is replaced — the stub answers the same ``PHASE:``
    marker, the same identity marker and the same catalog message the real
    onboarding emits, so the phase, the diagnostic and the identity the summary
    prints are read from the shape the shipped code produces rather than from a
    structure invented here.

    The successful stub names the Worker the deployment really registered, at the
    address the Panel holds it at, so the shipped readback runs against the live
    Panel and the summary carries the Panel's own uuid rather than a value this
    case wrote.
    """
    return "\n".join([
        "set -Eeuo pipefail",
        f"source {topology.REPO_IN_CONTAINER}/gowave-auto.sh",
        "trap - ERR",
        "set +e",
        "GOWAVE_STATE_DIR=$(mktemp -d)",
        "export GOWAVE_STATE_DIR",
        f"GOWAVE_PLAN_NODE_NAMES=('{success_name}' '{failed_name}')",
        "GOWAVE_PLAN_NODE_CAMOUFLAGE=('cam-success.example' 'cam-failure.example')",
        "GOWAVE_PLAN_NODE_VISION=('' '')",
        "ssh_bootstrap_onboard_one() {",
        "  case \"$1\" in",
        f"    {success_name}) printf '==> Onboarding %s\\n' \"$1\";",
        f"      printf 'NODE-IDENTITY:%s\\t{success_address}\\t{NODE_PORT}\\n' \"$1\" >&2;",
        "      return 0 ;;",
        f"    {failed_name}) printf 'PHASE:scan\\n' >&2;",
        "      printf 'Could not read the SSH host key of %s.\\n' \"$1\" >&2;",
        "      return 1 ;;",
        "  esac",
        "  return 1",
        "}",
        # A single failed node makes the skip option choice 2.
        "wizard_onboard_nodes <<< '2'",
        "rc=$?",
        "printf 'GOWAVE_ONBOARD_EXIT=%d\\n' \"$rc\"",
        "exit \"$rc\"",
    ])


def case_partial_success(product: MultiNodeProduct) -> Dict[str, Any]:
    """``MN-PARTIAL-SUCCESS``: one Worker fails, its sibling still counts, and the code says so.

    What the deployment already proved — a real Panel, a real Worker registered
    and connected — is read back from the Panel. This case adds the branch that
    the install path only reaches when a Worker is broken: the failed node has to
    be named with its phase and diagnostic, the successful one has to stay a
    success, the retry has to be offered for the failed node alone, and the
    command has to exit with the partial-success code instead of reporting a
    clean install or a total failure.
    """
    facts = product.panel_surface(PARTIAL_SUCCESS_CASE_ID)
    nodes = (facts.get("surface") or {}).get("nodes") or {}
    connected = nodes.get("connected") or {}
    require(
        PARTIAL_SUCCESS_CASE_ID,
        topology.WORKER_NODE_NAME in (nodes.get("names") or []),
        f"the deployed Worker {topology.WORKER_NODE_NAME!r} is absent before the partial run, "
        f"so a surviving sibling cannot be observed: {nodes.get('names')!r}",
    )
    # The Panel's own uuid for that Worker, read here and not written by the
    # script: what the summary prints has to be this value or the screen is
    # quoting the case rather than the Panel.
    panel_uuid = (nodes.get("uuids") or {}).get(topology.WORKER_NODE_NAME) or ""
    require(
        PARTIAL_SUCCESS_CASE_ID,
        bool(panel_uuid),
        f"the Panel reports no uuid for {topology.WORKER_NODE_NAME!r}, so the verified "
        f"line cannot be told apart from a value the case wrote: {nodes.get('uuids')!r}",
    )

    failed_name = "worker-2"
    host = product.require_installed()
    script = partial_success_script(
        topology.WORKER_NODE_NAME, failed_name, str(host.plan.worker_ip),
    )
    started = time.monotonic()
    proc = product.podman.exec_bash(
        host.target_name, script, check=False,
        timeout=WIZARD_OFFLINE_TIMEOUT_SECONDS,
    )
    outcome = topology.InstallOutcome(
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
        duration=time.monotonic() - started,
        command=script,
    )
    output = f"{outcome.stdout}\n{outcome.stderr}"

    require(
        PARTIAL_SUCCESS_CASE_ID,
        outcome.returncode == 2,
        f"one failed Worker and one successful sibling must exit 2, the partial-success code "
        f"distinct from a clean install (0) and from a failed Panel deployment (1); the "
        f"command exited {outcome.returncode}:\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        f"{topology.WORKER_NODE_NAME}: registered and verified in the Panel (uuid " in output,
        f"the per-node summary lost the successful sibling, or claimed it without the "
        f"Panel's own uuid:\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        f"{topology.WORKER_NODE_NAME}: registered and verified in the Panel "
        f"(uuid {panel_uuid})" in output,
        f"the summary claims a registration with a uuid the Panel did not answer for "
        f"{topology.WORKER_NODE_NAME!r} (Panel uuid {panel_uuid!r}):\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        "Registered and verified in the Panel: 1 of 2." in output,
        f"the summary did not count one verified node of two:\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        f"{failed_name}: failed" in output,
        f"the per-node summary lost the failed Worker:\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        "phase: scan" in output,
        f"the failed Worker is recorded without the phase that failed:\n{output[-4000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        f"reason: Could not read the SSH host key of {failed_name}." in output,
        f"the failed Worker is recorded without its diagnostic:\n{output[-4000:]}",
    )

    offer_marker = "Some nodes failed. Select a node to retry, or skip:"
    require(
        PARTIAL_SUCCESS_CASE_ID,
        offer_marker in output,
        f"no selective retry was offered after a partial success:\n{output[-4000:]}",
    )
    offer = output.split(offer_marker, 1)[1]
    require(
        PARTIAL_SUCCESS_CASE_ID,
        failed_name in offer,
        f"the retry offer does not name the failed Worker:\n{offer[-2000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        topology.WORKER_NODE_NAME not in offer,
        f"the retry offer names the Worker that succeeded:\n{offer[-2000:]}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        "Retry skipped." in offer,
        f"the skip choice produced no operator-visible confirmation:\n{offer[-2000:]}",
    )

    after = product.panel_surface(PARTIAL_SUCCESS_CASE_ID)
    nodes_after = (after.get("surface") or {}).get("nodes") or {}
    connected_after = nodes_after.get("connected") or {}
    require(
        PARTIAL_SUCCESS_CASE_ID,
        nodes_after.get("names") == nodes.get("names"),
        f"the partial failure changed the Panel's node list: "
        f"{nodes.get('names')!r} -> {nodes_after.get('names')!r}",
    )
    require(
        PARTIAL_SUCCESS_CASE_ID,
        connected_after.get(topology.WORKER_NODE_NAME) is True,
        f"the successful Worker stopped being connected after its sibling failed; "
        f"observed {connected_after}",
    )

    return {
        "partial_success_exit_code": outcome.returncode,
        "successful_sibling": topology.WORKER_NODE_NAME,
        "failed_node": failed_name,
        "failed_phase": "scan",
        "selective_retry_named_only_the_failed_node": True,
        "panel_node_names": nodes_after.get("names"),
        "successful_sibling_connected_before": connected.get(topology.WORKER_NODE_NAME),
        "successful_sibling_connected_after": connected_after.get(topology.WORKER_NODE_NAME),
        "output_tail": outcome.tail(4000),
    }


# The plan card this case enters. The names are valid DNS names and nothing
# else: the plan is never applied, so no certificate, record or Panel entry is
# created for them, and the wizard's pre-flight resolver is stubbed to answer
# them without a public zone.
WIZARD_FLOW_PANEL_NAME = "panel.invalid"
WIZARD_FLOW_CAMOUFLAGE_NAME = "cdn.invalid"
WIZARD_FLOW_NODE_NAMES: Tuple[str, str] = ("worker-1.invalid", "worker-2.invalid")
WIZARD_FLOW_NODE_COVERS: Tuple[str, str] = ("cdn1.invalid", "cdn2.invalid")
WIZARD_FLOW_EMAIL = "admin@example.invalid"
WIZARD_FLOW_CERTIFICATES = "6"


def wizard_flow_script(worker_name: str, worker_address: str, worker_port: int = NODE_PORT) -> str:
    """The composed wizard: one plan card, a mixed batch, one retry, the menu.

    Three screens of the shipped code are the subject. ``wizard_collect_plan``
    reads the card, and the only answers that need care are node 2's: its own
    primary domain entered again as its cover domain, then node 1's cover
    domain, then the correction — the two refusals have to land on that field
    alone. ``wizard_onboard_nodes`` is given a batch where the Worker the Panel
    already holds registers and the second one fails, then offered the retry
    that may only name the failed node. ``cmd_interactive`` is the screen the
    operator is returned to when the batch ends.

    Only the SSH hop and the plan's resolver are replaced. The successful stub
    emits the identity marker the real onboarding emits, naming the Worker the
    deployment really registered at the address the Panel holds it at, so the
    readback that prints the uuid is the shipped one against the live Panel.
    The retry gate reads a host that a plan name addresses: the journal this run
    points away from is absent, so the stubbed scan is the record that answers.
    """
    node1, node2 = WIZARD_FLOW_NODE_NAMES
    cover1, cover2 = WIZARD_FLOW_NODE_COVERS
    answers = [
        "en",
        "3",
        WIZARD_FLOW_PANEL_NAME,
        WIZARD_FLOW_CAMOUFLAGE_NAME,
        "n",
        WIZARD_FLOW_EMAIL,
        "2",
        node1,
        cover1,
        "n",
        node2,
        node2,
        cover1,
        cover2,
        "n",
        "n",
    ]
    return "\n".join([
        "set -Eeuo pipefail",
        f"source {topology.REPO_IN_CONTAINER}/gowave-auto.sh",
        "trap - ERR",
        "set +e",
        "work=$(mktemp -d)",
        'GOWAVE_STATE_DIR="$work/state"',
        'mkdir -p "$GOWAVE_STATE_DIR"',
        "export GOWAVE_STATE_DIR",
        # The retry gate reads the journal this host wrote for a node it once
        # provisioned; this plan names hosts that never were, so the absent file
        # is stated rather than inherited from the deployment.
        'GOWAVE_JOURNAL_FILE="$work/journal-absent.json"',
        "export GOWAVE_JOURNAL_FILE",
        # The language is asked, not inherited from the container it runs in.
        "unset GOWAVE_WIZARD_LANG",
        # Nothing here is applied, so none of the planned names has a record to
        # answer: the pre-flight resolves through a stub instead of public DNS.
        'printf "%s\\n" "#!/usr/bin/env bash" "exit 0" > "$work/resolver"',
        'chmod +x "$work/resolver"',
        'GOWAVE_WIZARD_RESOLVER="$work/resolver"',
        "export GOWAVE_WIZARD_RESOLVER",
        'calls="$work/calls"',
        ': > "$calls"',
        "",
        "printf 'PLAN-BEGIN\\n'",
        "wizard_collect_plan <<'PLAN'",
        *answers,
        "PLAN",
        "plan_rc=$?",
        "printf '\\nPLAN-END rc=%d\\n' \"$plan_rc\"",
        "printf 'PLAN-VARIANT\\t%s\\n' \"${GOWAVE_PLAN_VARIANT:-}\"",
        "printf 'PLAN-PANEL\\t%s\\t%s\\t%s\\n' \"${GOWAVE_PLAN_PANEL_NAME:-}\" "
        "\"${GOWAVE_PLAN_CAMOUFLAGE_NAME:-}\" \"${GOWAVE_PLAN_EMAIL:-}\"",
        "printf 'PLAN-COUNT\\t%s\\n' \"${GOWAVE_PLAN_NODE_COUNT:-}\"",
        "printf 'PLAN-NODES\\t%s\\n' \"${GOWAVE_PLAN_NODE_NAMES[*]-}\"",
        "printf 'PLAN-COVERS\\t%s\\n' \"${GOWAVE_PLAN_NODE_CAMOUFLAGE[*]-}\"",
        "",
        # The diagnostics ask a failed node's host key over SSH; the answer is
        # the shape the real scan produces, computed by the shipped fingerprint
        # helper from a key this run generates.
        'ssh_key="$work/hostkey"',
        "ssh-keygen -q -t ed25519 -N '' -f \"$ssh_key\" >/dev/null",
        'host_key_line=$(cat "$ssh_key.pub")',
        'ssh_bootstrap_scan() { printf \'%s\\n\' "$host_key_line"; }',
        "ssh_bootstrap_onboard_one() {",
        "  case \"$1\" in",
        f"    {node1})",
        "      printf 'PHASE:scan\\n' >&2",
        "      printf 'PHASE:add_node\\n' >&2",
        f"      printf 'NODE-IDENTITY:%s\\t{worker_address}\\t{worker_port}\\n'"
        f" '{worker_name}' >&2",
        "      printf '%s\\t%s\\t%s\\n' \"$1\" 'scan add_node' 'ok' >> \"$calls\"",
        "      return 0 ;;",
        f"    {node2})",
        '      attempts=$(grep -c "^$1" "$calls" 2>/dev/null)',
        "      attempts=${attempts:-0}",
        "      if (( attempts == 0 )); then",
        "        printf 'PHASE:scan\\n' >&2",
        "        printf 'Could not read the SSH host key of %s.\\n' \"$1\" >&2",
        "        printf '%s\\t%s\\t%s\\n' \"$1\" 'scan' 'failed' >> \"$calls\"",
        "        return 1",
        "      fi",
        "      printf 'PHASE:authorise\\n' >&2",
        "      printf 'Permission denied (publickey) on %s.\\n' \"$1\" >&2",
        "      printf '%s\\t%s\\t%s\\n' \"$1\" 'authorise' 'failed' >> \"$calls\"",
        "      return 1 ;;",
        "  esac",
        "  return 1",
        "}",
        "",
        "printf 'ONBOARD-BEGIN\\n'",
        f"wizard_onboard_nodes 'https://{WIZARD_FLOW_PANEL_NAME}' 127.0.0.1 yes <<'RETRY'",
        # The failed node is the only entry the offer holds, so its number is
        # one; after the retry fails again the list still holds it, and the
        # second choice is the skip that ends the batch.
        "1",
        "y",
        "2",
        "RETRY",
        "onboard_rc=$?",
        "printf '\\nONBOARD-END rc=%d\\n' \"$onboard_rc\"",
        "printf 'CALLS-BEGIN\\n'",
        'cat "$calls"',
        "printf 'CALLS-END\\n'",
        "",
        # The screen the operator is returned to once the batch is done.
        "printf 'MENU-BEGIN\\n'",
        "(",
        "  cmd_interactive <<'MENU'",
        "0",
        "MENU",
        ")",
        "menu_rc=$?",
        "printf '\\nMENU-END rc=%d\\n' \"$menu_rc\"",
        "exit \"$onboard_rc\"",
    ])


def case_wizard_flow(product: MultiNodeProduct) -> Dict[str, Any]:
    """``MN-WIZARD-FLOW``: the composed wizard corrects one field and retries one node.

    The plan step is where a refused answer costs the operator every earlier
    answer if it is handled at the end of the card; the batch step is where a
    failed node costs the successful sibling its place in the summary if the
    failure is treated as fatal; the retry is where the list has to be the
    failure record rather than the plan. Each of those is read from the
    screen the shipped code prints, and the registration line is compared with
    the uuid the Panel's own node list answers.
    """
    facts = product.panel_surface(WIZARD_FLOW_CASE_ID)
    nodes = (facts.get("surface") or {}).get("nodes") or {}
    node1, node2 = WIZARD_FLOW_NODE_NAMES
    require(
        WIZARD_FLOW_CASE_ID,
        topology.WORKER_NODE_NAME in (nodes.get("names") or []),
        f"the deployed Worker {topology.WORKER_NODE_NAME!r} is absent before the flow, so the "
        f"plan's first node has nothing to register: {nodes.get('names')!r}",
    )
    # Read here and not written by the script: what the summary prints has to be
    # this value or the screen is quoting the case rather than the Panel.
    panel_uuid = (nodes.get("uuids") or {}).get(topology.WORKER_NODE_NAME) or ""
    require(
        WIZARD_FLOW_CASE_ID,
        bool(panel_uuid),
        f"the Panel reports no uuid for {topology.WORKER_NODE_NAME!r}, so the verified line "
        f"cannot be told apart from a value the case wrote: {nodes.get('uuids')!r}",
    )

    host = product.require_installed()
    script = wizard_flow_script(
        topology.WORKER_NODE_NAME, str(host.plan.worker_ip), NODE_PORT,
    )
    started = time.monotonic()
    proc = product.podman.exec_bash(
        host.target_name, script, check=False,
        timeout=WIZARD_OFFLINE_TIMEOUT_SECONDS,
    )
    outcome = topology.InstallOutcome(
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
        duration=time.monotonic() - started,
        command=script,
    )
    stdout = outcome.stdout
    stderr = outcome.stderr
    output = f"{stdout}\n{stderr}"

    require(
        WIZARD_FLOW_CASE_ID,
        "Traceback" not in output,
        f"the composed wizard ended in a traceback:\n{output[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        "PLAN-END rc=0" in stdout,
        f"the plan card did not complete; a refused field has to be re-asked rather than "
        f"ending the card:\n{output[-4000:]}",
    )

    # The two refusals land on node 2's cover domain alone, and each names what
    # it collided with: the answer just given on this card, then node 1's role.
    same_card = (
        f"{node2} is already used by an answer you already gave in this card in this plan."
    )
    role_named = f"{WIZARD_FLOW_NODE_COVERS[0]} is already used by node 1 camouflage domain in this plan."
    require(
        WIZARD_FLOW_CASE_ID,
        same_card in stderr,
        f"repeating node 2's own primary domain as its cover domain was not refused on the "
        f"card:\n{stderr[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        role_named in stderr,
        f"reusing node 1's cover domain for node 2 did not name the role it belongs to:\n"
        f"{stderr[-4000:]}",
    )
    vision_prompt = f"Enable VLESS + XTLS Vision for {node2}?"
    for prompt, expected in (
        ("Select deployment scheme", 1),
        ("Node 2 primary domain", 1),
        ("Node 2 camouflage domain", 3),
        (vision_prompt, 1),
        ("Panel domain (", 1),
    ):
        require(
            WIZARD_FLOW_CASE_ID,
            stderr.count(prompt) == expected,
            f"the plan asked {prompt!r} {stderr.count(prompt)} time(s) instead of {expected}: "
            f"a refusal has to repeat that one field and keep every earlier answer:\n"
            f"{stderr[-4000:]}",
        )
    require(
        WIZARD_FLOW_CASE_ID,
        stderr.index(same_card) < stderr.index(role_named) < stderr.index(vision_prompt),
        f"the refusals were not asked where the field is: the correction has to happen before "
        f"node 2's Vision question:\n{stderr[-4000:]}",
    )

    plan_expectations = {
        "PLAN-VARIANT": "multi-node",
        "PLAN-PANEL": "\t".join([
            WIZARD_FLOW_PANEL_NAME, WIZARD_FLOW_CAMOUFLAGE_NAME, WIZARD_FLOW_EMAIL,
        ]),
        "PLAN-COUNT": "2",
        "PLAN-NODES": " ".join(WIZARD_FLOW_NODE_NAMES),
        "PLAN-COVERS": " ".join(WIZARD_FLOW_NODE_COVERS),
    }
    for key, value in plan_expectations.items():
        require(
            WIZARD_FLOW_CASE_ID,
            f"{key}\t{value}" in stdout,
            f"the plan did not hold {key} = {value!r}:\n{stdout[-4000:]}",
        )
    require(
        WIZARD_FLOW_CASE_ID,
        "name in the Panel and subscriptions" not in stderr,
        f"the plan asked for a node name; the name belongs to onboarding and must come after the "
        f"country:\n{stderr[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        f"Certificates this plan spends: {WIZARD_FLOW_CERTIFICATES}" in stdout,
        f"the reviewed plan was not costed at the corrected answers:\n{stdout[-4000:]}",
    )
    # A Worker's first name is its transport and static cover, and the reviewed
    # plan has to keep saying so: a row labelled `panel=` would tell the operator
    # a second Panel runs on that host.
    for ordinal in (1, 2):
        row = next(
            (line for line in stdout.splitlines() if line.startswith(f"  node {ordinal}: ")),
            "",
        )
        require(
            WIZARD_FLOW_CASE_ID,
            "transport=" in row and "panel=" not in row and "XTLS=" in row,
            f"the reviewed plan did not describe node {ordinal} as a transport without a Panel: "
            f"{row!r}",
        )

    require(
        WIZARD_FLOW_CASE_ID,
        "ONBOARD-END rc=2" in stdout,
        f"one failed Worker and one successful sibling must end the batch at the "
        f"partial-success code 2:\n{output[-4000:]}",
    )

    calls = stdout.split("CALLS-BEGIN\n", 1)[-1].split("\nCALLS-END", 1)[0].strip()
    require(
        WIZARD_FLOW_CASE_ID,
        calls.splitlines() == [
            f"{node1}\tscan add_node\tok",
            f"{node2}\tscan\tfailed",
            f"{node2}\tauthorise\tfailed",
        ],
        f"the batch did not onboard the first node once and then re-enter only the failed one; "
        f"the calls it made were:\n{calls}",
    )

    # The same panel uuid twice: the retry reprints the summary, and the sibling's
    # row has to survive it untouched.
    verified_line = f"{node1}: registered and verified in the Panel (uuid {panel_uuid})"
    require(
        WIZARD_FLOW_CASE_ID,
        stdout.count(verified_line) == 2,
        f"the successful sibling is not registered and verified with the Panel's own uuid in "
        f"both summaries (Panel uuid {panel_uuid!r}):\n{stdout[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        stdout.count("Registered and verified in the Panel: 1 of 2.") == 2,
        f"the per-node count was not 1 of 2 in both summaries:\n{stdout[-4000:]}",
    )
    for phase, reason in (
        ("scan", f"Could not read the SSH host key of {node2}."),
        ("authorise", f"Permission denied (publickey) on {node2}."),
    ):
        require(
            WIZARD_FLOW_CASE_ID,
            f"{node2}: failed (phase: {phase}, reason: {reason})" in stdout,
            f"the failed Worker is recorded without the stage and reason it stopped at "
            f"({phase}):\n{stdout[-4000:]}",
        )
    offer = "Some nodes failed. Select a node to retry, or skip:"
    require(
        WIZARD_FLOW_CASE_ID,
        stdout.count(offer) == 2,
        f"the retry menu was printed {stdout.count(offer)} time(s) instead of twice — once for "
        f"the offer and once after the failed retry:\n{stdout[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        f"  1) {node2}" in stdout and f"  1) {node1}" not in stdout,
        f"the retry offer named a node other than the failed one:\n{stdout[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        f"Retrying {node2}..." in stdout and "Retry skipped." in stdout,
        f"the retry was never started for the failed node, or the skip that ends the batch was "
        f"not reported:\n{stdout[-4000:]}",
    )

    require(
        WIZARD_FLOW_CASE_ID,
        "MENU-END rc=0" in stdout,
        f"the operator was not returned to a menu that reads its choice and exits:\n"
        f"{stdout[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        stdout.index("MENU-BEGIN") < stdout.index("GoWave Auto NGINX Manager")
        < stdout.index("MENU-END"),
        f"the menu was not drawn between the markers that bracket it:\n{stdout[-4000:]}",
    )
    require(
        WIZARD_FLOW_CASE_ID,
        "0) Exit" in stdout,
        f"the screen the batch returned to carries no exit choice:\n{stdout[-4000:]}",
    )

    after = product.panel_surface(WIZARD_FLOW_CASE_ID)
    nodes_after = (after.get("surface") or {}).get("nodes") or {}
    require(
        WIZARD_FLOW_CASE_ID,
        nodes_after.get("names") == nodes.get("names"),
        f"the flow applied the plan it only entered and exited: the Panel's node list is "
        f"{nodes.get('names')!r} -> {nodes_after.get('names')!r}",
    )

    return {
        "plan_variant": "multi-node",
        "plan_nodes": list(WIZARD_FLOW_NODE_NAMES),
        "plan_cover_domains": list(WIZARD_FLOW_NODE_COVERS),
        "plan_certificate_count": int(WIZARD_FLOW_CERTIFICATES),
        "duplicate_answers_refused": [node2, WIZARD_FLOW_NODE_COVERS[0]],
        "cover_prompt_asked": 3,
        "onboarding_exit_code": 2,
        "onboarding_calls": calls.splitlines(),
        "registered_worker": topology.WORKER_NODE_NAME,
        "registered_uuid": panel_uuid,
        "failed_worker": node2,
        "retry_attempted_only_for": node2,
        "final_verified_count": "1 of 2",
        "menu_returncode": 0,
        "panel_node_names_before": nodes.get("names"),
        "panel_node_names_after": nodes_after.get("names"),
        "output_tail": outcome.tail(6000),
    }


def case_add_node_refused(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-ADD-NODE-REFUSED: the add-node flow refuses where no Panel is managed.

    The Master already runs the Panel, and this installer manages exactly one:
    the mistake under test is asking the wizard to onboard a Worker from a host
    that does not run it. The attempt has to stop before any Worker deployment
    or credential collection — the refusal sentence is printed, the mutation
    sentinel is absent, and the Panel's own node list is what it was before.
    """
    product.require_installed()
    before = product.panel_surface(ADD_NODE_REFUSED_CASE_ID)
    nodes_before = (before.get("surface") or {}).get("nodes") or {}

    container = product.require_installed().target_name
    script = aio.add_node_refusal_script()
    started = time.monotonic()
    proc = product.podman.exec_bash(
        container, script, check=False, timeout=WIZARD_OFFLINE_TIMEOUT_SECONDS,
    )
    outcome = topology.InstallOutcome(
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
        duration=time.monotonic() - started,
        command=script,
    )
    output = f"{outcome.stdout}\n{outcome.stderr}"

    require(
        ADD_NODE_REFUSED_CASE_ID,
        not outcome.ok,
        f"the wizard accepted an add-node request where no Panel is managed and exited "
        f"{outcome.returncode}:\n{output[-4000:]}",
    )
    refusal_reported = aio.ADD_NODE_NO_PANEL_REFUSAL in output
    require(
        ADD_NODE_REFUSED_CASE_ID,
        refusal_reported,
        "the refusal did not name the missing Panel, so it stopped for some other reason "
        f"(expected {aio.ADD_NODE_NO_PANEL_REFUSAL!r}):\n{output[-4000:]}",
    )
    require(
        ADD_NODE_REFUSED_CASE_ID,
        "GOWAVE_CMD_NODE_CALLED" not in output,
        "the refused attempt reached the Worker deployment boundary, so a mutation began "
        f"before the flow refused:\n{output[-4000:]}",
    )

    after = product.panel_surface(ADD_NODE_REFUSED_CASE_ID)
    nodes_after = (after.get("surface") or {}).get("nodes") or {}
    require(
        ADD_NODE_REFUSED_CASE_ID,
        nodes_after.get("names") == nodes_before.get("names"),
        f"the refused attempt changed the Panel's node list: "
        f"{nodes_before.get('names')!r} -> {nodes_after.get('names')!r}",
    )

    return {
        "refusal_reported": refusal_reported,
        "wizard_returncode": outcome.returncode,
        "mutation_boundary_reached": "GOWAVE_CMD_NODE_CALLED" in output,
        "panel_node_names_before": nodes_before.get("names"),
        "panel_node_names_after": nodes_after.get("names"),
        "output_tail": outcome.tail(2000),
    }


def case_argv_observer(product: MultiNodeProduct) -> Dict[str, Any]:
    """WRK-01..03: the Worker dispatch was observed completely, and without the secret.

    Three live sentences share one observation, so one case holds them. The
    acceptance fixtures say this Master's strace captures a long argument whole
    (both ``execve`` and ``execveat``) and keeps every element of a 128-argument
    vector; the scan says the dispatch's own trace holds no cut vector and no
    ``SECRET_KEY`` — raw or base64 — in any argv.

    The trace is the one taken around the operator's real ``node add``
    (``MULTI-NODE``: ``topology.node_add``), so nothing here re-runs the
    deployment. The fixtures are judged before the trace is scanned: an observer
    that cannot see a sentinel cannot be read as having seen a clean dispatch.
    The scan removes the trace on the Master, ``envp`` included, before it
    reports a single count.
    """
    host = product.require_worker()
    podman = product.podman
    observer = host.argv_observer
    client = (observer or {}).get("client", "")
    delivered = argv_probe.deliver(podman, host.target_name)
    fixtures = argv_probe.run_fixtures(podman, host.target_name)
    secret, secret_error = argv_probe.extract_secret(podman, host.target_name)
    verdict = argv_probe.scan(podman, host.target_name, secret, client)
    require(
        ARGV_OBSERVER_CASE_ID,
        observer is not None and observer["ok"],
        "the Master's argv observer was not usable, so the dispatch was never "
        f"traced: {(observer or {}).get('error') or 'the deployment recorded no observer state'}",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        delivered["delivered"],
        f"the argv observer could not be placed on the Master: {delivered['error']}",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        fixtures.get("status") == "PASS",
        "the argv observer failed its own acceptance fixtures on this Master, so "
        "its verdict on the dispatch cannot be read as complete: "
        f"{fixtures.get('errors') or 'no reason recorded'}",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        secret_error == "",
        "the Master could not print its own SECRET_KEY, so the absence of that "
        f"value from argv cannot be observed: {secret_error}",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        verdict.get("status") == "PASS",
        f"the dispatch trace is {verdict.get('status')}: "
        f"{verdict.get('errors') or 'no reason recorded'}",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        verdict.get("exec_count", 0) > 0,
        "the dispatch trace holds no exec record, so the deployment it claims to "
        "cover was not observed",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        verdict.get("secret_found") is False,
        "a process argv vector in the dispatch trace carries the Master's SECRET_KEY",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        verdict.get("ssh_execs", 0) >= 1,
        f"the dispatch trace holds {verdict.get('ssh_execs', 0)} exec records of the SSH "
        "client, so it did not cover the deployment's own remote dispatch",
    )
    require(
        ARGV_OBSERVER_CASE_ID,
        verdict.get("trace_removed") is True,
        "the trace carrying envp was not removed from the Master",
    )
    evidence = {
        "argv_observer_strace_version": (observer or {}).get("version", ""),
        "argv_observer_strace_installed": bool((observer or {}).get("installed")),
        "argv_observer_limit": (observer or {}).get("limit", 0),
        "argv_observer_ssh_client": client,
        "argv_observer_probe_path": delivered.get("path", ""),
        "argv_observer_fixtures": fixtures.get("fixtures", []),
        "argv_observer_fixture_errors": fixtures.get("errors", []),
        "argv_observer_exec_count": verdict.get("exec_count", 0),
        "argv_observer_execve_count": verdict.get("execve_count", 0),
        "argv_observer_execveat_count": verdict.get("execveat_count", 0),
        "argv_observer_ssh_execs": verdict.get("ssh_execs", 0),
        "argv_observer_secret_found": verdict.get("secret_found"),
        "argv_observer_truncated": verdict.get("truncated"),
        "argv_observer_abbreviated": verdict.get("abbreviated"),
        "argv_observer_trace_bytes": verdict.get("trace_bytes", 0),
        "argv_observer_trace_removed": verdict.get("trace_removed"),
        "argv_observer_errors": verdict.get("errors", []),
    }
    return evidence


DUPLICATE_ADD_STATE_SCRIPT = r"""
import hashlib, json, sys

state_path, journal_path = sys.argv[1:]


def digest(path):
    try:
        with open(path, "rb") as stream:
            return hashlib.sha256(stream.read()).hexdigest()
    except OSError as error:
        return "unreadable: " + type(error).__name__


def read(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as error:
        return {"unreadable": type(error).__name__}


state = read(state_path)
journal = read(journal_path)
print(json.dumps({
    "state_digest": digest(state_path),
    "journal_digest": digest(journal_path),
    "journal_state": journal.get("state"),
    "journal_node_name": journal.get("node_name"),
    "state_nodes": sorted(
        str(node.get("name") or "") for node in (state.get("nodes") or [])
        if isinstance(node, dict)
    ),
    "state_addresses": sorted(
        str(node.get("address") or "") for node in (state.get("nodes") or [])
        if isinstance(node, dict)
    ),
}, sort_keys=True))
"""


def duplicate_add_state_command() -> str:
    """The two files a registration owns, read as bytes and as their node list."""
    arguments = " ".join(shlex.quote(path) for path in (NODE_ADD_STATE, NODE_ADD_JOURNAL))
    return f"python3 - {arguments} <<'PY'\n{DUPLICATE_ADD_STATE_SCRIPT}\nPY"


def panel_inventory(surface: Dict[str, Any]) -> Dict[str, Any]:
    """The Panel's inventory as a duplicate registration would extend it.

    A second record would add a node, a profile, the hosts that publish its
    inbounds and possibly an inbound to the managed squad, so those are read by
    count and by digest. The connection flag is left out on purpose: it belongs to
    the running node, not to the inventory, and it can change between two reads of
    a healthy pair.
    """
    nodes = surface.get("nodes") or {}
    profiles = surface.get("profiles") or {}
    squads = surface.get("squads") or {}
    hosts = surface.get("hosts") or {}
    tokens = surface.get("tokens") or {}
    return {
        "node_count": nodes.get("count"),
        "node_names": nodes.get("names"),
        "node_endpoints": nodes.get("endpoints"),
        "node_inbound_count": nodes.get("inbound_count"),
        "node_inbound_digest": nodes.get("inbound_digest"),
        "profile_count": profiles.get("count"),
        "profile_inbound_digest": profiles.get("inbound_digest"),
        "squad_count": squads.get("count"),
        "squad_inbound_digest": squads.get("mvp_inbound_digest"),
        "host_count": hosts.get("count"),
        "host_inbound_digest": hosts.get("inbound_digest"),
        "host_fingerprints": hosts.get("fingerprints"),
        "token_count": tokens.get("count"),
    }


def case_duplicate_add(product: MultiNodeProduct) -> Dict[str, Any]:
    """NEG-14: a second server claiming a registered name is refused before any mutation.

    Two ``node add`` runs look alike and are not. The same name at the same
    address is the retry of a known identity: the installer keeps that Worker's
    uuid, its Host records and its country, which is what a failed onboarding is
    retried with, and refusing it would make the menu's per-node retry
    impossible. The same name at a *different* address is a second server
    claiming a name the record already gives to the first — the mistake this
    case registers, and the one the product refuses from ``state.json`` before
    it constructs ``GoWaveClient`` or opens an SSH session.

    The order is the assertion. Nothing a registration would rewrite can have
    moved: the journal the first registration committed, the state file that
    names the Worker and the Panel inventory that record extends are read before
    and after the attempt, and a refusal that had reached the client would show
    up in at least one of them. The second address is pinned first, the way an
    operator pins a key out of band, so the run is refused for the duplicate
    name rather than for an unpinned host key — and the pin is taken out again,
    because a key for an address no container holds would contradict the next
    case's own pin of that address.

    The command is the operator's own verb with the operator's own arguments --
    the script the registration ran, given the other address -- rather than a
    harness copy of the check, so the case cannot pass on a rule the product
    does not ship.
    """
    case_id = DUPLICATE_ADD_CASE_ID
    host = product.require_worker()
    master = host.target_name
    second_address = str(host.plan.second_node_ip)
    known_hosts_path = "/root/.ssh/known_hosts"
    before = aio.probe_json(
        case_id, "the Master's registration record",
        product.podman.exec_bash(master, duplicate_add_state_command(), check=False, timeout=120),
    )
    require(
        case_id,
        before.get("journal_state") == "NODE_ADD_COMMITTED",
        f"the recovery journal is {before.get('journal_state')!r} rather than "
        "NODE_ADD_COMMITTED, so this pair has no completed registration for a "
        "duplicate to be refused against",
    )
    require(
        case_id,
        before.get("journal_node_name") == topology.WORKER_NODE_NAME,
        f"the committed journal names {before.get('journal_node_name')!r} instead of "
        f"the Worker {topology.WORKER_NODE_NAME!r}",
    )
    require(
        case_id,
        topology.WORKER_NODE_NAME in (before.get("state_nodes") or []),
        f"state.json names {before.get('state_nodes')}, and none of them is "
        f"{topology.WORKER_NODE_NAME!r}, so the duplicate would be refused for the "
        "wrong reason",
    )
    before_inventory = panel_inventory(product.panel_surface(case_id).get("surface") or {})
    known_hosts_before = product.podman.exec(
        master, ["cat", known_hosts_path], check=False,
    ).stdout

    # Pinned before the attempt so the refusal under test is the name, not a key
    # the operator never verified; taken out again in the ``finally`` below.
    pinned = host.pin_worker_address(second_address)

    # The duplicate is not `host.node_add()`: that helper resets the Master-side
    # argv trace the observer case scans, and this attempt must not touch it.
    try:
        attempt = product.podman.exec_bash(
            master,
            host.node_add_script(name=topology.WORKER_NODE_NAME, address=second_address),
            check=False, timeout=DUPLICATE_ADD_TIMEOUT_SECONDS,
        )
        output = (attempt.stdout or "") + (attempt.stderr or "")
        require(
            case_id,
            attempt.returncode != 0,
            f"the second registration of {topology.WORKER_NODE_NAME!r} at "
            f"{second_address} exited 0, so the duplicate was accepted: "
            f"{output.strip()[-600:]}",
        )
        require(
            case_id,
            DUPLICATE_ADD_REFUSAL in output,
            f"the second registration was refused without naming the existing record "
            f"({DUPLICATE_ADD_REFUSAL!r}): {output.strip()[-600:]}",
        )
        # The record names the address it already holds, so a refusal produced by
        # anything else — an unpinned key, a bad domain — cannot pass this.
        require(
            case_id,
            str(host.plan.worker_ip) in output,
            f"the refusal does not name the address the record holds "
            f"({host.plan.worker_ip}), so it was not the duplicate-name check: "
            f"{output.strip()[-600:]}",
        )
        require(
            case_id,
            "Traceback" not in output,
            f"the second registration crashed instead of being refused: {output.strip()[-600:]}",
        )
    finally:
        product.podman.exec(
            master,
            ["bash", "-c", f"umask 077; cat > {shlex.quote(known_hosts_path)}"],
            input_text=known_hosts_before,
            timeout=120,
        )
    known_hosts_after = product.podman.exec(
        master, ["cat", known_hosts_path], check=False,
    ).stdout
    known_hosts_restored = known_hosts_after == known_hosts_before
    require(
        case_id,
        known_hosts_restored,
        "the case's own pin of the second address is still in known_hosts, so the "
        "next case's pin of that address would be refused as a changed key",
    )

    after = aio.probe_json(
        case_id, "the Master's registration record after the duplicate",
        product.podman.exec_bash(master, duplicate_add_state_command(), check=False, timeout=120),
    )
    require(
        case_id,
        after.get("state_digest") == before.get("state_digest"),
        "the refused duplicate rewrote state.json: it was "
        f"{before.get('state_nodes')} and is now {after.get('state_nodes')}",
    )
    require(
        case_id,
        after.get("journal_digest") == before.get("journal_digest"),
        f"the refused duplicate rewrote the recovery journal, which was "
        f"{before.get('journal_state')!r} and is now {after.get('journal_state')!r}",
    )
    after_inventory = panel_inventory(product.panel_surface(case_id).get("surface") or {})
    require(
        case_id,
        after_inventory == before_inventory,
        f"the refused duplicate changed the Panel inventory: it was {before_inventory} "
        f"and is now {after_inventory}",
    )
    return {
        "refusal": DUPLICATE_ADD_REFUSAL,
        "returncode": attempt.returncode,
        "recorded_address": str(host.plan.worker_ip),
        "second_address": second_address,
        "address_pinned": pinned,
        "known_hosts_restored": known_hosts_restored,
        "journal_state": after.get("journal_state"),
        "state_nodes": after.get("state_nodes"),
        "state_addresses": after.get("state_addresses"),
        "inventory": after_inventory,
        "state_unchanged": True,
        "journal_unchanged": True,
        "inventory_unchanged": True,
    }


def case_node_name(product: MultiNodeProduct) -> Dict[str, Any]:
    """``MN-NODE-NAME``: the proposed name counts the Panel, and the record keeps the country.

    The reader is the product's own, asked three times against the live
    inventory: with nothing of this country it proposes ``NL 1``; once a
    throwaway record exists it proposes ``NL 2``; and a typed ``NL 1`` is
    refused with the Panel named as its holder and re-proposed as ``NL 1 1``.
    The country is then written through the shipped client — the same call a
    repeated onboarding makes — read back from ``GET /api/nodes`` and restored.

    Every write lands on the throwaway record, never on the deployment's Worker:
    a config write makes the Panel push to the node, and a second write during
    that push leaves the node reporting ``Request already in progress`` to the
    cases that read its status afterwards. The Worker only lends its profile and
    inbounds. Nothing is compared with a value the case typed: the proposals are
    what the reader printed and the country is what the Panel answered, and the
    record is removed in a ``finally`` so a failed assertion cannot leave it in
    the inventory the later cases read.
    """
    case_id = NODE_NAME_CASE_ID
    host = product.require_installed()
    worker = product.require_worker()
    master = host.target_name
    country = NODE_NAME_COUNTRY
    fixture_name = f"{country} 1"

    def reader_command(answers: str) -> str:
        return (
            NODE_NAME_READER
            .replace("REPO_PLACEHOLDER", topology.REPO_IN_CONTAINER)
            .replace("ANSWERS_PLACEHOLDER", answers)
            .replace("COUNTRY_PLACEHOLDER", country)
            .replace("ADDRESS_PLACEHOLDER", str(worker.plan.worker_ip))
        )

    def fixture_command(mode: str) -> str:
        return (
            NODE_NAME_FIXTURE
            .replace("REPO_PLACEHOLDER", topology.REPO_IN_CONTAINER)
            .replace("MODE_PLACEHOLDER", mode)
            .replace("NAME_PLACEHOLDER", topology.WORKER_NODE_NAME)
            .replace("COUNTRY_PLACEHOLDER", country)
            .replace("RESTORE_PLACEHOLDER", "XX")
        )

    def reader(answers: str, label: str) -> Dict[str, str]:
        started = product.podman.exec_bash(master, reader_command(answers),
                                           check=False, timeout=120)
        output = (started.stdout or "") + (started.stderr or "")
        require(
            case_id,
            started.returncode == 0,
            f"the shipped name reader failed {label}:\n{output[-4000:]}",
        )
        fields: Dict[str, str] = {}
        for line in (started.stdout or "").splitlines():
            key, _, value = line.partition("\t")
            if key in {"NAME", "HOLDER"}:
                fields[key] = value.strip()
        return fields

    first = reader("\n", "with no node of this country")
    prepared = aio.probe_json(
        case_id, "the Panel before the second read",
        product.podman.exec_bash(master, fixture_command("create"), check=False, timeout=120),
    )
    require(
        case_id,
        prepared.get("worker_name") == topology.WORKER_NODE_NAME,
        f"the fixture prepared for {prepared.get('worker_name')!r} rather than the deployed "
        f"Worker {topology.WORKER_NODE_NAME!r}",
    )
    try:
        second = reader("\n", "with one node of this country")
        collision = reader(f"{fixture_name}\\n\\n", "after typing the taken name")
        require(
            case_id,
            [first.get("NAME"), second.get("NAME")] == [fixture_name, f"{country} 2"],
            f"the reader proposed {[first.get('NAME'), second.get('NAME')]!r} instead of "
            f"{[fixture_name, f'{country} 2']!r}: the first read has nothing to count and the "
            f"second has {fixture_name!r} in the inventory",
        )
        require(
            case_id,
            collision.get("NAME") == f"{fixture_name} 1",
            f"typing the taken name {fixture_name!r} was answered with "
            f"{collision.get('NAME')!r} instead of the next number on its own base",
        )
        require(
            case_id,
            "the Panel" in collision.get("HOLDER", ""),
            f"the collision did not name the Panel as the holder: "
            f"{collision.get('HOLDER')!r}",
        )
        finished = aio.probe_json(
            case_id, "the Panel after the country was written",
            product.podman.exec_bash(master, fixture_command("finish"),
                                     check=False, timeout=180),
        )
        require(
            case_id,
            finished.get("after") == country,
            f"the country written through the client was read back as "
            f"{finished.get('after')!r} rather than {country!r}",
        )
        require(
            case_id,
            finished.get("restored") == "XX",
            f"the country was not restored to the record's own value: "
            f"{finished.get('restored')!r}",
        )
    finally:
        # The inventory the later cases read is the deployment's own: the
        # throwaway record leaves it even when an assertion above raised.
        product.podman.exec_bash(master, fixture_command("delete"), check=False, timeout=120)
    nodes = ((product.panel_surface(case_id).get("surface") or {}).get("nodes") or {})
    require(
        case_id,
        fixture_name not in (nodes.get("names") or []),
        f"the throwaway record {fixture_name!r} is still in the Panel inventory: "
        f"{nodes.get('names')!r}",
    )
    return {
        "proposals": [first.get("NAME"), second.get("NAME")],
        "collision_reply": collision.get("NAME"),
        "holder": collision.get("HOLDER"),
        "country_written": country,
        "country_read_back": finished.get("after"),
        "country_restored": finished.get("restored"),
        "fixture_removed": fixture_name not in (nodes.get("names") or []),
    }


def case_panel_policy(product: MultiNodeProduct) -> Dict[str, Any]:
    result = product.podman.exec_bash(
        product.require_installed().target_name, aio.panel_policy_command("/repo"),
        check=False, timeout=30,
    )
    require("AIO-06", result.returncode == 0, f"Panel policy probe failed: {result.stderr.strip()}")
    panel_policy = dict(line.split("=", 1) for line in result.stdout.splitlines())
    require("AIO-06", panel_policy.get("HealthHTTP") == "200" and bool(panel_policy.get("InvocationID")),
            "Panel policy probe did not identify a healthy invocation")
    return {"panel_policy": panel_policy}


def case_master_address(product: MultiNodeProduct) -> Dict[str, Any]:
    """PODNET-MASTER-ADDR: the Worker's control plane runs over the Master's run address.

    The product discovers the Master's public address through an IP echo service
    on a real VPS. Inside the disposable topology that address is not what the
    Worker can reach, so the installer's narrow Podman override supplies the
    Master's address on the run network. This case proves the Worker *observed*
    that address — in its own firewall rule and in the live connection's peer —
    rather than trusting the value the harness passed in.
    """
    product.require_worker()
    return product.worker_address_facts(MASTER_ADDRESS_CASE_ID)


def case_mtls_verifier(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-01: the product's verifier proves the payload and then the handshake.

    The order is the assertion: the payload check must be printed before the
    socket attempt, because a handshake against an unverified payload would also
    succeed. The recorded facts are the verifier's own markers and the Worker's
    status line — never the payload or the HKDF-derived SNI.
    """
    facts = product.mtls_positive()
    require(
        "MTLS-01",
        facts["returncode"] == 0,
        f"the product's mTLS verifier exited {facts['returncode']}: "
        f"{facts['tail'] or 'no output'}",
    )
    require(
        "MTLS-01",
        facts["payload_crypto_pass"],
        f"the verifier never reported its payload cryptographic verification: "
        f"{facts['tail'] or 'no output'}",
    )
    require(
        "MTLS-01",
        facts["payload_verified_before_socket"],
        "the verifier reported the payload result after the socket attempt, so a "
        "handshake would have run against an unverified payload",
    )
    require(
        "MTLS-01",
        facts["handshake_pass"],
        f"the mTLS handshake did not negotiate TLS 1.3: {facts['tail'] or 'no output'}",
    )
    require(
        "MTLS-01",
        facts["status_line"],
        "the verified handshake produced no Node status line",
    )
    return {
        "payload_crypto_pass": True,
        "payload_verified_before_socket": True,
        "handshake_line": facts["handshake_line"],
        "node_response": facts["status_line"],
    }


def case_mtls_http_classification(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-02: a successful handshake is not yet an authenticated control plane.

    HTTP 200 means the Node answered the health endpoint over mutual TLS. HTTP
    401 means the handshake passed but the request carried no accepted token, so
    the health and authenticated-control-plane flags must stay clear.
    """
    facts = product.mtls_positive()
    require(
        "MTLS-02",
        facts["handshake_pass"],
        "the TLS 1.3 handshake never succeeded, so the HTTP outcome says nothing "
        "about authentication",
    )
    require(
        "MTLS-02",
        facts["response"] != "none",
        "the Worker returned no status line after the handshake",
    )
    require(
        "MTLS-02",
        facts["response"] in ("health", "unauthenticated"),
        f"the Worker answered {facts['status_line']!r} instead of a health or "
        f"authentication outcome",
    )
    require(
        "MTLS-02",
        facts["response"] == "health",
        f"the mTLS handshake passed but the Worker answered {facts['status_line']!r}: "
        "MTLS_HANDSHAKE_PASS is set, WORKER_HTTP_HEALTH_PASS is not, and the "
        "authenticated control plane the Panel relies on was not proven",
    )
    return {
        "mtls_handshake_pass": True,
        "worker_http_health_pass": True,
        "node_response": facts["status_line"],
    }


def case_mtls_panel_auth(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-03: the Panel's own connection state, not a local 401, proves authentication.

    A local client that happens to receive 401 has proven the handshake, not
    that the Panel authenticates to the Worker. Only the Panel's node registry
    can say that.
    """
    product.require_worker()
    facts = product.panel_surface("MTLS-03")
    surface = facts.get("surface") or {}
    nodes = surface.get("nodes") or {}
    connected = nodes.get("connected") or {}
    state = connected.get(topology.WORKER_NODE_NAME)
    require(
        "MTLS-03",
        state is True,
        f"the Panel reports {topology.WORKER_NODE_NAME!r} as {state!r}; a local "
        f"handshake outcome cannot stand in for the Panel's authenticated "
        f"connection, and the Panel registry is the only proof of it",
    )
    return {
        "panel_worker_auth_pass": True,
        "panel_node_connected": connected,
        "unauthenticated_nodes_status": surface.get("unauthenticated_nodes_status"),
    }


def case_mtls_untrusted_client(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-04: a client certificate the Worker's CA never issued is refused."""
    outcome = product.mtls_negative_outcome("MTLS-04", "untrusted_client")
    require(
        "MTLS-04",
        outcome["outcome"] == "TLS_REJECTED",
        f"a self-signed client certificate produced {outcome['outcome']} "
        f"({outcome.get('error') or outcome.get('status_line') or 'no detail'}) "
        f"instead of a TLS rejection during the handshake",
    )
    return {"untrusted_client": outcome}


def case_mtls_absent_client(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-05: no client certificate at all is refused before any handler."""
    outcome = product.mtls_negative_outcome("MTLS-05", "absent_client")
    require(
        "MTLS-05",
        outcome["outcome"] == "TLS_REJECTED",
        f"a client that presents no certificate produced {outcome['outcome']} "
        f"({outcome.get('error') or outcome.get('status_line') or 'no detail'}) "
        f"instead of a TLS rejection during the handshake",
    )
    return {"absent_client": outcome}


def case_mtls_mismatched_pair(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-06: a mismatched certificate and key fails locally, before any socket.

    A remote rejection would be a different finding: it would mean the verifier
    shipped the broken pair to the Worker. The socket counter is what separates
    the two.
    """
    report = product.mtls_negative_report("MTLS-06")
    require(
        "MTLS-06",
        report.get("mismatched_crypto_failed") is True,
        "the payload crypto validation accepted a certificate whose public key "
        "does not match the private key",
    )
    require(
        "MTLS-06",
        report.get("mismatched_socket_calls") == 0,
        f"the mismatched-pair validation opened {report.get('mismatched_socket_calls')!r} "
        f"sockets, so the failure was not local",
    )
    return {
        "mismatched_crypto_failed": True,
        "sockets_opened": 0,
        "classification": "client-side validation failure",
    }


def case_mtls_untrusted_ca(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-07: an untrusted Worker CA is this side's trust failure, not a rejection."""
    outcome = product.mtls_negative_outcome("MTLS-07", "untrusted_ca")
    require(
        "MTLS-07",
        outcome["outcome"] == "SERVER_CERT_REJECTED",
        f"with the GoWave CA removed from the trust store the outcome was "
        f"{outcome['outcome']} ({outcome.get('error') or outcome.get('status_line') or 'no detail'}); "
        f"only a client-side certificate verification failure isolates the trust "
        f"store without changing the SNI or the client identity",
    )
    return {"untrusted_ca": outcome, "classification": "client-side server verification failure"}


def case_mtls_wrong_sni(product: MultiNodeProduct) -> Dict[str, Any]:
    """MTLS-08: a wrong SNI is measured, not assumed to raise a TLS alert.

    A fallback vhost may complete TLS and answer over the default route, which
    is routing evidence rather than a handshake failure. Either observation is
    recorded as it arrived; only "TLS established, nothing answered" is refused.
    """
    outcome = product.mtls_negative_outcome("MTLS-08", "wrong_sni")
    require(
        "MTLS-08",
        outcome["outcome"] in ("TLS_REJECTED", "HTTP_RESPONSE"),
        f"the wrong-SNI attempt produced {outcome['outcome']} "
        f"({outcome.get('error') or 'no detail'}); TLS that is established but "
        f"unanswered is not evidence of routing either way",
    )
    return {"wrong_sni": outcome}


def case_management_denial(product: MultiNodeProduct) -> Dict[str, Any]:
    """FW-01: an untrusted source cannot reach the Worker's management plane.

    The Worker's control port is allowed from the Master's address and nowhere
    else, and the node demands a client certificate on top of that. Both halves
    are asserted here, because one without the other is not a policy: a refusal
    that would also happen for the Master is a broken control plane, and an
    allow rule naming the Master proves nothing if the port is open to everyone
    with a certificate. The SSH attempt is the same question at the other
    boundary — the port is open to every source, so the denial has to be
    authentication, and the Worker's own log has to name the address it refused.
    """
    facts = product.denial_facts(MANAGEMENT_DENIAL_CASE_ID)
    firewall = facts["firewall"]
    master = facts["master_address"]
    untrusted = facts["untrusted_address"]

    require(
        MANAGEMENT_DENIAL_CASE_ID,
        firewall["active"],
        "the Worker's UFW is not active, so the control port is not being filtered at all",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        firewall["input_policy"] == "DROP",
        f"the Worker's INPUT policy is {firewall['input_policy'] or 'unset'!r} instead of DROP",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        not firewall["unscoped_allows"],
        f"the Worker allows the control port from every source: "
        f"{[entry['line'] for entry in firewall['unscoped_allows']]}",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        firewall["node_allow_sources"] == [master],
        f"the Worker allows {firewall['node_allow_sources'] or 'nobody'} to reach the "
        f"control port instead of only the Master's run address {master}",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        firewall["ssh_anywhere"],
        "the Worker's SSH port is not open to every source, so a refused login would "
        "prove a closed port rather than a rejected identity",
    )

    # The allowed management client, using the trust material the operator set up:
    # a payload-backed TLS 1.3 handshake with a 200 over it, and a root login over
    # the pinned host key.
    trusted_mtls = facts["trusted_mtls"]
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        trusted_mtls.get("handshake_pass") is True,
        f"the Master's mTLS handshake with the Worker failed, so the trusted management "
        f"path is not working: {trusted_mtls.get('tail') or 'no output'}",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        trusted_mtls.get("response") == "health",
        f"the Master's authenticated call answered {trusted_mtls.get('status_line')!r} "
        f"instead of the Node health response",
    )
    trusted_ssh = facts["trusted_ssh"]
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        trusted_ssh.get("returncode") == 0 and trusted_ssh.get("marker"),
        f"the operator's pinned-key SSH command to the Worker exited "
        f"{trusted_ssh.get('returncode')} without its marker; the allowed management "
        f"client cannot reach the Worker: {trusted_ssh.get('stderr') or 'no output'}",
    )

    management = (facts["untrusted"].get("management") or {})
    outcome = str(management.get("outcome") or "")
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        outcome != "CONNECTED",
        f"the untrusted source at {untrusted} completed a TCP connection to the Worker's "
        f"control port {denial.NODE_PORT}, so the source allowlist is not in force",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        outcome in ("REFUSED", "TIMEOUT"),
        f"the untrusted control-plane attempt ended {outcome or 'without a verdict'} "
        f"({management.get('detail') or 'no detail'}), which is "
        f"neither a refusal nor a dropped connection",
    )

    ssh = facts["untrusted"].get("ssh_login") or {}
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        ssh.get("outcome") == "REJECTED",
        f"the untrusted identity's SSH login ended {ssh.get('outcome') or 'without a verdict'}"
        f" ({ssh.get('detail') or ssh.get('stderr') or 'no detail'}) instead of being "
        f"refused during authentication",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        ssh.get("command_output") is False,
        "the untrusted identity executed a remote command on the Worker",
    )
    require(
        MANAGEMENT_DENIAL_CASE_ID,
        "permission denied" in str(ssh.get("stderr") or "").lower(),
        f"the refused login did not report a permission denial, so it was not "
        f"authentication that stopped it: {ssh.get('stderr') or 'no output'}",
    )

    require(
        MANAGEMENT_DENIAL_CASE_ID,
        untrusted != master,
        f"the untrusted role and the Master report the same address {master}, so this "
        f"denial cannot be attributed to the vantage",
    )
    if not facts["observed_source"]:
        # The refusal itself was measured and the rules are scoped, but the
        # Worker never named the address it refused: the catalog calls that
        # INCOMPLETE, because a missing observation is absent evidence rather
        # than a product failure the run can point at.
        raise CaseIncomplete(
            f"{MANAGEMENT_DENIAL_CASE_ID}: the Worker never logged the untrusted source "
            f"{untrusted} on its SSH port, so the address that was refused is unproven: "
            f"{facts['observed_lines'] or 'no matching line'}; sshd's last lines were "
            f"{facts.get('journal_tail') or 'none'}"
        )
    return {
        "input_policy": firewall["input_policy"],
        "node_allow_sources": ",".join(firewall["node_allow_sources"]),
        "ssh_port_open_to_any_source": firewall["ssh_anywhere"],
        "node_allow_packets": sum(
            int(entry.get("packets") or 0) for entry in firewall["counters"]
        ),
        "master_address": master,
        "worker_address": facts["worker_address"],
        "untrusted_address": untrusted,
        "trusted_mtls_response": trusted_mtls.get("status_line"),
        "trusted_ssh": "pinned host key, authorized identity",
        "untrusted_management": outcome,
        "untrusted_ssh": ssh.get("outcome"),
        "untrusted_ssh_returncode": ssh.get("returncode"),
        "worker_observed_source": facts["observed_source"],
        "worker_observation": (facts["observed_lines"] or [""])[-1][:300],
    }


def case_denial_classification(product: MultiNodeProduct) -> Dict[str, Any]:
    """FW-02: a refusal alone is not a firewall verdict.

    Connection refused, a timeout, a route failure, or a missing Worker all look
    identical from the vantage that was denied. The classification therefore
    requires the working control beside the refusal and the Worker's own rule and
    log evidence; anything less is INCOMPLETE rather than a pass, and an accepted
    connection is a finding of its own.
    """
    facts = product.denial_facts(DENIAL_CLASSIFICATION_CASE_ID)
    firewall = facts["firewall"]
    verdict, reason = denial.classify_denial(
        management_outcome=str(
            (facts["untrusted"].get("management") or {}).get("outcome") or ""
        ),
        positive_control=(
            facts["trusted_mtls"].get("handshake_pass") is True
            and facts["trusted_mtls"].get("response") == "health"
            and facts["trusted_ssh"].get("returncode") == 0
            and bool(facts["trusted_ssh"].get("marker"))
        ),
        worker_rule_scoped=(
            firewall["node_allow_sources"] == [facts["master_address"]]
            and not firewall["unscoped_allows"]
        ),
        observed_source=facts["observed_source"],
        allowed_source=facts["master_address"],
    )
    require(
        DENIAL_CLASSIFICATION_CASE_ID,
        verdict != denial.ACCEPTED,
        f"{DENIAL_CLASSIFICATION_CASE_ID}: {reason}",
    )
    if verdict == denial.AMBIGUOUS:
        raise CaseIncomplete(f"{DENIAL_CLASSIFICATION_CASE_ID}: {reason}")
    return {
        "verdict": verdict,
        "reason": reason,
        "allowed_source": facts["master_address"],
        "denied_source": facts["observed_source"],
        "classification_requires": "allowed control + Worker rule + observed source",
    }


# The three vantages the Master can be reached from, named once because the
# contract, the failure messages and the evidence all quote them.
ORIGIN_CONTROL_MACHINE = "the Control Machine"
ORIGIN_PUBLISHED = "the published address"
ORIGIN_LOCAL = "the host itself"


def firewall_origins(plan: Any) -> List[Dict[str, Any]]:
    """Every origin the Master can be reached from, and what each one tries.

    Three vantages, none of them invented: the Control Machine on the run
    network (what the operator's own machine sees), the published address block
    the data plane leaves from (an address the product publishes, which must not
    widen its rule set), and the host itself, whose loopback is the only place
    the management ports listen.

    The external vantages try the isolated node port as well as the published
    ones, because that port is the one the install decides about. The denial
    suite's untrusted role is not one of them: it runs the clean target image,
    which has no Python, so it cannot report a multi-path probe — its vantage is
    the Worker's control plane, which FW-01 and FW-02 measure.
    """
    return [
        {
            "name": ORIGIN_CONTROL_MACHINE,
            "container": "client",
            "address": plan.target_ip,
            "attempts": (
                {"label": "operator-ssh", "port": denial.SSH_PORT, "banner": True},
                {"label": "node", "port": denial.NODE_PORT},
                {"label": "panel-api", "port": denial.PANEL_API_PORT},
            ),
        },
        {
            "name": ORIGIN_PUBLISHED,
            "container": "echo",
            "address": plan.data_target_ip,
            "attempts": (
                {"label": "https", "port": denial.HTTPS_PORT},
                {"label": "node", "port": denial.NODE_PORT},
            ),
        },
        {
            "name": ORIGIN_LOCAL,
            "container": "target",
            "address": "127.0.0.1",
            "attempts": (
                {"label": "https", "port": denial.HTTPS_PORT},
                {"label": "node", "port": denial.NODE_PORT},
                {"label": "panel-api", "port": denial.PANEL_API_PORT},
            ),
        },
    ]


def master_access_facts(product: MultiNodeProduct, case_id: str) -> Dict[str, Any]:
    """The Master's rule set read twice around real connections from every origin."""
    host = product.require_installed()
    containers = {
        "client": host.client_name,
        "echo": host.echo_name,
        "target": host.target_name,
    }
    origins = firewall_origins(host.plan)
    before = denial.host_firewall(product.podman, host.target_name, FIREWALL_PORTS)
    require(
        case_id,
        before.get("chain_returncode") == 0,
        f"the Master's rules could not be read (exit {before.get('chain_returncode')}): "
        f"{before.get('error') or before.get('detail') or 'no output'}",
    )

    observed: Dict[str, Any] = {}
    for origin in origins:
        attempts = [
            dict(
                attempt,
                address=origin["address"],
                timeout=FIREWALL_ATTEMPT_TIMEOUT_SECONDS,
            )
            for attempt in origin["attempts"]
        ]
        report = denial.tcp_paths(product.podman, containers[origin["container"]], attempts)
        require(
            case_id,
            any(key not in ("returncode", "detail") for key in report),
            f"the probe from {origin['name']} produced no report (exit "
            f"{report.get('returncode')}): {report.get('detail') or 'no output'}",
        )
        observed[origin["name"]] = report

    cover = topology.COVER_APEX
    https = host.client_http(
        f"https://{cover}/", expect_status=200,
        timeout=FIREWALL_ATTEMPT_TIMEOUT_SECONDS + 10,
    )
    http = host.client_http(
        f"http://{cover}/", expect_status=301,
        timeout=FIREWALL_ATTEMPT_TIMEOUT_SECONDS + 10,
    )
    after = denial.host_firewall(product.podman, host.target_name, FIREWALL_PORTS)
    return {
        "before": before,
        "after": after,
        "origins": observed,
        "https": https,
        "http": http,
        "cover": cover,
        "addresses": {origin["name"]: origin["address"] for origin in origins},
    }


def _master_access_path(
    origin: str, label: str, report: Dict[str, Any], case_id: str,
) -> Dict[str, Any]:
    """One origin's attempt, named when the probe never reported it."""
    entry = report.get(label)
    require(
        case_id,
        isinstance(entry, dict),
        f"the {origin} probe reported nothing for {label!r}; it observed "
        f"{sorted(key for key in report if key not in ('returncode', 'detail'))}",
    )
    return entry


def master_access_contract(facts: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    """The Master's rule set, its counters, and what each origin actually got.

    The refusals are never read alone. A refused connection says the packet was
    answered with a reset, a silent one says it was dropped, and only the rule
    that counted the packet says the host's own policy did it — so every denial
    is paired with the loopback path to the same port (the service is up), the
    rule the install wrote for it, and the packet counter that moved while this
    case ran. Nothing here reads the Worker: its rules say nothing about the
    Master's.
    """
    before, after = facts["before"], facts["after"]
    require(
        case_id,
        before["active"],
        "the Master's UFW is not active, so nothing filters the ports the install publishes",
    )
    require(
        case_id,
        before["default_incoming"] == "deny",
        f"the Master's UFW default incoming policy is "
        f"{before['default_incoming'] or 'unset'!r} instead of deny",
    )
    require(
        case_id,
        before["input_policy"] == "DROP",
        f"the Master's INPUT policy is {before['input_policy'] or 'unset'!r} instead of DROP",
    )

    for port in (denial.SSH_PORT, denial.HTTP_PORT, denial.HTTPS_PORT):
        require(
            case_id,
            denial.open_to_every_source(before, port),
            f"port {port} is not open to every source, so the Master does not serve the internet "
            f"on it: {[entry['line'] for entry in before['allows'][port]]}",
        )
    require(
        case_id,
        not before["allows"][denial.NODE_PORT],
        f"the local node port {denial.NODE_PORT} carries an ACCEPT rule, so it is published: "
        f"{[entry['line'] for entry in before['allows'][denial.NODE_PORT]]}",
    )
    require(
        case_id,
        before["blocks"][denial.NODE_PORT],
        f"the local node port {denial.NODE_PORT} carves out no block rule, so its isolation is "
        "the default policy alone rather than a decision about that port",
    )
    require(
        case_id,
        not before["allows"][denial.PANEL_API_PORT],
        f"the panel API port {denial.PANEL_API_PORT} carries an ACCEPT rule, so it is published: "
        f"{[entry['line'] for entry in before['allows'][denial.PANEL_API_PORT]]}",
    )
    require(
        case_id,
        before["blocks"][denial.PANEL_API_PORT],
        f"the panel API port {denial.PANEL_API_PORT} carries no explicit block rule, but the "
        "security contract requires an explicit deny for every internal port; its isolation "
        "must not rest on the default policy alone",
    )
    panel_listeners = before["listeners"][denial.PANEL_API_PORT]
    require(
        case_id,
        panel_listeners,
        f"nothing listens on {denial.PANEL_API_PORT} on the Master, so the loopback control below "
        "has no socket behind it",
    )
    require(
        case_id,
        not [address for address in panel_listeners if address in denial.WILDCARD_ADDRESSES],
        f"the panel API listens on {panel_listeners}, which is not loopback only",
    )

    control = facts["origins"][ORIGIN_CONTROL_MACHINE]
    ssh = _master_access_path("Control Machine", "operator-ssh", control, case_id)
    require(
        case_id,
        ssh["outcome"] == "CONNECTED",
        f"SSH from the Control Machine ended {ssh['outcome'] or 'without a verdict'} "
        f"({ssh['detail'] or 'no detail'}), so the Master is not administrable from outside",
    )
    require(
        case_id,
        str(ssh.get("banner") or "").startswith("SSH-2.0-"),
        f"the SSH port answered {ssh.get('banner')!r} instead of an SSH identification",
    )

    https = facts["https"]
    https_probe = https.get("probe") or {}
    require(
        case_id,
        https.get("returncode") == 0,
        f"https://{facts['cover']}/ from the Control Machine did not answer 200: "
        f"{https_probe.get('error') or https.get('stderr') or 'the probe printed no report'}",
    )
    require(
        case_id,
        str((https_probe.get("peer") or {}).get("tls_version", "")).startswith("TLSv1.3"),
        f"https://{facts['cover']}/ negotiated "
        f"{(https_probe.get('peer') or {}).get('tls_version')!r} instead of TLSv1.3",
    )

    http = facts["http"]
    http_probe = http.get("probe") or {}
    require(
        case_id,
        http.get("returncode") == 0,
        f"http://{facts['cover']}/ from the Control Machine did not answer 301: "
        f"{http_probe.get('error') or http.get('stderr') or 'the probe printed no report'}",
    )
    location = str((http_probe.get("headers") or {}).get("location") or "")
    require(
        case_id,
        location.startswith("https://"),
        f"the plaintext vhost answered 301 without an https Location: {location!r}",
    )

    node = _master_access_path("Control Machine", "node", control, case_id)
    require(
        case_id,
        node["outcome"] != "CONNECTED",
        f"the Control Machine reached the local node port {denial.NODE_PORT} at "
        f"{node['address']}, so the port the All-in-One install isolates is published",
    )
    require(
        case_id,
        node["outcome"] in ("REFUSED", "TIMEOUT"),
        f"the Control Machine's attempt on the node port ended "
        f"{node['outcome'] or 'without a verdict'} ({node['detail'] or 'no detail'}), which is "
        "neither a rule nor a dropped packet",
    )

    panel = _master_access_path("Control Machine", "panel-api", control, case_id)
    require(
        case_id,
        panel["outcome"] == "TIMEOUT",
        f"the Control Machine's attempt on the panel API port {denial.PANEL_API_PORT} ended "
        f"{panel['outcome'] or 'without a verdict'}: an answered port publishes the management "
        "interface, and a refusal would mean the port has no socket on that address rather than "
        "the default policy dropping the packet",
    )

    published = facts["origins"][ORIGIN_PUBLISHED]
    served = _master_access_path("the published address", "https", published, case_id)
    require(
        case_id,
        served["outcome"] == "CONNECTED",
        f"the published address {served['address']} could not reach the HTTPS port "
        f"({served['outcome'] or 'without a verdict'}): {served['detail'] or 'no detail'}",
    )
    withheld = _master_access_path("the published address", "node", published, case_id)
    require(
        case_id,
        withheld["outcome"] != "CONNECTED",
        f"the published address {withheld['address']} reached the local node port "
        f"{denial.NODE_PORT}, so publishing the address widened the rule set",
    )

    local = facts["origins"][ORIGIN_LOCAL]
    for label, port in (
        ("https", denial.HTTPS_PORT),
        ("node", denial.NODE_PORT),
        ("panel-api", denial.PANEL_API_PORT),
    ):
        entry = _master_access_path("host", label, local, case_id)
        require(
            case_id,
            entry["outcome"] == "CONNECTED",
            f"the Master could not reach {label} on {port} over loopback "
            f"({entry['outcome'] or 'without a verdict'}): {entry['detail'] or 'no detail'}; the "
            "refusals above would then say the service is down, not that the source was denied",
        )

    moved: Dict[int, int] = {}
    for port in (denial.SSH_PORT, denial.HTTP_PORT, denial.HTTPS_PORT, denial.NODE_PORT,
                 denial.PANEL_API_PORT):
        before_packets = denial.packets_for(before, port)
        after_packets = denial.packets_for(after, port)
        moved[port] = after_packets - before_packets
        require(
            case_id,
            after_packets > before_packets,
            f"the Master's rule for port {port} counted no packet while this case ran "
            f"({before_packets} -> {after_packets}), so the attempts above did not traverse the "
            "rule set the install wrote",
        )
    # The panel API port is dropped by its own rule (the contract requires an
    # explicit deny for every internal port), so the INPUT policy counter need
    # not move for that probe; the rule's own counter above carries the proof.
    # The default incoming policy is still asserted from the policy target.
    policy_moved: Optional[int] = None
    before_policy = before.get("input_policy_packets")
    after_policy = after.get("input_policy_packets")
    if isinstance(before_policy, int) and isinstance(after_policy, int):
        policy_moved = after_policy - before_policy
    require(
        case_id,
        "DROP" in str(before.get("input_policy") or "").upper()
        or "REJECT" in str(before.get("input_policy") or "").upper(),
        f"the INPUT policy is {before.get('input_policy')!r}, so the default incoming is not deny",
    )

    return {
        "input_policy": before["input_policy"],
        "default_incoming": before["default_incoming"],
        "allows": {
            str(port): [entry["line"] for entry in before["allows"][port]]
            for port in FIREWALL_PORTS
        },
        "blocks": {
            str(port): [entry["line"] for entry in before["blocks"][port]]
            for port in FIREWALL_PORTS
        },
        "listeners": {str(port): before["listeners"][port] for port in FIREWALL_PORTS},
        "addresses": facts["addresses"],
        "origins": {
            name: {
                label: {
                    "address": entry.get("address"),
                    "port": entry.get("port"),
                    "outcome": entry.get("outcome"),
                    "elapsed_ms": entry.get("elapsed_ms"),
                    "banner": entry.get("banner"),
                }
                for label, entry in report.items()
                if isinstance(entry, dict)
            }
            for name, report in facts["origins"].items()
        },
        "https_status": https_probe.get("status"),
        "https_tls_version": (https_probe.get("peer") or {}).get("tls_version"),
        "http_status": http_probe.get("status"),
        "http_location": location,
        "packets_moved": {str(port): count for port, count in moved.items()},
        "input_policy_packets_moved": policy_moved,
    }


def case_master_access(product: MultiNodeProduct) -> Dict[str, Any]:
    """FW-03: the Master allows and denies the declared paths, from every origin.

    The Master's own install writes one rule set for the whole host: the
    operator's SSH port, the ACME and HTTPS pair and the default incoming
    policy, plus a block rule for the local node port, which only the Panel
    reaches over loopback. A refusal seen from one place proves nothing about
    that policy — a stopped service, a port that was never bound, and a dropped
    packet all look refused from far away — so the case attempts every path with
    a real TCP connection from the Control Machine, from the run's published
    address, and from the host itself, and requires the Master's rule counters
    to have counted those attempts.
    """
    return master_access_contract(
        master_access_facts(product, MASTER_ACCESS_CASE_ID), MASTER_ACCESS_CASE_ID,
    )


def ipv6_facts(product: MultiNodeProduct, case_id: str) -> Dict[str, Any]:
    """Both roles' IPv6 declarations, and what the Master's v6 sockets answer.

    The Master runs with its IPv6 stack switched on, the Worker without one, and
    the product was installed on both after that was settled — so each role's own
    surfaces say which branch its install took. The Master's v6 sockets are then
    dialled for real from the host itself: an internal port that answers there is
    published, and one that is refused has no v6 socket at all, which is a
    different observation from a packet the v6 rules dropped.
    """
    host = product.require_worker()
    ports = FIREWALL_PORTS
    master = denial.host_firewall(product.podman, host.target_name, ports)
    require(
        case_id,
        master.get("chain_returncode") == 0,
        f"the Master's IPv4 rules could not be read (exit {master.get('chain_returncode')}): "
        f"{master.get('error') or master.get('detail') or 'no output'}",
    )
    worker = denial.host_firewall(product.podman, host.worker_name, ports)
    require(
        case_id,
        worker.get("chain_returncode") == 0,
        f"the Worker's IPv4 rules could not be read (exit {worker.get('chain_returncode')}): "
        f"{worker.get('error') or worker.get('detail') or 'no output'}",
    )

    address = host.ipv6_address
    require(
        case_id,
        bool(address),
        "the Master never received an IPv6 address, so this run cannot exercise the product's "
        "enabled branch and would pass by inspecting the disabled one twice",
    )
    attempts = [
        {
            "label": label,
            "address": address,
            "port": port,
            "timeout": IPV6_ATTEMPT_TIMEOUT_SECONDS,
        }
        for label, port in (
            ("https", denial.HTTPS_PORT),
            ("http", denial.HTTP_PORT),
            ("node", denial.NODE_PORT),
            ("panel-api", denial.PANEL_API_PORT),
        )
    ]
    master_paths = denial.tcp_paths(product.podman, host.target_name, attempts)
    require(
        case_id,
        any(key not in ("returncode", "detail") for key in master_paths),
        f"the Master's IPv6 probe produced no report (exit {master_paths.get('returncode')}): "
        f"{master_paths.get('detail') or 'no output'}",
    )
    worker_paths = denial.tcp_paths(
        product.podman,
        host.worker_name,
        [{
            "label": "ssh-port",
            "address": "::1",
            "port": denial.SSH_PORT,
            "timeout": IPV6_ATTEMPT_TIMEOUT_SECONDS,
        }],
    )
    require(
        case_id,
        any(key not in ("returncode", "detail") for key in worker_paths),
        f"the Worker's IPv6 probe produced no report (exit {worker_paths.get('returncode')}): "
        f"{worker_paths.get('detail') or 'no output'}",
    )
    return {
        "master": master,
        "worker": worker,
        "address": address,
        "master_paths": master_paths,
        "worker_paths": worker_paths,
        # Whatever the case proves, it cannot prove this: the run network is
        # IPv4-only, so there is no IPv6 origin to probe from and no AAAA record
        # to route. Saying so in the evidence is cheaper than letting a reader
        # assume the Control Machine half was measured.
        "limitation": {
            "status": "NOT_APPLICABLE",
            "reason": (
                "the run network carries IPv4 only, so no IPv6 origin and no AAAA routing exist "
                "for the Control Machine probe; a real external IPv6 source is live-only. The "
                "remaining v6 attempts are self-connects from the Master itself, which "
                "ufw-before-input accepts on `-i lo` before any user rule runs: they can show "
                "that a socket exists, never that other peers could reach it"
            ),
        },
    }


def ipv6_contract(facts: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    """Each role's branch, read back from the surfaces the product writes.

    The Master is the dual-stack host: its kernel has an address, so the install
    must declare ``IPV6=yes``, mirror the same allow/deny decisions onto the v6
    chain, and publish ``[::]`` listeners for exactly the ports it publishes on
    IPv4. The Worker is the IPv4-only host: no address, ``IPV6=no``, no v6 chain,
    no ``[::]`` listener — and its IPv4 rule set is unchanged, which is what makes
    the branch a decision rather than a side effect.
    """
    master, worker = facts["master"], facts["worker"]
    master_v6, worker_v6 = master["ipv6"], worker["ipv6"]
    ports = FIREWALL_PORTS

    require(
        case_id,
        master_v6["kernel_addresses"],
        "the Master reports no address in /proc/net/if_inet6, which is the input the product's "
        "own check reads: the enabled branch was never reachable in this run",
    )
    require(
        case_id,
        not master_v6["kernel_disabled"],
        "the Master's kernel disables IPv6, so its install could not take the enabled branch",
    )
    require(
        case_id,
        master_v6["declared"] == "yes",
        f"the Master has IPv6 but /etc/default/ufw declares "
        f"IPV6={master_v6['declared'] or 'nothing'}: the firewall would not filter v6 traffic at all",
    )
    require(
        case_id,
        master_v6["active"],
        "the Master has no ufw6-user-input chain, so enabling IPv6 left the v6 stack unfiltered "
        "instead of mirroring the rule set onto it",
    )
    for port in IPV6_PUBLISHED_PORTS:
        require(
            case_id,
            denial.open_to_every_source(master_v6, port),
            f"the Master's v6 rules do not open port {port} to every source, so enabling IPv6 "
            f"closed a port its IPv4 rules publish: "
            f"{[entry['line'] for entry in master_v6['allows'][port]]}",
        )
    require(
        case_id,
        not master_v6["allows"][denial.NODE_PORT],
        f"the Master's v6 rules accept the local node port {denial.NODE_PORT}, so the isolation "
        f"the IPv4 rules apply is missing on the v6 stack: "
        f"{[entry['line'] for entry in master_v6['allows'][denial.NODE_PORT]]}",
    )
    require(
        case_id,
        master_v6["blocks"][denial.NODE_PORT],
        f"the Master's v6 rules carry no block for the local node port {denial.NODE_PORT}, so v6 "
        "traffic to it would be answered by the default policy alone rather than by a decision "
        "about that port",
    )
    require(
        case_id,
        not master_v6["allows"][denial.PANEL_API_PORT],
        f"the Master's v6 rules accept the panel API port {denial.PANEL_API_PORT}, so the "
        "management interface is reachable over IPv6",
    )
    for port in (denial.HTTPS_PORT, denial.HTTP_PORT):
        require(
            case_id,
            denial.ipv6_listens_for(master, port),
            f"the Master renders no `listen [::]` for port {port} although the host has IPv6, so "
            "the services it publishes on IPv4 are silently IPv4-only",
        )
    for port in (denial.NODE_PORT, denial.PANEL_API_PORT):
        require(
            case_id,
            not denial.ipv6_listens_for(master, port),
            f"the Master renders a `listen [::]` for the internal port {port}: "
            f"{denial.ipv6_listens_for(master, port)}",
        )
    for port in (denial.HTTPS_PORT, denial.HTTP_PORT):
        addresses = master["listeners"][port]
        require(
            case_id,
            "[::]" in addresses,
            f"the Master binds no wildcard IPv6 socket on port {port} (`ss` reports {addresses}), "
            "so the rendered listener never became a socket an IPv6 peer could reach",
        )
    # Enabling the v6 stack must not have displaced the v4 one: FW-03 measures
    # the same decisions in detail, so this only pins coexistence.
    require(
        case_id,
        denial.open_to_every_source(master, denial.HTTPS_PORT),
        "the Master stopped publishing port 443 on IPv4 once IPv6 was enabled",
    )

    https = _master_access_path("Master", "https", facts["master_paths"], case_id)
    require(
        case_id,
        https["outcome"] == "CONNECTED",
        f"[{facts['address']}]:{denial.HTTPS_PORT} ended "
        f"{https['outcome'] or 'without a verdict'} ({https['detail'] or 'no detail'}), so the "
        "port the case says is published on IPv6 has no v6 socket",
    )
    http = _master_access_path("Master", "http", facts["master_paths"], case_id)
    require(
        case_id,
        http["outcome"] == "CONNECTED",
        f"[{facts['address']}]:{denial.HTTP_PORT} ended "
        f"{http['outcome'] or 'without a verdict'} ({http['detail'] or 'no detail'}), so the ACME "
        "path the product publishes on IPv4 is unreachable over IPv6",
    )
    # The panel API is bound to loopback on IPv4 and must not gain a v6 socket:
    # nothing else on the host answers that port, so a refused attempt is a real
    # absence rather than a filtered packet, and a timeout is not the same
    # observation.
    panel_api = _master_access_path("Master", "panel-api", facts["master_paths"], case_id)
    require(
        case_id,
        panel_api["outcome"] in ("REFUSED", "UNREACHABLE"),
        f"the panel API port {denial.PANEL_API_PORT} over IPv6 ended "
        f"{panel_api['outcome'] or 'without a verdict'} ({panel_api['detail'] or 'no detail'}): a "
        "timeout would mean the v6 rule set dropped a packet, while the port simply having no v6 "
        "socket is what keeps it unpublished",
    )
    # The node port is a local service and stays one on both families: on IPv4 it
    # listens on a wildcard address too and only UFW keeps it private. The v6
    # half therefore has to be proven by the rule set, never by a self-connect —
    # ufw-before-input accepts `-i lo` before any user rule runs, so dialling
    # ::1 from the host itself always succeeds whenever a socket exists.
    _master_access_path("Master", "node", facts["master_paths"], case_id)
    require(
        case_id,
        any(entry["source"] == "" for entry in master_v6["blocks"][denial.NODE_PORT]),
        f"the Master's v6 block for the node port {denial.NODE_PORT} only covers a named source, "
        "so it does not keep the port off the network: "
        f"{[entry['line'] for entry in master_v6['blocks'][denial.NODE_PORT]]}",
    )
    require(
        case_id,
        worker_v6["kernel_disabled"],
        "the Worker's kernel does not disable IPv6, so this run has no IPv4-only host and the "
        "product's disabled branch was never exercised",
    )
    require(
        case_id,
        not worker_v6["kernel_addresses"],
        f"the Worker reports IPv6 addresses {worker_v6['kernel_addresses']}, so it is not the "
        "IPv4-only host this case measures",
    )
    require(
        case_id,
        worker_v6["declared"] == "no",
        f"the Worker has no IPv6 but /etc/default/ufw declares "
        f"IPV6={worker_v6['declared'] or 'nothing'}, so the install misread the host",
    )
    require(
        case_id,
        not worker_v6["active"],
        "the Worker carries a ufw6-user-input chain although its host has no IPv6",
    )
    for port in ports:
        require(
            case_id,
            not worker_v6["allows"][port] and not worker_v6["blocks"][port],
            f"the Worker's v6 rules name port {port} although the host has no IPv6: "
            f"{[entry['line'] for entry in worker_v6['allows'][port] + worker_v6['blocks'][port]]}",
        )
    require(
        case_id,
        not worker_v6["listens"],
        f"the Worker renders `listen [::]` entries although its host has no IPv6: "
        f"{worker_v6['listens']}",
    )
    for port in IPV6_PUBLISHED_PORTS:
        require(
            case_id,
            denial.open_to_every_source(worker, port),
            f"the Worker stopped publishing port {port} on IPv4 in its IPv4-only branch: "
            f"{[entry['line'] for entry in worker['allows'][port]]}",
        )
    require(
        case_id,
        worker["allows"][denial.NODE_PORT],
        f"the Worker's IPv4 rules carry no allow for the control port {denial.NODE_PORT} from the "
        "Master, so the IPv4-only branch is not the shape FW-01 measures",
    )
    require(
        case_id,
        not denial.open_to_every_source(worker, denial.NODE_PORT),
        f"the Worker's IPv4 rules open the control port {denial.NODE_PORT} to every source",
    )
    ssh = _master_access_path("Worker", "ssh-port", facts["worker_paths"], case_id)
    require(
        case_id,
        ssh["outcome"] == "UNREACHABLE",
        f"the Worker's attempt on its own SSH port over IPv6 ended "
        f"{ssh['outcome'] or 'without a verdict'} ({ssh['detail'] or 'no detail'}): on a host "
        "where the stack is absent the attempt has to fail before it can be filtered, which is "
        "how a reader tells 'no IPv6' from 'IPv6 blocked'",
    )

    def paths(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        return {
            label: {
                "address": entry.get("address"),
                "port": entry.get("port"),
                "outcome": entry.get("outcome"),
                "elapsed_ms": entry.get("elapsed_ms"),
                "detail": entry.get("detail"),
            }
            for label, entry in report.items()
            if isinstance(entry, dict)
        }

    def rules(facts_one: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "allows": {
                str(port): [entry["line"] for entry in facts_one["allows"][port]]
                for port in ports
            },
            "blocks": {
                str(port): [entry["line"] for entry in facts_one["blocks"][port]]
                for port in ports
            },
        }

    return {
        "address": facts["address"],
        "master": {
            "kernel_addresses": master_v6["kernel_addresses"],
            "kernel_disabled": master_v6["kernel_disabled"],
            "declared": master_v6["declared"],
            "v6_chain": master_v6["active"],
            "v6_rules": rules(master_v6),
            "v6_listens": master_v6["listens"],
            "v4_rules": rules(master),
            "v4_listeners": {str(port): master["listeners"][port] for port in ports},
            "paths": paths(facts["master_paths"]),
        },
        "worker": {
            "kernel_addresses": worker_v6["kernel_addresses"],
            "kernel_disabled": worker_v6["kernel_disabled"],
            "declared": worker_v6["declared"],
            "v6_chain": worker_v6["active"],
            "v6_rules": rules(worker_v6),
            "v6_listens": worker_v6["listens"],
            "v4_rules": rules(worker),
            "paths": paths(facts["worker_paths"]),
        },
        "limitation": facts["limitation"],
    }


def case_ipv6_policy(product: MultiNodeProduct) -> Dict[str, Any]:
    """FW-04: both IPv6 branches the product can take, on hosts that force each one.

    The product never asks whether IPv6 should be filtered; it reads the kernel
    and either publishes ``[::]`` listeners and mirrors its rules onto ip6tables,
    or leaves the v6 stack alone. A run that only ever installs on an IPv4 host
    proves the second branch and calls it IPv6 support. So the Master's IPv6
    stack is switched on before the install, the Worker is pinned to an IPv4-only
    host, and the case reads each role's decision back from where the product
    wrote it: ``/etc/default/ufw``, the v6 chain, the rendered listeners and the
    wildcard sockets they became, and a real connection to each port.
    """
    return ipv6_contract(ipv6_facts(product, IPV6_CASE_ID), IPV6_CASE_ID)


def case_cluster_hosts(product: MultiNodeProduct) -> Dict[str, Any]:
    """CLUS-01: every Host names one node, one of its inbounds, and the pinned fingerprint.

    The Host records are what a client is told to dial, so a host total proves
    nothing: a host can exist, carry a fingerprint, and still name another
    node's inbound. Each record must therefore name exactly one node, publish an
    inbound that node's profile actually carries, and keep the uTLS fingerprint
    the product pins for both the REALITY and TLS transports.
    """
    product.require_worker()
    cluster = product.cluster_facts("CLUS-01")
    hosts = cluster.get("hosts") or {}
    require(
        "CLUS-01",
        hosts.get("status") == 200,
        f"GET /api/hosts returned {hosts.get('status')!r}",
    )
    records = hosts.get("records") or []
    nodes = {
        record.get("uuid"): record
        for record in (cluster.get("nodes") or {}).get("records") or []
    }
    expected = product.expected_inbound_total
    require(
        "CLUS-01",
        len(records) == expected,
        f"the Panel publishes {len(records)} hosts, expected {expected} for the "
        f"{product.combination} Vision configuration",
    )
    per_node: Dict[str, int] = {}
    for record in records:
        remark = record.get("remark")
        references = record.get("nodes") or []
        require(
            "CLUS-01",
            len(references) == 1,
            f"host {remark!r} references {len(references)} nodes instead of exactly one",
        )
        node = nodes.get(references[0])
        require(
            "CLUS-01",
            node is not None,
            f"host {remark!r} references a node that GET /api/nodes does not list",
        )
        require(
            "CLUS-01",
            record.get("inbound") in (node.get("inbounds") or []),
            f"host {remark!r} publishes an inbound that is not among the inbounds "
            f"{node.get('name')!r} runs, so its clients would be dialled at a "
            f"transport that node does not serve",
        )
        require(
            "CLUS-01",
            record.get("profile") == node.get("profile"),
            f"host {remark!r} belongs to a profile its node {node.get('name')!r} "
            f"does not run",
        )
        name = str(node.get("name") or "")
        per_node[name] = per_node.get(name, 0) + 1

    require(
        "CLUS-01",
        set(per_node) == {LOCAL_NODE_NAME, topology.WORKER_NODE_NAME},
        f"the published hosts cover {sorted(per_node)} instead of both nodes",
    )
    for name, expected_count in (
        (LOCAL_NODE_NAME, product.master_inbound_count),
        (topology.WORKER_NODE_NAME, product.worker_inbound_count),
    ):
        require(
            "CLUS-01",
            per_node.get(name) == expected_count,
            f"{per_node.get(name)!r} hosts reference {name!r}, expected one per "
            f"active inbound ({expected_count})",
        )

    # Native Hysteria2 Host records intentionally carry no uTLS fingerprint
    # (null/empty); REALITY and TLS-over-TCP Host records pin the fleet preset.
    fingerprints = sorted({
        str(record.get("fingerprint") or "")
        for record in records
        if record.get("fingerprint")
    })
    require(
        "CLUS-01",
        fingerprints == [aio.EXPECTED_FINGERPRINT],
        f"the published hosts carry fingerprints {fingerprints} instead of the "
        f"pinned {aio.EXPECTED_FINGERPRINT!r}",
    )
    layers = sorted({str(record.get("security_layer") or "") for record in records})
    require(
        "CLUS-01",
        {"DEFAULT", "TLS"}.issubset(set(layers)),
        f"the published hosts carry security layers {layers}; the REALITY and TLS "
        f"hosts must both exist for the pinned fingerprint to cover both classes",
    )
    return {
        "host_count": len(records),
        "hosts_per_node": per_node,
        "fingerprints": fingerprints,
        "security_layers": layers,
    }


def case_cluster_squad(product: MultiNodeProduct) -> Dict[str, Any]:
    """CLUS-02: the MVP squad grants exactly the inbounds the two nodes carry.

    A squad that omits an inbound hands a client a subscription that cannot
    reach that transport; a squad that repeats one hands out a duplicate entry.
    Only set equality against the node records catches both, and the comparison
    is against the Panel's own node inventory rather than the matrix, so a
    provisioning defect cannot be signed off by the plan that caused it.
    """
    product.require_worker()
    cluster = product.cluster_facts("CLUS-02")
    squad = cluster.get("squad") or {}
    require(
        "CLUS-02",
        squad.get("status") == 200,
        f"GET /api/internal-squads returned {squad.get('status')!r}",
    )
    require(
        "CLUS-02",
        squad.get("mvp_present"),
        f"the Panel lists no {squad.get('name')!r} squad, so no client could be granted "
        f"the provisioned inbounds through it",
    )
    nodes = (cluster.get("nodes") or {}).get("records") or []
    require(
        "CLUS-02",
        len(nodes) == 2,
        f"the squad comparison needs both nodes and the Panel reports {len(nodes)}",
    )
    expected = sorted({value for node in nodes for value in node.get("inbounds") or []})
    granted = squad.get("inbounds") or []
    duplicates = sorted({
        value for value in granted if granted.count(value) > 1
    })
    require(
        "CLUS-02",
        not duplicates,
        f"the squad grants {len(duplicates)} inbound(s) more than once "
        f"({duplicates}), so a client would receive duplicate proxy entries",
    )
    require(
        "CLUS-02",
        sorted(granted) == expected,
        f"the squad's inbound set differs from the inbounds the two nodes run: "
        f"missing {sorted(set(expected) - set(granted))}, "
        f"extra {sorted(set(granted) - set(expected))}",
    )
    require(
        "CLUS-02",
        len(granted) == product.expected_inbound_total,
        f"the squad grants {len(granted)} inbounds, expected "
        f"{product.expected_inbound_total} for the {product.combination} Vision "
        f"configuration",
    )
    return {
        "squad": squad.get("name"),
        "granted_inbound_count": len(granted),
        "unique_granted_inbound_count": len(set(granted)),
        "node_inbound_count": len(expected),
    }


def case_cluster_nodes(product: MultiNodeProduct) -> Dict[str, Any]:
    """CLUS-03: two nodes, each on its own profile and its own dial address.

    The Worker exists for clients to be pointed at it, so the case separates the
    two addresses the product maintains: the Panel reaches the Worker on its Node
    API address (the run-network IP), while a client dials it on the Worker's own
    VPN domain. Two profiles have to expand into loadable configs, because a node
    attached to an unexpandable profile is registered but unusable.
    """
    host = product.require_worker()
    cluster = product.cluster_facts("CLUS-03")

    nodes_section = cluster.get("nodes") or {}
    require(
        "CLUS-03",
        nodes_section.get("status") == 200,
        f"GET /api/nodes returned {nodes_section.get('status')!r}",
    )
    records = nodes_section.get("records") or []
    require(
        "CLUS-03",
        len(records) == 2,
        f"the Panel reports {len(records)} nodes instead of the Master and the Worker",
    )
    by_name = {str(record.get("name") or ""): record for record in records}
    require(
        "CLUS-03",
        set(by_name) == {LOCAL_NODE_NAME, topology.WORKER_NODE_NAME},
        f"the Panel reports nodes {sorted(by_name)} instead of "
        f"{sorted({LOCAL_NODE_NAME, topology.WORKER_NODE_NAME})}",
    )
    local = by_name[LOCAL_NODE_NAME]
    worker = by_name[topology.WORKER_NODE_NAME]
    require(
        "CLUS-03",
        (local.get("address"), local.get("port")) == ("127.0.0.1", NODE_PORT),
        f"the Master node is registered at {local.get('address')!r}:{local.get('port')!r} "
        f"instead of 127.0.0.1:{NODE_PORT}",
    )
    require(
        "CLUS-03",
        (worker.get("address"), worker.get("port")) == (host.plan.worker_ip, NODE_PORT),
        f"the Worker's Node API address is {worker.get('address')!r}:{worker.get('port')!r} "
        f"instead of {host.plan.worker_ip}:{NODE_PORT}",
    )
    for record, expected_count in (
        (local, product.master_inbound_count),
        (worker, product.worker_inbound_count),
    ):
        inbounds = record.get("inbounds") or []
        require(
            "CLUS-03",
            len(inbounds) == expected_count,
            f"{record.get('name')!r} runs {len(inbounds)} active inbounds, expected "
            f"{expected_count}",
        )
        require(
            "CLUS-03",
            len(set(inbounds)) == len(inbounds),
            f"{record.get('name')!r} lists the same inbound UUID more than once",
        )
    require(
        "CLUS-03",
        not set(local.get("inbounds") or []) & set(worker.get("inbounds") or []),
        "the two nodes share an inbound UUID, so a host cannot be attributed to one of them",
    )

    profiles_section = cluster.get("profiles") or {}
    require(
        "CLUS-03",
        profiles_section.get("status") == 200,
        f"GET /api/config-profiles returned {profiles_section.get('status')!r}",
    )
    profiles = profiles_section.get("records") or []
    require(
        "CLUS-03",
        len(profiles) == 2,
        f"the Panel reports {len(profiles)} config profiles instead of one per node",
    )
    require(
        "CLUS-03",
        len({profile.get("uuid") for profile in profiles}) == 2,
        "the two nodes are not attached to two distinct config profiles",
    )
    for record in (local, worker):
        profile = next(
            (candidate for candidate in profiles
             if candidate.get("uuid") == record.get("profile")),
            None,
        )
        require(
            "CLUS-03",
            profile is not None,
            f"node {record.get('name')!r} runs a profile GET /api/config-profiles does not list",
        )
        require(
            "CLUS-03",
            sorted(profile.get("inbounds") or []) == sorted(record.get("inbounds") or []),
            f"the profile of {record.get('name')!r} declares different inbounds than the "
            f"node runs, so the node would serve a different set than the Panel publishes",
        )
        computed = profile.get("computed") or {}
        require(
            "CLUS-03",
            computed.get("status") == 200,
            f"the computed config of {record.get('name')!r}'s profile returned "
            f"{computed.get('status')!r}",
        )
        require(
            "CLUS-03",
            computed.get("parsed") is True,
            f"the computed config of {record.get('name')!r}'s profile is not valid JSON",
        )
        require(
            "CLUS-03",
            computed.get("inbound_count") == len(profile.get("inbounds") or []),
            f"the computed config of {record.get('name')!r}'s profile expands "
            f"{computed.get('inbound_count')!r} inbounds for "
            f"{len(profile.get('inbounds') or [])} declared ones",
        )
        require(
            "CLUS-03",
            int(computed.get("outbound_count") or 0) > 0,
            f"the computed config of {record.get('name')!r}'s profile carries no outbounds",
        )

    hosts = (cluster.get("hosts") or {}).get("records") or []
    worker_hosts = [
        record for record in hosts if worker.get("uuid") in (record.get("nodes") or [])
    ]
    require(
        "CLUS-03",
        worker_hosts,
        "no published host references the Worker, so no client could be pointed at it",
    )
    vpn_addresses = {host.worker_domain}
    if product.worker_vision:
        vpn_addresses.add(host.worker_vision_domain)
    stray = sorted({
        str(record.get("address") or "")
        for record in worker_hosts
        if record.get("address") not in vpn_addresses
    })
    require(
        "CLUS-03",
        not stray,
        f"the Worker's hosts dial {stray} instead of the Worker's own VPN address "
        f"{sorted(vpn_addresses)}",
    )
    reality = [
        record for record in worker_hosts
        if record.get("security_layer") == "DEFAULT"
    ]
    require(
        "CLUS-03",
        reality,
        "the Worker publishes no REALITY host, so its VPN client address cannot be checked",
    )
    require(
        "CLUS-03",
        all(record.get("address") == host.worker_domain for record in reality),
        f"the Worker's REALITY host does not dial {host.worker_domain!r}; observed "
        f"{sorted({str(record.get('address') or '') for record in reality})}",
    )
    return {
        "nodes": sorted(by_name),
        "node_addresses": {
            name: f"{record.get('address')}:{record.get('port')}"
            for name, record in by_name.items()
        },
        "inbounds_per_node": {
            name: len(record.get("inbounds") or []) for name, record in by_name.items()
        },
        "profile_count": len(profiles),
        "worker_vpn_addresses": sorted(vpn_addresses),
        "worker_host_count": len(worker_hosts),
    }


def case_worker_state(product: MultiNodeProduct) -> Dict[str, Any]:
    """WRK-05: the Worker's own health report is what the Panel records about it.

    The Panel does not invent a node's version strings; they arrive over that
    node's heartbeat. Reading the same binary and the same core on the Worker is
    what turns the registry entry into a fact. And a connected node whose latest
    config was rejected is not healthy, which is exactly what the registry's
    status message says and a connection count cannot.
    """
    product.require_worker()
    record = product.wait_for_worker_report(WORKER_STATE_CASE_ID)
    state = record.get("state") or {}
    versions = record.get("versions") or {}
    require(
        WORKER_STATE_CASE_ID,
        record.get("connected") is True,
        f"the Panel does not report {topology.WORKER_NODE_NAME!r} as connected",
    )
    require(
        WORKER_STATE_CASE_ID,
        state.get("disabled") is not True,
        "the Panel holds the Worker disabled, so it is registered but not serving",
    )
    require(
        WORKER_STATE_CASE_ID,
        state.get("connecting") is not True,
        f"the Panel still reports the Worker as connecting after {NODE_ADD_CASE_ID}",
    )
    require(
        WORKER_STATE_CASE_ID,
        not state.get("status_message"),
        f"the Panel records a node status message {state.get('status_message')!r}, "
        f"which is how it reports a config the node refused to load",
    )
    require(
        WORKER_STATE_CASE_ID,
        str(versions.get("node_type") or "").lower() == "go",
        f"the Panel records the Worker as a {versions.get('node_type')!r} node",
    )

    facts = product.worker_state(WORKER_STATE_CASE_ID)
    binary = facts.get("binary") or {}
    require(
        WORKER_STATE_CASE_ID,
        binary.get("executable") is True,
        f"the Worker has no executable node binary at {binary.get('path') or 'the node path'}",
    )
    version_command = facts.get("version") or {}
    version = parse_node_version(version_command.get("stdout") or "")
    require(
        WORKER_STATE_CASE_ID,
        version_command.get("returncode") == 0 and bool(version),
        f"`gowave-node version` on the Worker exited {version_command.get('returncode')} "
        f"and printed {(version_command.get('stdout') or '').strip()[:200]!r}",
    )
    require(
        WORKER_STATE_CASE_ID,
        version_number(version) == version_number(versions.get("node")),
        f"the Worker binary reports {version!r} while the Panel records "
        f"{versions.get('node')!r}",
    )
    requested = matrix_data.product(product.matrix).get("node_version", "")
    if requested and requested.lower() != "latest":
        require(
            WORKER_STATE_CASE_ID,
            version_number(version) == version_number(requested),
            f"the Worker runs {version!r} although this deployment configured {requested!r}",
        )

    status_command = facts.get("status") or {}
    status = parse_node_status(status_command.get("stdout") or "")
    require(
        WORKER_STATE_CASE_ID,
        status_command.get("returncode") == 0 and status["daemon_running"],
        f"`gowave-node status` on the Worker reports "
        f"{status.get('daemon') or 'no daemon line'!r}; exit {status_command.get('returncode')}",
    )
    core = status.get("core") or ""
    require(
        WORKER_STATE_CASE_ID,
        bool(core) and "NOT FOUND" not in core.upper(),
        f"`gowave-node status` on the Worker reports no Xray core: {core!r}",
    )
    panel_xray = versions.get("xray") or ""
    require(
        WORKER_STATE_CASE_ID,
        bool(panel_xray) and version_number(core) == version_number(panel_xray),
        f"the Worker's core reports {core!r} while the Panel records {panel_xray!r}",
    )
    xray_pin = matrix_data.product(product.matrix).get("xray_version", "")
    require(
        WORKER_STATE_CASE_ID,
        output_matches_expected_version(core, xray_pin),
        f"the Worker's core reports {core!r} while this deployment configured {xray_pin!r}",
    )
    return {
        "worker_version": version,
        "requested_version": requested or "latest",
        "panel_node_version": versions.get("node"),
        "panel_xray_version": panel_xray,
        "core": core,
        "daemon": status.get("daemon"),
        "service": status.get("service"),
        "last_status_change": state.get("last_status_change"),
    }


def case_worker_config(product: MultiNodeProduct) -> Dict[str, Any]:
    """WRK-06: the config the Worker loaded is the one the Panel assigned to it.

    An active-inbound count cannot tell a node serving its own assignment from a
    node serving another's, and it cannot tell whether the latest config was
    applied. So the Worker's applied config — the product's own output — is
    compared to the Panel's declaration field by field, and the permissions that
    keep the REALITY keys and client credentials private are checked with it.
    """
    product.require_worker()
    record = panel_node(
        product.cluster_facts(WORKER_CONFIG_CASE_ID),
        topology.WORKER_NODE_NAME, WORKER_CONFIG_CASE_ID,
    )
    declared = [spec for spec in record.get("inbound_specs") or [] if isinstance(spec, dict)]
    require(
        WORKER_CONFIG_CASE_ID,
        bool(declared),
        f"the Panel declares no inbounds for {topology.WORKER_NODE_NAME!r}",
    )
    require(
        WORKER_CONFIG_CASE_ID,
        len(declared) == product.worker_inbound_count,
        f"the Panel declares {len(declared)} inbounds for the Worker, expected "
        f"{product.worker_inbound_count}",
    )

    facts = product.worker_state(WORKER_CONFIG_CASE_ID)
    paths = facts.get("paths") or {}
    applied = facts.get("applied") or {}
    source = str(applied.get("source") or "")
    require(
        WORKER_CONFIG_CASE_ID,
        source in ("internal", "file"),
        f"the Worker published no applied configuration: "
        f"{(applied.get('error') or 'no reason reported')}",
    )
    require(
        WORKER_CONFIG_CASE_ID,
        applied.get("parsed") is True,
        f"the config the Worker applied is not a JSON object, read from "
        f"{source!r}: {applied.get('error') or 'no reason reported'}",
    )
    inbounds = [entry for entry in applied.get("inbounds") or [] if isinstance(entry, dict)]
    api_config = applied.get("api") or {}
    api = node_api_inbounds(inbounds)
    if has_unix_api(api_config):
        require(
            WORKER_CONFIG_CASE_ID,
            len(api) == 1,
            f"the Worker's config carries {len(api)} {NODE_API_INBOUND_TAG} inbounds "
            f"while its API listens on a unix socket, expected exactly one: the stats "
            f"service the Panel's traffic accounting queries",
        )
        require(
            WORKER_CONFIG_CASE_ID,
            api[0].get("type") == "tunnel"
            and str(api[0].get("listen") or "").startswith(("/", "@")),
            f"the Worker's {NODE_API_INBOUND_TAG} inbound is not a local unix listener: "
            f"protocol {api[0].get('type')!r}, listen {api[0].get('listen')!r}",
        )
    require(
        WORKER_CONFIG_CASE_ID,
        "StatsService" in (api_config.get("services") or []),
        f"the Worker's config exposes no StatsService, so the traffic the Panel bills "
        f"cannot be accounted: {api_config.get('services')!r}",
    )
    serving = serving_inbounds(inbounds)
    require(
        WORKER_CONFIG_CASE_ID,
        len(serving) == len(declared),
        f"the Worker serves {len(serving)} inbounds while the Panel assigned it "
        f"{len(declared)}",
    )
    require(
        WORKER_CONFIG_CASE_ID,
        applied.get("outbound_count", 0) > 0,
        "the config the Worker loaded declares no outbounds",
    )
    expected = {inbound_key(spec) for spec in declared}
    actual = {inbound_key(spec) for spec in serving}
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    require(
        WORKER_CONFIG_CASE_ID,
        not missing and not extra,
        f"the inbounds the Worker loaded differ from the Panel's assignment: "
        f"missing {missing}, unexpected {extra}",
    )

    runtime_mode = (paths.get("runtime_dir") or {}).get("mode")
    config_mode = (paths.get("config") or {}).get("mode")
    discovery_mode = (paths.get("discovery") or {}).get("mode")
    env_mode = (paths.get("env") or {}).get("mode")
    require(
        WORKER_CONFIG_CASE_ID,
        runtime_mode == "0o700",
        f"the Worker's runtime directory is {runtime_mode!r} instead of 0700, so the "
        f"configuration inside it is reachable by other local users",
    )
    # What carries the secret depends on the release, not on the claim: a config
    # file holds the REALITY key material and the client credentials, and the
    # discovery file holds the token that returns that config from the node. Each
    # is private when it exists, and the side that answered is the one checked.
    guarded = (
        ("the applied config", config_mode)
        if source == "file"
        else ("the discovery file that exchanged for the config", discovery_mode)
    )
    require(
        WORKER_CONFIG_CASE_ID,
        guarded[1] == "0o600",
        f"{guarded[0]} is {guarded[1]!r} instead of 0600 although it carries the "
        f"REALITY key material, the client credentials or the token that returns them",
    )
    require(
        WORKER_CONFIG_CASE_ID,
        env_mode == "0o600",
        f"the Worker's settings file is {env_mode!r} instead of 0600",
    )

    options = facts.get("options") or {}
    require(
        WORKER_CONFIG_CASE_ID,
        str(options.get("NODE_PORT")) == str(record.get("port")),
        f"the Worker's settings serve port {options.get('NODE_PORT')!r} while the Panel "
        f"reaches it on {record.get('port')!r}",
    )
    return {
        "declared_inbound_count": len(declared),
        "worker_inbound_count": len(serving),
        "applied_inbound_count": len(inbounds),
        "applied_source": source,
        "api_inbound_tag": api[0].get("tag") if api else "",
        "api_inbound_type": api[0].get("type") if api else "",
        "api_inbound_listen": api[0].get("listen") if api else "",
        "api_services": ",".join(api_config.get("services") or []),
        "inbound_ports": ",".join(sorted({str(entry.get("port")) for entry in serving})),
        "inbound_tags": ",".join(sorted(str(entry.get("tag") or "") for entry in serving)),
        "outbound_count": applied.get("outbound_count"),
        "node_port": options.get("NODE_PORT"),
        "runtime_mode": runtime_mode,
        "config_mode": config_mode,
        "discovery_mode": discovery_mode,
        "env_mode": env_mode,
    }


def case_vision_independence(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-VISION: each node provisions — and lacks — the Vision endpoint on its own.

    The four combinations are launched and counted elsewhere, but a count cannot
    tell one node's configuration from the other's: swapping the two nodes'
    Vision domains leaves every total unchanged. So each node is checked against
    its *own* Vision name — the Panel declaration and host bound to it, the
    certificate lineage, the NGINX stream route and vhost, and the config the
    node applied. The absent configuration is asserted as exactly as the present
    one, so a node that received its neighbour's endpoint fails.
    """
    identity = vision_identity(product.matrix, product.repo)
    port = identity["port"]
    target = "127.0.0.1:{};".format(port)
    cluster = product.cluster_facts(VISION_CASE_ID)

    nodes: Dict[str, Dict[str, Any]] = {}
    for record in (cluster.get("nodes") or {}).get("records") or []:
        if isinstance(record, dict):
            nodes[str(record.get("name") or "")] = record
    hosts = [
        record for record in (cluster.get("hosts") or {}).get("records") or []
        if isinstance(record, dict)
    ]

    planned = (
        ("master", LOCAL_NODE_NAME, topology.VISION_DOMAIN, bool(product.vision)),
        (
            "worker", topology.WORKER_NODE_NAME, topology.WORKER_VISION_DOMAIN,
            bool(product.worker_vision),
        ),
    )
    evidence: Dict[str, Any] = {
        "combination": product.combination,
        "vision_type": identity["type"],
        "vision_internal_port": port,
    }
    declared_counts: Dict[str, int] = {}
    for node, name, domain, enabled in planned:
        record = nodes.get(name)
        require(
            VISION_CASE_ID,
            isinstance(record, dict),
            f"the Panel reports no node {name!r}; observed {sorted(nodes)}",
        )
        specs = [spec for spec in record.get("inbound_specs") or [] if isinstance(spec, dict)]
        declared_counts[name] = len(specs)
        declared = [spec for spec in specs if vision_matches(spec, identity)]
        digests = [
            digest
            for digest, spec in zip(record.get("inbounds") or [], specs)
            if vision_matches(spec, identity) and digest
        ]
        # Hosts reference their node by the digest the node record carries, not
        # by name, so the relation is proven the way the Panel stores it.
        uuid = str(record.get("uuid") or "")
        vision_hosts = [
            host for host in hosts
            if uuid and uuid in (host.get("nodes") or [])
            and domain in (host.get("address"), host.get("sni"))
        ]

        facts = product.node_vision_facts(VISION_CASE_ID, node, domain, port)
        certificate = facts.get("certificate") or {}
        routing = facts.get("nginx") or {}
        applied = facts.get("applied") or {}
        require(
            VISION_CASE_ID,
            applied.get("parsed") is True,
            f"the {node} node published no parseable applied config "
            f"({applied.get('error') or 'no reason reported'}), so the inbounds it "
            f"serves cannot be observed",
        )
        loaded = [entry for entry in applied.get("inbounds") or [] if isinstance(entry, dict)]
        loaded_vision = [entry for entry in loaded if vision_matches(entry, identity)]
        routes = [route for route in routing.get("stream_routes") or [] if isinstance(route, dict)]
        targets = list(routing.get("stream_vision_targets") or [])
        vhosts = list(routing.get("vhost_files") or [])
        named = list(routing.get("vision_named_files") or [])

        evidence[f"{node}_domain"] = domain
        evidence[f"{node}_vision_enabled"] = enabled
        evidence[f"{node}_declared_vision_inbounds"] = len(declared)
        evidence[f"{node}_vision_hosts"] = len(vision_hosts)
        evidence[f"{node}_certificate"] = bool(certificate.get("present"))
        evidence[f"{node}_renewal_server"] = str(certificate.get("renewal_server") or "")
        evidence[f"{node}_stream_routes"] = ",".join(
            str(route.get("file") or "") for route in routes
        )
        evidence[f"{node}_vhosts"] = ",".join(vhosts)
        evidence[f"{node}_applied_inbounds"] = len(loaded)
        evidence[f"{node}_applied_config_source"] = str(applied.get("source") or "")
        evidence[f"{node}_applied_vision_inbounds"] = len(loaded_vision)

        if enabled:
            require(
                VISION_CASE_ID,
                len(declared) == 1,
                f"the Panel declares {len(declared)} Vision inbounds for {name!r}, "
                f"expected exactly one: {describe_inbounds(specs)}",
            )
            require(
                VISION_CASE_ID,
                len(vision_hosts) == 1,
                f"{name!r} owns {len(vision_hosts)} Panel hosts under the Vision domain "
                f"{domain!r}, expected exactly one",
            )
            host = vision_hosts[0]
            require(
                VISION_CASE_ID,
                len(digests) == 1 and host.get("inbound") == digests[0],
                f"the Panel host under {domain!r} is bound to inbound "
                f"{host.get('inbound')!r} instead of the node's own Vision inbound "
                f"{digests[0] if digests else 'none'!r}",
            )
            observed = (
                host.get("address"), host.get("sni"), str(host.get("port")),
                host.get("security_layer"),
            )
            require(
                VISION_CASE_ID,
                observed == (domain, domain, "443", "TLS"),
                f"the Panel host under {domain!r} publishes {observed} instead of "
                f"{(domain, domain, '443', 'TLS')}",
            )
            require(
                VISION_CASE_ID,
                host.get("disabled") is False,
                f"the Vision host of {name!r} is disabled, so {domain!r} is published "
                f"but unusable",
            )
            require(
                VISION_CASE_ID,
                certificate.get("present") is True,
                f"{node} provisioned no certificate for {domain!r}: {certificate}",
            )
            require(
                VISION_CASE_ID,
                certificate.get("host_ok") is True,
                f"the {node} certificate for {domain!r} does not cover the name: "
                f"{certificate}",
            )
            require(
                VISION_CASE_ID,
                certificate.get("valid") is True,
                f"the {node} certificate for {domain!r} expires within a day: {certificate}",
            )
            require(
                VISION_CASE_ID,
                certificate.get("renewal_server") == acme_fixture.ACME_DIRECTORY_URL,
                f"the {node} renewal config asks {certificate.get('renewal_server')!r} "
                f"instead of this run's ACME directory "
                f"{acme_fixture.ACME_DIRECTORY_URL!r}",
            )
            require(
                VISION_CASE_ID,
                len(routes) == 1 and routes[0].get("target") == target,
                f"{node} routes {domain!r} to "
                f"{[route.get('target') for route in routes]} instead of exactly one "
                f"{target} route",
            )
            require(
                VISION_CASE_ID,
                bool(vhosts),
                f"{node} has no vhost naming {domain!r}, so nothing terminates TLS for "
                f"the domain on that node",
            )
            require(
                VISION_CASE_ID,
                len(loaded_vision) == 1,
                f"the {node} applied config carries {len(loaded_vision)} Vision inbounds "
                f"instead of one: {describe_inbounds(loaded)}",
            )
            continue

        require(
            VISION_CASE_ID,
            not declared,
            f"the Panel declares a Vision inbound for {name!r} although the run did not "
            f"configure one there: {describe_inbounds(declared)}",
        )
        require(
            VISION_CASE_ID,
            not vision_hosts,
            f"the Panel publishes {len(vision_hosts)} hosts under {domain!r} for {name!r} "
            f"although the run did not configure Vision there",
        )
        require(
            VISION_CASE_ID,
            certificate.get("present") is False,
            f"{node} holds a certificate for {domain!r} although the run did not "
            f"configure Vision there: {certificate}",
        )
        require(
            VISION_CASE_ID,
            not routes and not targets,
            f"{node} routes Vision traffic although the run did not configure it: "
            f"domain routes {routes}, {target} routes {targets}",
        )
        require(
            VISION_CASE_ID,
            not vhosts and not named,
            f"{node} keeps Vision vhosts although the run did not configure Vision: "
            f"naming {domain!r} {vhosts}, vision-named files {named}",
        )
        require(
            VISION_CASE_ID,
            not loaded_vision,
            f"the {node} applied config carries a Vision inbound although the run did "
            f"not configure one: {describe_inbounds(loaded_vision)}",
        )

    # The other half of the same sentence is the configuration the run was given:
    # the live runner reads it with the whitelist parser, so this deployment's own
    # names are written as a document and read back. The two optional fields have
    # to survive the reader unchanged — a parser that dropped or merged one would
    # hand preflight a deployment that is not the one the nodes were installed for
    # — and the endpoint total the parser's answer produces has to be the total the
    # Panel declares, which is what links the configuration to the cluster.
    deployment = product.require_worker()
    document = vision_policy.deployment_document(
        panel_domain=deployment.panel_domain,
        reality_domain=deployment.reality_domain,
        worker_domain=deployment.worker_domain,
        worker_reality_domain=deployment.worker_reality_domain,
        master_vision=topology.VISION_DOMAIN if product.vision else None,
        worker_vision=topology.WORKER_VISION_DOMAIN if product.worker_vision else None,
    )
    for node, name, domain, enabled in planned:
        parsed = (
            document.master_vision_domain if node == "master"
            else document.worker_vision_domain
        )
        require(
            VISION_CASE_ID,
            parsed == (domain if enabled else None),
            f"the configuration this run was given carries {node} Vision domain {parsed!r}, "
            f"while {name!r} was installed with {domain if enabled else None!r}",
        )
        evidence[f"parsed_{node}_vision"] = str(parsed or "")

    core = len(matrix_data.inbounds(product.matrix, vision=False))
    parsed_total = (
        2 * core
        + int(bool(document.master_vision_domain))
        + int(bool(document.worker_vision_domain))
    )
    require(
        VISION_CASE_ID,
        parsed_total == product.expected_inbound_total,
        f"the configuration produces {parsed_total} endpoints ({core} per node plus "
        f"{int(bool(document.master_vision_domain))} on the Master and "
        f"{int(bool(document.worker_vision_domain))} on the Worker), while the matrix "
        f"owes {product.expected_inbound_total}",
    )
    declared_total = sum(count for count in declared_counts.values())
    require(
        VISION_CASE_ID,
        declared_total == parsed_total,
        f"the Panel declares {declared_total} endpoints across its nodes, while the "
        f"configuration these nodes were installed from produces {parsed_total}: "
        f"{declared_counts}",
    )
    evidence["endpoint_core_per_node"] = core
    evidence["parsed_endpoint_total"] = parsed_total
    evidence["declared_endpoint_total"] = declared_total
    evidence["declared_inbounds_per_node"] = ",".join(
        f"{name}={count}" for name, count in sorted(declared_counts.items())
    )

    return evidence


def case_matrix(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-MATRIX: the positive cases are exactly the matrix tuples of both nodes.

    The count is an acceptance invariant, not an estimate: each node owes one
    case per inbound it was configured with times every client, so this run owes
    16 tuples with Vision on neither node, 18 with it on one, and 20 on both.
    Four ways the count can drift are each a failure here — the matrix declaring
    a number its own per-node inbounds and clients do not produce, a node that
    ran fewer clients than the matrix names (so one client never traversed it),
    a declared tuple that produced no result or did not pass, and a result
    outside the declared matrix being counted as green.
    """
    product.require_worker()
    data = product.matrix
    # A data-plane client is one that imports a subscription and proxies
    # through an inbound; sing-box reads `/singbox` as a whole configuration and
    # is checked by `sing-box check`, so it never traverses a node's inbound and
    # must not be required to.
    clients = matrix_data.clients(data, data_plane_only=True)
    expected_ids: List[str] = []
    per_node: Dict[str, Dict[str, Any]] = {}
    for node, node_vision in (("master", product.vision), ("worker", product.worker_vision)):
        tuples = matrix_data.tuples(data, node_vision)
        node_ids = [
            matrix_data.case_id(
                data, matrix_data.MULTI_NODE, str(inbound["id"]), client, node=node,
            )
            for inbound, client in tuples
        ]
        node_clients = sorted({client for _inbound, client in tuples})
        require(
            MATRIX_CASE_ID,
            node_clients == sorted(clients),
            f"the {node} node ran {node_clients} instead of every matrix client "
            f"{sorted(clients)}, so a client never had to traverse that node",
        )
        per_node[node] = {
            "inbounds": len({str(inbound["id"]) for inbound, _client in tuples}),
            "clients": node_clients,
            "cases": len(node_ids),
        }
        expected_ids.extend(node_ids)

    declared = product.declared_data_plane
    executed = product.data_plane_results
    declared_count = product.positive_case_count
    require(
        MATRIX_CASE_ID,
        declared_count == len(expected_ids),
        f"the matrix declares {declared_count} positive case(s) for the "
        f"{product.combination} Vision configuration but its own per-node inbounds and "
        f"clients enumerate {len(expected_ids)} tuple(s), so one of the two is unexplained",
    )
    missing = [case_id for case_id in expected_ids if case_id not in declared]
    extra = [case_id for case_id in declared if case_id not in expected_ids]
    require(
        MATRIX_CASE_ID,
        not missing and not extra,
        f"the suite declares {len(declared)} data-plane case(s) that are not the matrix's "
        f"{len(expected_ids)}: missing {missing}, unexplained {extra}",
    )
    not_run = [case_id for case_id in expected_ids if case_id not in executed]
    require(
        MATRIX_CASE_ID,
        not not_run,
        f"{len(not_run)} matrix case(s) produced no result: {', '.join(not_run)}",
    )
    failed = sorted(case_id for case_id, status in executed.items() if status != "PASS")
    require(
        MATRIX_CASE_ID,
        not failed,
        f"{len(failed)} matrix case(s) did not pass: {', '.join(failed)}",
    )
    require(
        MATRIX_CASE_ID,
        len(executed) == declared_count,
        f"{len(executed)} data-plane case(s) ran, but the matrix declares {declared_count} for "
        f"the {product.combination} Vision configuration",
    )
    return {
        "vision": product.combination,
        "inbounds": product.expected_inbound_total,
        "clients": len(clients),
        "per_node": per_node,
        "expected_positive_cases": declared_count,
        "declared_cases": len(declared),
        "executed_cases": len(executed),
        "passed_cases": sum(1 for status in executed.values() if status == "PASS"),
    }


def case_egress(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-EGRESS: every payload is attributable to the node that carried it.

    The source address the endpoint records is the one fact a client cannot
    supply, so a cluster has to prove three things about it: the two nodes have
    distinct egress identities, every matrix payload left from the identity of
    the node its case names, and a direct attempt from either client role is
    refused and recorded as a denial under that role's own address. The last
    check is what gives the first two meaning — a fixture that accepted any
    source would let a client manufacture the evidence the matrix rests on.
    """
    host = product.require_worker()
    master_ip = str(host.plan.data_target_ip)
    worker_ip = str(host.plan.data_worker_ip)
    node_ids = sorted({master_ip, worker_ip})
    require(
        EGRESS_CASE_ID,
        len(node_ids) == 2,
        f"the Master and the Worker share the egress identity {master_ip!r}, so the address "
        "the endpoint records cannot attribute a payload to the node that carried it",
    )

    cases = data_plane_cases(product)
    sources = product.data_plane_sources
    unattributed = [case_id for case_id, _inbound, _client, _node in cases
                    if not sources.get(case_id)]
    require(
        EGRESS_CASE_ID,
        not unattributed,
        f"{len(unattributed)} matrix case(s) left no egress evidence: "
        f"{', '.join(unattributed)}",
    )
    per_node: Dict[str, Dict[str, Any]] = {}
    wrong: List[str] = []
    for case_id, _inbound, _client, node in cases:
        expected = str(host.node_data_ip(node))
        observed = sources.get(case_id, "")
        if observed != expected:
            wrong.append(
                f"{case_id} left from {observed or 'nowhere'} instead of the {node} node "
                f"{expected}"
            )
            continue
        tally = per_node.setdefault(node, {"identity": expected, "cases": 0})
        tally["cases"] += 1
    require(
        EGRESS_CASE_ID,
        not wrong,
        "the matrix payloads were attributed to the wrong node: " + "; ".join(wrong),
    )
    observed_ids = sorted({sources[case_id] for case_id, _inbound, _client, _node in cases})
    require(
        EGRESS_CASE_ID,
        observed_ids == node_ids,
        f"the matrix payloads left from {observed_ids} instead of exactly the two node "
        f"identities {node_ids}",
    )

    vantages = {
        "control": str(host.plan.client_ip),
        "engine": str(host.plan.engine_client_ip),
    }
    denials: Dict[str, Dict[str, Any]] = {}
    payload_sources: set = set()
    denied_sources: set = set()
    for vantage, identity in vantages.items():
        facts = product.direct_egress_facts(vantage)
        require(
            EGRESS_CASE_ID,
            not facts.get("accepted"),
            f"the {vantage} delivered a payload straight at the endpoint, so a client can "
            "manufacture the source evidence the matrix cases rest on",
        )
        require(
            EGRESS_CASE_ID,
            facts.get("status") == 403,
            f"the endpoint answered the {vantage} payload with {facts.get('status')!r} instead "
            f"of refusing it: {facts.get('reason', '')}",
        )
        require(
            EGRESS_CASE_ID,
            not facts.get("recorded"),
            f"the endpoint recorded the {vantage} payload although it refused it",
        )
        require(
            EGRESS_CASE_ID,
            facts.get("denied_recorded"),
            f"the endpoint refused the {vantage} payload without recording the denial, so the "
            "refusal exists only in the response",
        )
        denied_source = str(facts.get("denied_source_ip") or "")
        require(
            EGRESS_CASE_ID,
            denied_source == identity,
            f"the endpoint attributed the refused {vantage} payload to "
            f"{denied_source or 'no source'} instead of the {vantage} vantage {identity}",
        )
        require(
            EGRESS_CASE_ID,
            denied_source not in node_ids,
            f"the endpoint attributed the refused {vantage} payload to the node identity "
            f"{denied_source!r}, so a client attempt is indistinguishable from product traffic",
        )
        allowed = sorted(str(address) for address in facts.get("allowed_sources") or [])
        require(
            EGRESS_CASE_ID,
            allowed == node_ids,
            f"the endpoint accepts payloads from {allowed} instead of exactly the two node "
            f"identities {node_ids}",
        )
        payload_sources.update(str(item) for item in facts.get("payload_sources") or [])
        denied_sources.update(str(item) for item in facts.get("denied_sources") or [])
        denials[vantage] = {
            "identity": identity,
            "status": facts.get("status"),
            "source_ip": denied_source,
            "reason": facts.get("reason", ""),
        }

    require(
        EGRESS_CASE_ID,
        sorted(payload_sources) == node_ids,
        f"the endpoint's own record shows payloads from {sorted(payload_sources)} instead of "
        f"exactly the two node identities {node_ids}",
    )
    require(
        EGRESS_CASE_ID,
        set(vantages.values()) <= denied_sources,
        f"the endpoint recorded denials from {sorted(denied_sources)} instead of the two "
        f"client vantages {sorted(vantages.values())}",
    )
    require(
        EGRESS_CASE_ID,
        not (denied_sources & set(node_ids)),
        f"a node identity {sorted(denied_sources & set(node_ids))} appears among the "
        "endpoint's refusals, so the source allowlist is not the product's own",
    )

    return {
        "master_identity": master_ip,
        "worker_identity": worker_ip,
        "attributed_cases": len(cases),
        "per_node": per_node,
        "payload_sources": sorted(payload_sources),
        "denied_sources": sorted(denied_sources),
        "denials": denials,
    }


def case_nginx_config(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-05: both roles validate their own generated NGINX tree and reload safely.

    A cluster generates two independent configurations — the Master's and the
    Worker's, written by two different scripts — so proving one says nothing about
    the other. Each role runs the full contract against its own server name: the
    tree it generated passes `nginx -t`, a broken snippet in the tree it reads
    makes the product's own deploy hook refuse to reload, and removing the
    snippet makes the same hook reload without replacing the master.
    """
    host = product.require_worker()
    roles = (
        ("master", "the Master", host.target_name, topology.PANEL_DOMAIN),
        ("worker", "the Worker", host.worker_name, host.worker_domain),
    )
    evidence: Dict[str, Any] = {}
    for key, label, container, domain in roles:
        evidence[key] = aio.nginx_config_reload_contract(
            product.podman, container, NGINX_CONFIG_CASE_ID, label, domain,
        )
    return evidence


def case_tls_surface(product: MultiNodeProduct) -> Dict[str, Any]:
    """TLS-01: each role's own certificate is validated by the independent client.

    The Master and the Worker are issued separate lineages by separate scripts
    and terminate TLS for different names, so a certificate read on one says
    nothing about the other. Each role's HTTPS vhost is read on the host that
    generated it, and the handshake is driven from the Control Machine, which
    resolves each name through the fixture zone to the node that serves it.

    The Worker serves its cover site on its own primary name, so `/` answers
    `200` from the same vhost that terminates its transport paths; the
    certificate SAN pin is what proves which role's vhost answered.
    """
    host = product.require_worker()
    return {
        "master": aio.tls_surface_contract(
            product.master, aio.TLS_CASE_ID, "the Master", topology.PANEL_DOMAIN, 200,
            path=product.master.dashboard_path(),
        ),
        "worker": aio.tls_surface_contract(
            product.master, aio.TLS_CASE_ID, "the Worker", host.worker_domain, 200,
            container=host.worker_name,
        ),
    }


def cover_decision_loader(role: str) -> str:
    """The lines that put the Master's own copy of the decision in scope.

    Only the Master carries one, and its copy is sourced from the `modules/nginx.sh`
    its install ships. A Worker has no apex to decide, so asking for its loader is
    an error rather than an empty scope that would silently pass every check.
    """
    if role != "master":
        raise ValueError(f"unknown cover-domain role: {role!r}")
    return f"source {topology.REPO_IN_CONTAINER}/modules/nginx.sh"


def worker_apex_absence_lines() -> str:
    """The Worker's payload must not define the apex decision at all.

    The four functions are the decision itself, so one definition left in the
    payload is a Worker that could still name an apex it cannot validate over
    HTTP-01 from its own port 80. The text read is the installed payload, which is
    what that role actually runs, not a file it never wrote to its disk.
    """
    names = " ".join(shlex.quote(name) for name in COVER_DECISION_FUNCTIONS)
    return (
        f"if [ ! -f {shlex.quote(WORKER_PAYLOAD)} ]; then\n"
        "    printf 'apexfile\\tmissing\\n'\n"
        "fi\n"
        f"for name in {names}; do\n"
        "    if grep -qE \"^${name}\\(\\) \\{\" "
        f"{shlex.quote(WORKER_PAYLOAD)}; then\n"
        "        printf 'apexdef\\t%s\\n' \"$name\"\n"
        "    fi\n"
        "done"
    )


def cover_selection_exports(role: str, apex: str = topology.COVER_APEX) -> str:
    """The documented inputs the Master's install sets for its selected cover.

    A Worker has no cover inputs at all — it owns no apex — so only the Master's
    half gets any environment, and a Worker script that asked for these would be
    testing an install surface the product does not have.
    """
    if role != "master":
        return ""
    return (
        f"export GOWAVE_COVER_DOMAIN={shlex.quote(apex)}\n"
        "export GOWAVE_COVER_WWW=yes"
    )


def cover_decision_script(role: str, domain: str) -> str:
    """The cover decision this role ships, run against the choices it accepts.

    The Master's apex is the name the operator selected, so its table asks the
    same decision once per documented input, with the deployment's own address
    in scope: the selection is echoed back only when it is a hostname that is
    not the Panel and that resolves here.

    The Worker ships no decision at all, so its half reports the absence of one:
    the payload must carry none of the four functions and the role must answer no
    apex question, which is the whole contract a Worker has for this requirement.

    Both runs also report which addresses the role holds, because the product
    only binds the decoy to names that resolve here: a role whose apex points at
    another host keeps a nameless decoy instead of a certificate it cannot issue.
    """
    if role == "master":
        selections = " ".join(
            shlex.quote(selection) for selection in MASTER_COVER_SELECTIONS
        )
        return f"""set -eu
{cover_decision_loader(role)}
server_ip=$(hostname -I 2>/dev/null | awk '{{print $1}}' || true)
for selection in {selections}; do
    apex=$(GOWAVE_COVER_DOMAIN="$selection" GOWAVE_COVER_WWW=yes \\
        cover_domain_for {shlex.quote(domain)} "$server_ip" 2>/dev/null || true)
    reason=$(GOWAVE_COVER_DOMAIN="$selection" GOWAVE_COVER_WWW=yes \\
        cover_domain_for {shlex.quote(domain)} "$server_ip" 2>&1 >/dev/null || true)
    printf 'derived\\t%s\\t%s\\n' "$selection" "$apex"
    printf 'refusals\\t%s\\t%s\\n' "$selection" "$reason"
done
apex=$(GOWAVE_COVER_DOMAIN={shlex.quote(topology.COVER_APEX)} GOWAVE_COVER_WWW=yes \\
    cover_domain_for {shlex.quote(domain)} "$server_ip" 2>/dev/null || true)
printf 'apex\\t%s\\n' "$(getent ahostsv4 "$apex" 2>/dev/null | awk 'NR==1 {{print $1}}' || true)"
hostname -I 2>/dev/null | tr ' ' '\\n' | sed '/^$/d; s/^/self\\t/' || true
"""
    if role != "worker":
        raise ValueError(f"unknown cover-domain role: {role!r}")
    return f"""set -eu
{worker_apex_absence_lines()}
printf 'apex\\t\\n'
"""

def parse_cover_decision(output: str) -> Dict[str, Any]:
    facts: Dict[str, Any] = {
        "derived": {}, "refusals": {}, "apex": "", "self": [], "apexdef": [],
        "apexfile": "",
    }
    for line in output.splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind in ("derived", "refusals") and len(fields) == 3:
            facts[kind][fields[1]] = fields[2]
        elif kind == "apex" and len(fields) >= 2:
            facts["apex"] = fields[1]
        elif kind == "self" and len(fields) >= 2:
            facts["self"].append(fields[1])
        elif kind == "apexdef" and len(fields) >= 2:
            facts["apexdef"].append(fields[1])
        elif kind == "apexfile" and len(fields) >= 2:
            facts["apexfile"] = fields[1]
    return facts


def require_cover_decision(case_id: str, role: str, label: str,
                           facts: Dict[str, Any]) -> None:
    """Each role's table has to come back with exactly the answers it accepts."""
    if role == "master":
        selected = topology.COVER_APEX
        # The selection is only echoed when this host is where it resolves to:
        # the decoy cannot be bound to a name whose HTTP-01 challenge lands on
        # another machine.
        binds = bool(facts["apex"]) and facts["apex"] in facts["self"]
        expected = dict(MASTER_COVER_SELECTIONS)
        if not binds:
            expected[selected] = ""
        require(
            case_id,
            facts["derived"] == expected,
            f"{label} does not tie its cover apex to the selected name: "
            f"{facts['derived']!r} instead of {expected!r}",
        )
        for selection, fragment in MASTER_COVER_REFUSALS.items():
            message = facts["refusals"].get(selection, "")
            require(
                case_id,
                fragment in message,
                f"{label} refuses the selection {selection!r} without saying why: "
                f"{message!r}",
            )
        selected_reason = facts["refusals"].get(selected, "")
        if binds:
            require(
                case_id,
                selected_reason == "",
                f"{label} refuses the apex {selected!r} although it resolves to its "
                f"own {facts['apex']}: {selected_reason!r}",
            )
        else:
            require(
                case_id,
                "resolve" in selected_reason,
                f"{label} drops the apex {selected!r} without naming the records that "
                f"do not resolve here: {selected_reason!r}",
            )
        require(
            case_id,
            facts["refusals"].get("", "") == "",
            f"{label} explains a refusal for a deployment that selected no cover: "
            f"{facts['refusals'].get('', '')!r}",
        )
        return
    derived = facts["derived"]
    require(
        case_id,
        facts["apexfile"] == "",
        f"{label} could not read its installed payload {WORKER_PAYLOAD!r}, so "
        "'no apex function' would be an answer about a missing file",
    )
    require(
        case_id,
        facts["apexdef"] == [],
        f"{label}'s payload still defines the cover-apex decision "
        f"{facts['apexdef']!r}, so this role could name an apex it cannot validate "
        "over HTTP-01 from its own port 80",
    )
    require(
        case_id,
        derived == {} and facts["refusals"] == {} and facts["apex"] == "",
        f"{label} answered a cover-apex question it does not have: apex="
        f"{facts['apex']!r}, derived={derived!r}, refusals={facts['refusals']!r}",
    )


def cover_vhost_names(case_id: str, role: str, path: str, text: str) -> List[str]:
    # The verified alias is its own redirect block, so every server_name line
    # belongs to the cover bindings; reading only the first block would call a
    # correctly bound apex unbound.
    matches = re.findall(r"^[ \t]*server_name[ \t]+([^;]+);", text, re.MULTILINE)
    require(case_id, matches, f"{role}'s cover vhost {path} declares no server_name")
    names: List[str] = []
    for match in matches:
        names.extend(match.split())
    return names


def require_cover_binding(case_id: str, role: str, names: Sequence[str],
                          apex: str, domain: str, resolved: str,
                          own_addresses: Sequence[str]) -> None:
    """The decoy names the apex exactly when this role's own resolver points there."""
    # A first-two-label derivation would name the deployment's own subdomain, so
    # it is checked first: its presence explains the wrong apex better than a
    # missing one does.
    first_two = ".".join(domain.rstrip(".").split(".")[:2])
    for wrong in (first_two, f"www.{first_two}"):
        require(
            case_id,
            wrong not in names,
            f"{role}'s cover vhost carries {wrong!r}, the first-two-label derivation, "
            f"instead of the apex {apex!r}: {list(names)}",
        )
    binds_here = bool(resolved) and resolved in own_addresses
    if binds_here:
        require(
            case_id,
            apex in names and f"www.{apex}" in names,
            f"{role} resolves {apex} to its own {resolved}, so its decoy has to carry "
            f"{apex} and www.{apex}: {list(names)}",
        )
    else:
        require(
            case_id,
            apex not in names and f"www.{apex}" not in names,
            f"{role} does not resolve {apex} to itself ({resolved!r} against "
            f"{list(own_addresses)}), so its decoy must not name names it cannot "
            f"validate over HTTP-01: {list(names)}",
        )


def require_worker_decoy_names(case_id: str, label: str, names: Sequence[str],
                               reality: str) -> None:
    """The Worker's decoy names exactly the camouflage name it renders for.

    A Worker owns no apex, so its camouflage vhost carries no second name: the
    one name it does carry is the camouflage name the site was rendered for, and
    that name is also its REALITY SNI. Anything else here — an apex, its `www`, or
    the first-two-label name a wrong implementation produces — is a name this
    host would have to validate over HTTP-01 from its own port 80 and could not.
    """
    require(
        case_id,
        list(names) == [reality],
        f"{label}'s decoy has to name only its own camouflage name {reality!r}: "
        f"{list(names)}",
    )


def case_cover_derive(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-COVER-DERIVE: no role derives an apex, and neither may invent one.

    The two roles are asked the question their install answers. The Master has a
    decision: its apex is the name the install selected, so its table runs that
    decision once per documented input and its real decoy must carry exactly the
    selected apex when that apex resolves here and neither name when it does not,
    because ACME validates the lineage over port 80 on this machine. The Worker
    has no decision at all: the payload it is installed from must define none of
    the four functions, and its camouflage vhost must carry only the camouflage
    name its site was rendered for — the same name REALITY serves the decoy under.

    Neither role may carry the first-two-label derivation a wrong implementation
    produces, and neither may carry a name it cannot validate from its own host.
    """
    host = product.require_worker()
    roles = (
        ("master", "the Master", host.target_name, topology.PANEL_DOMAIN,
         "/etc/nginx/conf.d/gowave-decoy.conf", topology.COVER_APEX, host.reality_domain),
        ("worker", "the Worker", host.worker_name, host.worker_domain,
         "/etc/nginx/conf.d/gowave-worker-decoy.conf", "", host.worker_reality_domain),
    )
    evidence: Dict[str, Any] = {}
    for key, label, container, domain, path, selected, reality in roles:
        decided = product.podman.exec_bash(
            container, cover_decision_script(key, domain), check=False, timeout=120,
        )
        require(
            COVER_DERIVE_CASE_ID,
            decided.returncode == 0,
            f"{label} could not run its own cover-domain decision: "
            f"{(decided.stderr or '').strip()[-500:]}",
        )
        facts = parse_cover_decision(decided.stdout or "")
        require_cover_decision(COVER_DERIVE_CASE_ID, key, label, facts)

        rendered = product.podman.exec(container, ["cat", path], check=False)
        require(
            COVER_DERIVE_CASE_ID,
            rendered.returncode == 0,
            f"{label} has no decoy vhost at {path}: "
            f"{(rendered.stderr or '').strip()[-500:]}",
        )
        names = cover_vhost_names(COVER_DERIVE_CASE_ID, label, path, rendered.stdout)
        if selected:
            require_cover_binding(COVER_DERIVE_CASE_ID, label, names, selected, domain,
                                  facts["apex"], facts["self"])
            evidence[key] = {
                "deployment_domain": domain,
                "cover_domain": selected,
                "apex_resolved_to": facts["apex"],
                "own_addresses": facts["self"],
                "derived": facts["derived"],
                "refusals": facts["refusals"],
                "vhost": path,
                "server_names": names,
                "cover_names_bound": selected in names,
            }
        else:
            require_worker_decoy_names(COVER_DERIVE_CASE_ID, label, names, reality)
            evidence[key] = {
                "deployment_domain": domain,
                "cover_name": reality,
                "apex_defined": facts["apexdef"],
                "apex_decided": facts["apex"],
                "vhost": path,
                "server_names": names,
            }
    return evidence


def cover_site_script(apex: str) -> str:
    """The Master's own rendering: the brand it derives and every file it ships.

    The public listener is measured separately, from the Control Machine; this
    reads the deployable tree that listener is configured with, so a page served
    from anywhere else cannot be mistaken for the site the product rendered.
    """
    documents = " ".join(shlex.quote(name) for name in COVER_SITE_DOCUMENTS)
    return f"""set -u
{cover_decision_loader("master")}
root={shlex.quote(COVER_SITE_ROOT)}
printf 'brand\\t%s\\t%s\\n' {shlex.quote(apex)} "$(cover_brand_from_domain {shlex.quote(apex)})"
cd "$root" || exit 1
find . -type f | LC_ALL=C sort | while IFS= read -r file; do
    printf 'file\\t%s\\t%s\\t%s\\n' "${{file#./}}" "$(sha256sum "$file" | cut -d' ' -f1)" "$(stat -c '%s' "$file")"
done
for doc in {documents}; do
    [ -f "$doc" ] || continue
    printf 'body\\t%s\\t%s\\n' "$doc" "$(base64 -w0 "$doc")"
done
"""


def parse_cover_site(output: str) -> Dict[str, Any]:
    """The rendered tree one line at a time: brand, files, and document text."""
    facts: Dict[str, Any] = {"brand": "", "files": {}, "bodies": {}}
    for line in output.splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind == "brand" and len(fields) == 3:
            facts["brand"] = fields[2]
        elif kind == "file" and len(fields) == 4:
            facts["files"][fields[1]] = {"sha256": fields[2], "size": int(fields[3] or 0)}
        elif kind == "body" and len(fields) == 3:
            facts["bodies"][fields[1]] = base64.b64decode(fields[2]).decode("utf-8", "replace")
    return facts


def cover_brand_from_apex(apex: str) -> str:
    """The brand the site must carry: the apex's second-to-last label, title-cased.

    Read from the apex rather than from the deployment domain, because the apex
    is the name a visitor sees; a label with hyphens becomes separate words.
    """
    labels = [label for label in apex.rstrip(".").split(".") if label]
    if not labels:
        return ""
    label = labels[-2] if len(labels) >= 3 else labels[0]
    return " ".join(
        word[:1].upper() + word[1:] for word in label.replace("-", " ").split()
    )


def cover_site_path(path: str) -> str:
    """The file NGINX serves for one path under the cover root."""
    rel = path.lstrip("/").split("#", 1)[0].split("?", 1)[0]
    if rel == "" or path.endswith("/"):
        return f"{rel}index.html"
    if "." not in rel.rsplit("/", 1)[-1]:
        return f"{rel}/index.html"
    return rel


def cover_site_links(text: str) -> List[str]:
    """Every same-site path one HTML document points at, in first-seen order."""
    links: List[str] = []
    for match in re.finditer(r'(?:href|src)="([^"]+)"', text):
        target = match.group(1).split("#", 1)[0].split("?", 1)[0]
        if not target.startswith("/") or target == "/" or target in links:
            continue
        links.append(target)
    return links


def cover_site_fetch(case_id: str, host: topology.MultiNodeTopology, apex: str,
                     path: str, verify: bool = True) -> Dict[str, Any]:
    """One fetch of the apex from the independent client, or a failure naming it."""
    report = host.client_http(
        f"https://{apex}{path}", insecure=not verify, timeout=COVER_SITE_PROBE_TIMEOUT_SECONDS,
    )
    probe = report.get("probe") or {}
    require(
        case_id,
        report.get("returncode") == 0 and probe,
        f"GET https://{apex}{path} produced no report (exit {report.get('returncode')}): "
        f"{report.get('stderr') or probe.get('error') or 'the probe printed nothing'}",
    )
    return probe


def require_cover_site_served(case_id: str, host: topology.MultiNodeTopology, apex: str,
                              path: str, document: str, files: Dict[str, Any],
                              expect_type: str = "") -> Dict[str, Any]:
    """One path serves exactly the file the Master rendered, with its own type."""
    require(
        case_id,
        document in files,
        f"{path} resolves to {document}, which the rendered site does not ship: "
        f"{sorted(files)}",
    )
    probe = cover_site_fetch(case_id, host, apex, path)
    require(
        case_id,
        probe.get("status") == 200,
        f"GET {path} on {apex} answered {probe.get('status')} instead of serving {document}",
    )
    require(
        case_id,
        probe.get("body_sha256") == files[document]["sha256"],
        f"GET {path} served a document the Master's {COVER_SITE_ROOT}/{document} does not "
        f"hold ({probe.get('body_sha256')} vs {files[document]['sha256']}), so the public "
        "listener is not serving the site the product rendered",
    )
    content_type = (probe.get("headers") or {}).get("content-type", "")
    if expect_type:
        require(
            case_id,
            content_type.startswith(expect_type),
            f"GET {path} was served as {content_type!r} instead of {expect_type!r}, so it "
            "would not be loaded as the page asks for it",
        )
    return {
        "path": path,
        "document": document,
        "status": probe.get("status"),
        "content_type": content_type,
        "body_sha256": probe.get("body_sha256"),
    }


def case_cover_site(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-COVER-SITE: the apex serves one complete, plausibly branded site.

    A REALITY deployment is looked at before it is talked to, so the page the
    fallback hands out is part of the product surface: it has to be a whole site
    — documents, stylesheet, icons and artwork — branded for the apex rather than
    for whatever the installation happens to be called, with no unsubstituted
    template left in it and nothing that names the panel, its routes or the
    loopback listeners.

    Two halves make that one claim. The Master's own rendered tree is read where
    it sits, and the apex is fetched from the Control Machine over the real
    listener; every served document must be byte for byte the file the Master
    rendered, and every asset the pages point at must be served with the type
    NGINX's mime table gives it. The content is then judged against the rule the
    task states — the brand comes from the apex's second-to-last label — and
    against the shipped derivation, so a page branded by anything else fails.
    """
    case_id = COVER_SITE_CASE_ID
    host = product.require_worker()
    apex = topology.COVER_APEX
    rendered = product.podman.exec_bash(
        host.target_name, cover_site_script(apex), check=False, timeout=120,
    )
    require(
        case_id,
        rendered.returncode == 0,
        "the Master could not read its rendered cover site: "
        f"{(rendered.stderr or '').strip()[-500:]}",
    )
    facts = parse_cover_site(rendered.stdout or "")
    files, bodies = facts["files"], facts["bodies"]

    brand = cover_brand_from_apex(apex)
    require(
        case_id,
        facts["brand"] == brand,
        f"the Master's own derivation for {apex} is {facts['brand']!r} instead of {brand!r}, "
        "so the site is branded from something other than the apex's second-to-last label",
    )
    for suffix in (".html", ".css", ".svg"):
        require(
            case_id,
            any(name.endswith(suffix) for name in files),
            f"the rendered site ships no {suffix} asset: {sorted(files)}",
        )
    absent = [name for name in COVER_SITE_DOCUMENTS if name not in bodies]
    require(
        case_id,
        not absent,
        f"the rendered site is missing {absent} of the template's documents: {sorted(files)}",
    )

    placeholders = sorted(name for name, text in bodies.items() if "{{" in text)
    require(
        case_id,
        not placeholders,
        f"these rendered documents still carry a template placeholder: {placeholders}",
    )
    leaks = {
        name: sorted(token for token in COVER_SITE_LEAKS if token in text.lower())
        for name, text in bodies.items()
    }
    leaks = {name: tokens for name, tokens in leaks.items() if tokens}
    require(
        case_id,
        not leaks,
        f"the cover site names the deployment's own management surface: {leaks}",
    )

    index = bodies["index.html"]
    require(
        case_id,
        f"| {brand}</title>" in index,
        f"the front page is not titled with the brand {brand!r}: "
        f"{index[index.find('<title>'):index.find('</title>') + 8]}",
    )
    require(
        case_id,
        index.count(brand) >= 2,
        f"the brand {brand!r} appears {index.count(brand)} time(s) on the front page, so "
        "the header or footer was not branded",
    )

    served: Dict[str, Any] = {}
    for path in COVER_SITE_PAGES:
        served[path] = require_cover_site_served(
            case_id, host, apex, path, cover_site_path(path), files,
            expect_type="text/html",
        )

    assets: Dict[str, Any] = {}
    links: List[str] = []
    for text in bodies.values():
        links.extend(link for link in cover_site_links(text) if link not in links)
    for link in links:
        document = cover_site_path(link)
        if document in bodies:
            # A page the site ships was already measured with the pages above.
            continue
        assets[link] = require_cover_site_served(
            case_id, host, apex, link, document, files,
            expect_type=COVER_SITE_ASSET_TYPES.get(
                os.path.splitext(document)[1].lower(), "",
            ),
        )
    require(
        case_id,
        any(asset.get("content_type", "").startswith("text/css") for asset in assets.values()),
        f"the site's stylesheet is not served as CSS: {sorted(assets)}",
    )
    require(
        case_id,
        any(asset.get("content_type", "").startswith("image/svg") for asset in assets.values()),
        f"the site's artwork is not served as SVG: {sorted(assets)}",
    )
    return {
        "apex": apex,
        "brand": brand,
        "files": len(files),
        "documents": sorted(bodies),
        "pages": served,
        "assets": assets,
        "placeholders": placeholders,
        "leaks": leaks,
    }


def decoy_cover_decision_script(role: str, domain: str, server_ip: str) -> str:
    """The cover name this role owes a route for, and nothing else.

    The route case only needs to know whether this role owes a cover route, so it
    asks the shipped decision instead of assuming both roles render an apex. The
    Master answers with the apex it selected; the Worker has no decision, so it
    answers with an empty apex and reports any apex function its payload still
    defines — the two facts that make "this role owes no cover route" provable.
    """
    if role == "master":
        return f"""set -u
{cover_decision_loader(role)}
{cover_selection_exports(role)}
apex=$(cover_domain_for {shlex.quote(domain)} {shlex.quote(server_ip)} 2>/dev/null || true)
reason=$(cover_domain_for {shlex.quote(domain)} {shlex.quote(server_ip)} 2>&1 >/dev/null || true)
printf 'decision\\t%s\\t%s\\t%s\\n' {shlex.quote(domain)} "$apex" "$reason"
"""
    if role != "worker":
        raise ValueError(f"unknown cover-domain role: {role!r}")
    return f"""set -u
{worker_apex_absence_lines()}
printf 'decision\\t%s\\t\\t\\n' {shlex.quote(domain)}
"""


def decoy_route_script(vhost: str) -> str:
    """The stream map, the decoy vhost's listens, the sockets, and the SANs.

    ``nginx -T`` prints the configuration verbatim, so the map block is read from
    the running tree rather than from the file the product would have written;
    ``ss`` reports where the decoy is actually bound, which is what decides
    whether a client network can reach it.
    """
    return f"""set -u
nginx -T 2>/dev/null | sed -n '/^map \\$ssl_preread_server_name /,/^}}/p' | sed 's/^/mapraw\\t/'
grep -nE '^[[:space:]]*listen[[:space:]]' {shlex.quote(vhost)} 2>/dev/null | sed 's/^/decoy\\t/' || true
ss -ltnH 'sport = :443' 2>/dev/null | awk '{{print "bound\\t443\\t" $4}}' || true
ss -ltnH 'sport = :{DECOY_LISTENER_PORT}' 2>/dev/null | awk '{{print "bound\\t{DECOY_LISTENER_PORT}\\t" $4}}' || true
for cert in /etc/letsencrypt/live/*/cert.pem; do
    [ -f "$cert" ] || continue
    printf 'lineage\\t%s\\t%s\\n' "$cert" "$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | tr '\\n' ' ' || true)"
done
"""


def parse_decoy_route(output: str) -> Dict[str, Any]:
    """The map, the decoy's listens, the bound sockets, and every lineage's SANs."""
    facts: Dict[str, Any] = {"map": {}, "decoy": [], "bound": {}, "lineages": {}}
    for line in output.splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind == "mapraw" and len(fields) == 2:
            # The dump keeps the directive's semicolon; the map block's own
            # braces are not entries.
            entry = re.match(
                r"^([A-Za-z0-9_.*-]+)\s+([0-9.]+:[0-9]+)$",
                fields[1].strip().rstrip(";").strip(),
            )
            if entry:
                facts["map"][entry.group(1)] = entry.group(2)
        elif kind == "decoy" and len(fields) == 2:
            facts["decoy"].append(fields[1])
        elif kind == "bound" and len(fields) == 3:
            address, _, port = fields[2].rpartition(":")
            facts["bound"].setdefault(port, []).append(address)
        elif kind == "lineage" and len(fields) == 3:
            facts["lineages"][fields[1]] = cover_lineage_sans(fields[2])
    return facts


def require_decoy_loopback(case_id: str, label: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """The decoy listens on 127.0.0.1 only, and 443 is the public listener."""
    bound = facts["bound"]
    listeners = bound.get(str(DECOY_LISTENER_PORT)) or []
    require(
        case_id,
        listeners,
        f"{label} has no {DECOY_LISTENER_PORT} listener at all, so the camouflage page "
        "would have to be served by the public 443 vhost",
    )
    foreign = sorted(address for address in listeners if address != "127.0.0.1")
    require(
        case_id,
        not foreign,
        f"{label} binds its decoy to {foreign} as well as 127.0.0.1, so the camouflage "
        "listener is reachable from the network instead of only through NGINX's own "
        "loopback proxy",
    )
    public = bound.get("443") or []
    require(
        case_id,
        any(address in denial.WILDCARD_ADDRESSES for address in public),
        f"{label} does not accept 443 on a wildcard address: {public}",
    )
    require(
        case_id,
        facts["decoy"],
        f"{label}'s decoy vhost declares no listen directive",
    )
    stray = [line for line in facts["decoy"] if f"127.0.0.1:{DECOY_LISTENER_PORT}" not in line]
    require(
        case_id,
        not stray,
        f"{label}'s decoy vhost listens outside the loopback listener: {stray}",
    )
    return {"bound_9443": listeners, "bound_443": public, "decoy_listen": facts["decoy"]}


def require_decoy_routes(case_id: str, label: str, facts: Dict[str, Any],
                         cover_names: Sequence[str], names: Dict[str, str]) -> Dict[str, str]:
    """Only the camouflage names reach the decoy, and every VPN name keeps its port."""
    routes = facts["map"]
    require(
        case_id,
        routes,
        f"{label}'s running configuration carries no ssl_preread server-name map, so no "
        "SNI has a route of its own",
    )
    decoy = f"127.0.0.1:{DECOY_LISTENER_PORT}"
    for name in cover_names:
        require(
            case_id,
            routes.get(name) == decoy,
            f"{label} routes {name} to {routes.get(name)!r} instead of the loopback decoy "
            f"{decoy}, so that name does not terminate on {decoy}",
        )
    stray = sorted(
        name for name, backend in routes.items()
        if backend == decoy and name not in set(cover_names) and name != "default"
    )
    require(
        case_id,
        not stray,
        f"{label} sends {stray} to the camouflage listener, so a name that is not a cover "
        "name would land on the decoy instead of keeping its own route",
    )
    reality = f"127.0.0.1:{DECOY_ROUTE_BACKENDS['reality']}"
    require(
        case_id,
        routes.get("default") == reality,
        f"{label}'s stream map defaults to {routes.get('default')!r} instead of its own "
        f"REALITY listener {reality}, so an unmatched SNI would not fall back to the node",
    )
    for kind, name in names.items():
        if not name:
            continue
        expected = f"127.0.0.1:{DECOY_ROUTE_BACKENDS[kind]}"
        require(
            case_id,
            routes.get(name) == expected,
            f"{label} routes {name} to {routes.get(name)!r} instead of {expected}, so that "
            f"name does not keep its own route (observed: {sorted(routes.items())})",
        )
    return dict(routes)


def require_cover_lineage(case_id: str, label: str, facts: Dict[str, Any],
                          wanted: Sequence[str]) -> Dict[str, List[str]]:
    """The installed lineage that names every cover name, or a failure naming it."""
    covering = {
        path: sans for path, sans in facts["lineages"].items()
        if all(name in sans for name in wanted)
    }
    require(
        case_id,
        covering,
        f"{label} holds no certificate lineage naming {list(wanted)}, so the decoy would "
        f"serve a lineage that does not cover the camouflage names: {facts['lineages']}",
    )
    return covering


def require_decoy_redirect(case_id: str, host: topology.MultiNodeTopology, name: str,
                           apex: str, wanted: Sequence[str]) -> Dict[str, Any]:
    """The verified alias presents the pair's lineage and redirects to the apex."""
    probe = cover_site_fetch(case_id, host, name, "/")
    require(
        case_id,
        probe.get("status") in (301, 308),
        f"https://{name}/ answered {probe.get('status')} instead of a redirect to the apex",
    )
    location = str((probe.get("headers") or {}).get("location") or "")
    require(
        case_id,
        location.rstrip("/") == f"https://{apex}".rstrip("/"),
        f"https://{name}/ redirected to {location!r} instead of https://{apex}/",
    )
    sans = list((probe.get("peer") or {}).get("san") or [])
    for cover_name in wanted:
        require(
            case_id,
            cover_name in sans,
            f"the certificate https://{name}/ presented does not name {cover_name}: {sans}",
        )
    return {"status": probe.get("status"), "location": location, "san": sans}


def require_decoy_page(case_id: str, host: topology.MultiNodeTopology, name: str,
                       index_sha256: str, wanted: Sequence[str],
                       verify: bool = True) -> Dict[str, Any]:
    """One name answers with the rendered cover page over a lineage naming the pair."""
    probe = cover_site_fetch(case_id, host, name, "/", verify=verify)
    require(
        case_id,
        probe.get("status") == 200,
        f"https://{name}/ answered {probe.get('status')} instead of the camouflage page, so "
        "that name does not terminate on the decoy",
    )
    require(
        case_id,
        probe.get("body_sha256") == index_sha256,
        f"https://{name}/ served {probe.get('body_sha256')} instead of the rendered cover "
        f"page {index_sha256}, so the decoy it reached is not the site the product rendered",
    )
    sans = list((probe.get("peer") or {}).get("san") or [])
    for cover_name in wanted:
        require(
            case_id,
            cover_name in sans,
            f"the certificate https://{name}/ presented does not name {cover_name}: {sans}",
        )
    return {
        "status": probe.get("status"),
        "body_sha256": probe.get("body_sha256"),
        "san": sans,
        "tls_version": (probe.get("peer") or {}).get("tls_version", ""),
    }


def require_decoy_management(
    case_id: str, host: topology.MultiNodeTopology, names: Sequence[Tuple[str, bool]],
    not_found_sha256: str,
) -> Dict[str, Any]:
    """No management path answers through a name the camouflage listener serves.

    A scanning client asks the decoy for ``/api/`` and the transport paths next,
    so a route that terminates on the decoy has to answer every one of them with
    the site's own 404 page. A status alone would pass a bare NGINX error page
    and a matching body alone would pass a route that served nothing, so both are
    required together, exactly as the All-in-One decoy case requires them.

    The panel's own name is the control: there the same read reaches the Panel
    and is refused with 401/403, which is what makes the refusals below mean
    "this route is the decoy" instead of "nothing answers on this host". A name
    the stream map does not list is dialled without a name pin, because the
    fallback lineage cannot name a hostname the product was never configured
    with; what it proves is where the request lands.
    """
    observed: Dict[str, Any] = {}
    for name, verify in names:
        paths: Dict[str, Any] = {}
        for path in aio.DECOY_MANAGEMENT_PATHS:
            probe = cover_site_fetch(case_id, host, name, path, verify=verify)
            status = probe.get("status")
            paths[path] = {"status": status, "sha256": probe.get("body_sha256")}
            require(
                case_id,
                status == 404,
                f"https://{name}{path} answered {status} instead of being refused, so that "
                f"route published a management interface "
                f"({probe.get('error') or 'the probe reported no failure'})",
            )
            require(
                case_id,
                probe.get("body_sha256") == not_found_sha256,
                f"https://{name}{path} was refused with a body that is not the cover site's "
                f"own 404.html ({probe.get('body_sha256')} vs {not_found_sha256}), so the "
                f"answer came from another listener: {(probe.get('body_snippet') or '')[:200]}",
            )
        observed[name] = paths

    panel = cover_site_fetch(case_id, host, host.panel_domain, "/api/nodes")
    status = panel.get("status")
    require(
        case_id,
        status in (401, 403),
        f"an anonymous /api/nodes read on the panel name {host.panel_domain} answered {status} "
        "instead of being refused, so the control that tells the Panel from the decoy is gone",
    )
    require(
        case_id,
        panel.get("body_sha256") != not_found_sha256,
        f"the panel name answered /api/nodes with the camouflage site's 404 page, so "
        f"{host.panel_domain} is served by the decoy rather than by the Panel",
    )
    return {
        "names": observed,
        "panel_anonymous_api_status": status,
        "panel_anonymous_api_sha256": panel.get("body_sha256"),
    }


def decoy_route_paths(case_id: str, podman: Any, container: str, origin: str,
                      addresses: Dict[str, str]) -> Dict[str, Any]:
    """Real TCP attempts from one client network: 443 answers, the decoy does not."""
    attempts = []
    for key, address in addresses.items():
        attempts.append({
            "label": f"{origin}-{key}-{DECOY_LISTENER_PORT}",
            "address": address,
            "port": DECOY_LISTENER_PORT,
            "timeout": DECOY_ROUTE_PATH_TIMEOUT_SECONDS,
        })
        attempts.append({
            "label": f"{origin}-{key}-443",
            "address": address,
            "port": 443,
            "timeout": DECOY_ROUTE_PATH_TIMEOUT_SECONDS,
        })
    observed = denial.tcp_paths_shell(podman, container, attempts)
    require(
        case_id,
        observed.get("returncode") == 0,
        f"the {origin} role could not attempt a connection: {observed.get('detail') or ''}",
    )
    for key in addresses:
        opened = observed.get(f"{origin}-{key}-443", {})
        require(
            case_id,
            opened.get("outcome") == "CONNECTED",
            f"{origin} could not reach {addresses[key]}:443 ({opened.get('outcome')}, "
            f"{opened.get('detail') or 'no detail'}), so a refused decoy port would prove "
            "nothing about that network",
        )
        closed = observed.get(f"{origin}-{key}-{DECOY_LISTENER_PORT}", {})
        require(
            case_id,
            closed.get("outcome") in ("REFUSED", "TIMEOUT", "UNREACHABLE"),
            f"{origin} reached {addresses[key]}:{DECOY_LISTENER_PORT} "
            f"({closed.get('outcome')}), so the camouflage listener is exposed to a client "
            "network instead of staying on the node's own loopback",
        )
    return observed


def case_decoy_route(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-DECOY-ROUTE: the decoy is a loopback target, never a public surface.

    Three claims make the camouflage listener an internal detail. The running
    stream map sends the cover pair to `127.0.0.1:9443` and every other name to
    its own local port; the socket itself is bound to the loopback address and
    refuses connections from both client networks while 443 answers them; and
    the certificate a client receives for the apex, its www and the REALITY name
    is the installed lineage that names the pair, so the camouflage is what a
    scanning client sees rather than an Xray fingerprint. A fourth claim is what
    the scanner asks next: no name that terminates on the decoy answers a
    management path, so the cover apex, its www, the REALITY name without
    REALITY authentication and an SNI the stream map does not list each answer
    every management path with the site's own 404 page, while the panel's own
    name refuses the same read with 401/403.

    The Worker owns no apex, so it owes no cover route at all: the case reads each
    role's own answer instead of assuming both render one, and requires the Worker
    to report no apex and no apex function in its payload.
    """
    case_id = DECOY_ROUTE_CASE_ID
    host = product.require_worker()
    apex = topology.COVER_APEX
    roles = (
        ("master", "the Master", host.target_name, host.panel_domain,
         host.reality_domain, getattr(host, "vision_domain", "") or "",
         "/etc/nginx/conf.d/gowave-decoy.conf", host.plan.target_ip),
        ("worker", "the Worker", host.worker_name, host.worker_domain,
         host.worker_reality_domain, host.worker_vision_domain,
         "/etc/nginx/conf.d/gowave-worker-decoy.conf", host.plan.worker_ip),
    )
    evidence: Dict[str, Any] = {"apex": apex, "roles": {}}
    for key, label, container, domain, reality, vision, vhost, address in roles:
        decided = product.podman.exec_bash(
            container, decoy_cover_decision_script(key, domain, address),
            check=False, timeout=120,
        )
        require(
            case_id,
            decided.returncode == 0,
            f"{label} could not run its own cover-domain decision: "
            f"{(decided.stderr or '').strip()[-500:]}",
        )
        decided_facts = parse_cover_state(decided.stdout or "")
        rendered_apex = cover_decision_for(
            case_id, label, domain, decided_facts,
        ).get("apex", "")
        cover_names = [rendered_apex, f"www.{rendered_apex}"] if rendered_apex else []
        if key == "worker":
            require_worker_apex_absent(case_id, label, decided_facts)

        read = product.podman.exec_bash(
            container, decoy_route_script(vhost), check=False, timeout=120,
        )
        require(
            case_id,
            read.returncode == 0,
            f"{label} could not read its stream map and decoy listener: "
            f"{(read.stderr or '').strip()[-500:]}",
        )
        facts = parse_decoy_route(read.stdout or "")
        evidence["roles"][key] = {
            "cover_names": cover_names,
            "bindings": require_decoy_loopback(case_id, label, facts),
            "routes": require_decoy_routes(
                case_id, label, facts, cover_names,
                {"panel": domain, "reality": reality, "vision": vision},
            ),
            "lineage": require_cover_lineage(
                case_id, label, facts, cover_names or [reality],
            ),
            "address": address,
        }

    # The page and the lineage are observed from the client, which trusts only
    # the fixture CA: a name that does not terminate on the decoy cannot answer
    # with the rendered page and the camouflage lineage.
    rendered = product.podman.exec_bash(
        host.target_name, cover_site_script(apex), check=False, timeout=120,
    )
    require(
        case_id,
        rendered.returncode == 0,
        "the Master could not read its rendered cover site: "
        f"{(rendered.stderr or '').strip()[-500:]}",
    )
    rendered_site = parse_cover_site(rendered.stdout or "")
    index_sha256 = (rendered_site["files"].get("index.html") or {}).get("sha256", "")
    require(
        case_id,
        index_sha256,
        f"the Master rendered no index.html for {apex}, so there is no page the decoy "
        "could be serving",
    )
    not_found_sha256 = (rendered_site["files"].get("404.html") or {}).get("sha256", "")
    require(
        case_id,
        not_found_sha256,
        f"the Master rendered no 404.html for {apex}, so a refusal on the decoy could not be "
        "told apart from a server default",
    )
    require(
        case_id,
        not_found_sha256 != index_sha256,
        "the cover site's 404.html and its index.html are the same document, so a management "
        "path answered with the front page would read as a refusal",
    )
    wanted = [apex, f"www.{apex}"]
    unmapped = topology.PROBE_UNMAPPED_SNI
    evidence["client"] = {
        "apex": require_decoy_page(case_id, host, apex, index_sha256, wanted),
        "www": require_decoy_redirect(case_id, host, f"www.{apex}", apex, wanted),
        "reality": require_decoy_page(
            case_id, host, host.reality_domain, index_sha256, wanted,
        ),
        # The fallback lineage cannot name a hostname the product was never
        # configured with, so this route is read without a name pin: what it
        # proves is where an unlisted SNI lands, which is the decoy.
        "unmapped": require_decoy_page(
            case_id, host, unmapped, index_sha256, [], verify=False,
        ),
    }
    panel = cover_site_fetch(case_id, host, host.panel_domain, "/")
    require(
        case_id,
        panel.get("body_sha256") != index_sha256,
        f"https://{host.panel_domain}/ served the camouflage page, so the panel name "
        "does not keep its own route",
    )
    evidence["client"]["panel"] = {
        "status": panel.get("status"),
        "body_sha256": panel.get("body_sha256"),
    }

    # The routes above serve the site; the question a scanner asks next is
    # whether the same names will answer for the deployment's own management
    # paths. The cover names, the REALITY name without REALITY authentication
    # and an SNI the stream map does not list are exactly the four ways into the
    # camouflage listener, and none of them may answer one.
    evidence["management"] = require_decoy_management(
        case_id, host,
        (
            (apex, True),
            (host.reality_domain, True),
            (unmapped, False),
        ),
        not_found_sha256,
    )

    # Both client networks attempt the real TCP path: 443 has to answer from each
    # of them, because a decoy that is unreachable only where nothing is
    # reachable would prove nothing.
    addresses = {"master": host.plan.target_ip, "worker": host.plan.worker_ip}
    evidence["paths"] = {
        origin: decoy_route_paths(case_id, product.podman, container, origin, addresses)
        for origin, container in (
            ("client", host.client_name), ("untrusted", host.untrusted_name),
        )
    }
    return evidence


def case_vision_route(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-04 on a cluster: each node's own contour, or its own absence.

    The delegated name is provisioned per node, so the same contract is asked of
    each host separately and against its own name: a cluster where the Master
    carries the contour and the Worker does not is a legitimate deployment, and
    reading only the Master would call it complete. The two answers are recorded
    under the node they belong to, because flattening them would let the Worker's
    absence satisfy the Master's route and vice versa.

    Both nodes are asked through the operator's own host, and the traffic legs
    leave from the Control Machine, which resolves each node's name to that
    node's address: a Worker contour proven from the Master's address would be
    evidence about the wrong host.
    """
    host = product.require_worker()
    master = aio.vision_route_contract(
        aio.VISION_ROUTE_CASE_ID, "the Master", topology.VISION_DOMAIN, bool(product.vision),
        lambda script: product.podman.exec_bash(
            host.target_name, script, check=False,
            timeout=aio.VISION_CONTOUR_TIMEOUT_SECONDS * 2,
        ),
        host.client_http,
    )
    worker = aio.vision_route_contract(
        aio.VISION_ROUTE_CASE_ID, "the Worker", topology.WORKER_VISION_DOMAIN,
        bool(product.worker_vision),
        lambda script: product.podman.exec_bash(
            host.worker_name, script, check=False,
            timeout=aio.VISION_CONTOUR_TIMEOUT_SECONDS * 2,
        ),
        host.client_http,
    )
    evidence = {"master": master, "worker": worker}
    # The route is one layer of the same endpoint: the Panel's node records, the
    # hosts published for them and the matrix's own case count have to describe
    # the combination the two contours above were just asked about.
    evidence.update(vision_policy.endpoint_contract(
        aio.VISION_ROUTE_CASE_ID,
        product.cluster_facts(aio.VISION_ROUTE_CASE_ID),
        (
            ("master", LOCAL_NODE_NAME, product.master_inbound_count),
            ("worker", topology.WORKER_NODE_NAME, product.worker_inbound_count),
        ),
        len(matrix_data.clients(product.matrix, data_plane_only=True)),
        product.positive_case_count,
    ))
    return evidence


def acme_challenge_script(token: str) -> str:
    """Put a token in the role's own ACME webroot, where HTTP-01 reads it."""
    return f"""set -u
root={ACME_WEBROOT}
mkdir -p "$root{ACME_CHALLENGE_DIR}" || exit 1
printf '%s' {shlex.quote(token)} > "$root{ACME_CHALLENGE_DIR}/{shlex.quote(token)}" || exit 1
chmod 0644 "$root{ACME_CHALLENGE_DIR}/{shlex.quote(token)}"
printf 'challenge\\t%s\\t%s\\n' "$root" "$(sha256sum "$root{ACME_CHALLENGE_DIR}/{shlex.quote(token)}" | cut -d' ' -f1)"
"""


def acme_vhost_script(vhost: str, old_domain: str) -> str:
    """One role's port 80 vhost, its enabled sites, and any entry naming the old name."""
    return f"""set -u
vhost={shlex.quote(vhost)}
if [ -f "$vhost" ]; then
    printf 'present\\t1\\n'
    grep -nE '^[[:space:]]*(listen|server_name|root|ssl_certificate)[[:space:]]' "$vhost" | sed 's/^/line\\t/'
else
    printf 'present\\t0\\n'
fi
if [ -d {ACME_WEBROOT} ]; then printf 'webroot\\t1\\n'; else printf 'webroot\\t0\\n'; fi
ls -1 /etc/nginx/sites-enabled 2>/dev/null | sed 's/^/enabled\\t/' || true
grep -rlF -- {shlex.quote(old_domain)} /etc/nginx/sites-enabled /etc/nginx/sites-available 2>/dev/null | sed 's/^/stale\\t/' || true
"""


def parse_acme_vhost(output: str) -> Dict[str, Any]:
    """The vhost's directives, the enabled sites, and the stale entries."""
    facts: Dict[str, Any] = {
        "present": False, "lines": [], "listen": [], "server_name": [],
        "root": "", "certificate": "", "webroot": False, "enabled": [], "stale": [],
    }
    for line in (output or "").splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind == "present" and len(fields) == 2:
            facts["present"] = fields[1].strip() == "1"
        elif kind == "line" and len(fields) == 2:
            facts["lines"].append(fields[1])
            directive = fields[1].split(":", 1)[-1].strip().rstrip(";").strip()
            name, _, value = directive.partition(" ")
            value = value.strip()
            if name == "listen":
                facts["listen"].append(value)
            elif name == "server_name":
                facts["server_name"].extend(value.split())
            elif name == "root":
                facts["root"] = value
            elif name == "ssl_certificate":
                facts["certificate"] = value
        elif kind == "webroot" and len(fields) == 2:
            facts["webroot"] = fields[1].strip() == "1"
        elif kind == "enabled" and len(fields) == 2:
            facts["enabled"].append(fields[1])
        elif kind == "stale" and len(fields) == 2:
            facts["stale"].append(fields[1])
    return facts


def require_acme_vhost(case_id: str, label: str, facts: Dict[str, Any],
                       names: Sequence[str], default_server: bool) -> Dict[str, Any]:
    """The port 80 vhost is there, answers 80, and serves the challenge root."""
    require(
        case_id,
        facts["present"],
        f"{label} has no port 80 ACME vhost, so certbot's HTTP-01 renewal would have "
        "nothing to revalidate through",
    )
    listening = [line for line in facts["listen"] if line.split()[0:1] == ["80"]]
    require(
        case_id,
        listening,
        f"{label}'s port 80 vhost does not listen on 80: {facts['listen']}",
    )
    require(
        case_id,
        any("default_server" in line for line in listening) == default_server,
        f"{label}'s port 80 vhost declares {listening}, so its default-server role is "
        f"{'missing' if default_server else 'unexpected'}",
    )
    missing = [name for name in names if name and name not in facts["server_name"]]
    require(
        case_id,
        not missing,
        f"{label}'s port 80 vhost does not answer for {missing}: {facts['server_name']}",
    )
    require(
        case_id,
        facts["root"] == ACME_WEBROOT,
        f"{label}'s port 80 vhost serves challenges from {facts['root']!r} instead of "
        f"{ACME_WEBROOT}",
    )
    require(
        case_id,
        facts["webroot"],
        f"{label} holds no {ACME_WEBROOT} directory, so the vhost's challenge root is empty",
    )
    return facts


def acme_challenge_fetch(case_id: str, host: topology.MultiNodeTopology, name: str,
                         token: str) -> Dict[str, Any]:
    """The challenge answers over plain HTTP on the name's own vhost."""
    url = f"http://{name}{ACME_CHALLENGE_DIR}/{token}"
    report = host.client_http(url, timeout=COVER_SITE_PROBE_TIMEOUT_SECONDS)
    probe = report.get("probe") or {}
    require(
        case_id,
        report.get("returncode") == 0 and probe,
        f"GET {url} produced no report (exit {report.get('returncode')}): "
        f"{report.get('stderr') or 'the probe printed nothing'}",
    )
    require(
        case_id,
        probe.get("status") == 200,
        f"GET {url} answered {probe.get('status')} (location "
        f"{(probe.get('headers') or {}).get('location', '')!r}) instead of serving the "
        "challenge, so a renewal would fail",
    )
    expected = hashlib.sha256(token.encode("utf-8")).hexdigest()
    require(
        case_id,
        probe.get("body_sha256") == expected,
        f"GET {url} served {probe.get('body_sha256')} instead of the token written into "
        f"{ACME_WEBROOT}, so the vhost answers from somewhere else",
    )
    return {
        "url": url,
        "status": probe.get("status"),
        "body_sha256": probe.get("body_sha256"),
    }


def node_reapply_script(name: str, confirmed: bool = True) -> str:
    """The operator's own Worker re-apply, unmodified and without a TTY.

    Re-applying an installed Worker rewrites the edge it serves, so the product
    shows the identity it is about to replace and refuses without a confirmation
    when nothing can be asked. ``confirmed`` is that confirmation — the same
    `GOWAVE_MIGRATE_EXISTING=yes` the preview tells the operator to pass — and
    the unconfirmed form is what the migration case runs first.
    """
    command = f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node reapply {shlex.quote(name)}"
    if confirmed:
        return f"GOWAVE_MIGRATE_EXISTING=yes {command}\n"
    return f"{command}\n"


def domain_change_script(panel_domain: str, reality_domain: str) -> str:
    """The operator's own domain change, unmodified and without a TTY."""
    return (
        f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh domain-change "
        f"{shlex.quote(panel_domain)} {shlex.quote(reality_domain)}\n"
    )


def case_acme80(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-WORKER-ACME80: port 80 keeps revalidating across a re-provision.

    Certificate renewal revalidates through the port 80 vhost, so a Worker
    re-provision must not remove it and a domain change must re-render it for
    the new names. The case writes a token into each role's own ACME webroot
    and fetches it from the independent client, which is exactly what certbot
    asks an HTTP-01 challenge to do; it repeats that after re-applying the
    Worker payload with the operator's `node reapply`, and after a real
    `domain-change` on the Master, where the decoy, the lineage and the enabled
    sites are read again for the new names.
    """
    case_id = ACME80_CASE_ID
    host = product.require_worker()
    token = ACME_CHALLENGE_TOKEN
    old_panel = host.panel_domain
    roles = (
        ("master", "the Master", host.target_name, host.panel_domain, ACME_MASTER_VHOST, True),
        ("worker", "the Worker", host.worker_name, host.worker_domain, ACME_WORKER_VHOST, True),
    )
    evidence: Dict[str, Any] = {"token": token, "roles": {}}

    def read_role(key: str, label: str, container: str, name: str, vhost: str,
                  default_server: bool, names: Sequence[str]) -> Dict[str, Any]:
        written = product.podman.exec_bash(
            container, acme_challenge_script(token), check=False, timeout=120,
        )
        require(
            case_id,
            written.returncode == 0,
            f"{label} could not write its own challenge token: "
            f"{(written.stderr or '').strip()[-400:]}",
        )
        read = product.podman.exec_bash(
            container, acme_vhost_script(vhost, old_panel), check=False, timeout=120,
        )
        require(
            case_id,
            read.returncode == 0,
            f"{label} could not read its port 80 tree: {(read.stderr or '').strip()[-400:]}",
        )
        facts = require_acme_vhost(
            case_id, label, parse_acme_vhost(read.stdout or ""), names, default_server,
        )
        return {
            "vhost": vhost,
            "server_name": facts["server_name"],
            "listen": facts["listen"],
            "root": facts["root"],
            "certificate": facts["certificate"],
            "enabled": facts["enabled"],
            "stale": facts["stale"],
            "challenge": acme_challenge_fetch(case_id, host, name, token),
        }

    masters = [role for role in roles if role[0] == "master"][0]
    workers = [role for role in roles if role[0] == "worker"][0]
    evidence["roles"]["master"] = read_role(
        *masters, names=[host.panel_domain, host.reality_domain],
    )
    evidence["roles"]["worker"] = read_role(
        *workers, names=[host.worker_domain, host.worker_reality_domain],
    )
    require(
        case_id,
        "default" not in evidence["roles"]["master"]["enabled"],
        f"the Master still enables the distribution's default site "
        f"({evidence['roles']['master']['enabled']}), which competes for port 80",
    )

    # The Worker's route is install-time state too: a re-provision may re-render
    # it, but it may not move the decoy or the SNI routes when nothing changed.
    def worker_route() -> Dict[str, Any]:
        read = product.podman.exec_bash(
            host.worker_name, decoy_route_script(ACME_WORKER_VHOST), check=False, timeout=120,
        )
        require(
            case_id,
            read.returncode == 0,
            f"the Worker could not read its stream map: {(read.stderr or '').strip()[-400:]}",
        )
        facts = parse_decoy_route(read.stdout or "")
        return {"map": facts["map"], "bound_9443": facts["bound"].get(str(DECOY_LISTENER_PORT), [])}

    before = worker_route()
    changed = product.podman.exec_bash(
        host.target_name, node_reapply_script(host.worker_node_name),
        check=False, timeout=ACME80_REAPPLY_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        changed.returncode == 0,
        f"re-applying the Worker payload with `node reapply` exited {changed.returncode}: "
        f"{(changed.stderr or changed.stdout or '').strip()[-600:]}",
    )
    evidence["reapply"] = {
        "command": node_reapply_script(host.worker_node_name).strip(),
        "returncode": changed.returncode,
    }
    after = worker_route()
    require(
        case_id,
        before == after,
        f"re-provisioning the Worker moved its routes: {before} became {after}, so a "
        "reconfiguration changed a tree that had no domain change to apply",
    )
    evidence["roles"]["worker"]["routes_unchanged"] = after == before
    evidence["roles"]["worker"]["routes"] = after
    evidence["roles"]["master"]["after_reconfigure"] = read_role(
        *masters, names=[host.panel_domain, host.reality_domain],
    )
    evidence["roles"]["worker"]["after_reconfigure"] = read_role(
        *workers, names=[host.worker_domain, host.worker_reality_domain],
    )

    # A domain change is the one flow that has to move the decoy and the
    # lineage; the new names are added to the fixture zone first, so the
    # product's own resolution precondition and certbot's HTTP-01 both hold.
    zone = host.zone()
    zone["records"][ACME_NEW_PANEL_DOMAIN] = {"A": [host.plan.target_ip]}
    zone["records"][ACME_NEW_REALITY_DOMAIN] = {"A": [host.plan.target_ip]}
    host.write_dns_zone(zone)
    renamed = product.podman.exec_bash(
        host.target_name, domain_change_script(ACME_NEW_PANEL_DOMAIN, ACME_NEW_REALITY_DOMAIN),
        check=False, timeout=ACME80_DOMAIN_CHANGE_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        renamed.returncode == 0,
        f"`gowave-auto.sh domain-change` exited {renamed.returncode}: "
        f"{(renamed.stderr or renamed.stdout or '').strip()[-800:]}",
    )
    evidence["domain_change"] = {
        "panel": ACME_NEW_PANEL_DOMAIN,
        "reality": ACME_NEW_REALITY_DOMAIN,
        "returncode": renamed.returncode,
    }

    post = product.podman.exec_bash(
        host.target_name, acme_vhost_script(ACME_MASTER_VHOST, old_panel),
        check=False, timeout=120,
    )
    facts = require_acme_vhost(
        case_id, "the Master after the domain change", parse_acme_vhost(post.stdout or ""),
        [ACME_NEW_PANEL_DOMAIN, ACME_NEW_REALITY_DOMAIN], True,
    )
    require(
        case_id,
        not facts["stale"],
        f"the Master's enabled and available sites still name {old_panel}: "
        f"{facts['stale']}, so the old name kept a stale entry",
    )
    require(
        case_id,
        "default" not in facts["enabled"],
        f"the domain change reinstated the distribution's default site: {facts['enabled']}",
    )
    evidence["after_domain_change"] = {
        "server_name": facts["server_name"],
        "listen": facts["listen"],
        "root": facts["root"],
        "enabled": facts["enabled"],
        "stale": facts["stale"],
        "challenge": acme_challenge_fetch(case_id, host, ACME_NEW_PANEL_DOMAIN, token),
    }

    route = product.podman.exec_bash(
        host.target_name, decoy_route_script("/etc/nginx/conf.d/gowave-decoy.conf"),
        check=False, timeout=120,
    )
    require(
        case_id,
        route.returncode == 0,
        f"the Master could not read its re-rendered decoy: "
        f"{(route.stderr or '').strip()[-400:]}",
    )
    rendered = parse_decoy_route(route.stdout or "")
    apex = topology.COVER_APEX
    require_decoy_routes(
        case_id, "the Master after the domain change", rendered, [apex, f"www.{apex}"],
        {"panel": ACME_NEW_PANEL_DOMAIN, "reality": ACME_NEW_REALITY_DOMAIN},
    )
    lineage = require_cover_lineage(
        case_id, "the Master after the domain change", rendered, [apex, f"www.{apex}"],
    )
    certificate = (
        f"/etc/letsencrypt/live/{ACME_NEW_REALITY_DOMAIN}/fullchain.pem"
    )
    decoy = product.podman.exec_bash(
        host.target_name,
        "set -u\ngrep -nE '^[[:space:]]*(server_name|ssl_certificate)[[:space:]]' "
        "/etc/nginx/conf.d/gowave-decoy.conf\n",
        check=False, timeout=120,
    )
    require(
        case_id,
        certificate in (decoy.stdout or ""),
        f"the re-rendered decoy does not name {certificate}: {(decoy.stdout or '').strip()}",
    )
    require(
        case_id,
        ACME_NEW_REALITY_DOMAIN in (decoy.stdout or "")
        and apex in (decoy.stdout or ""),
        f"the re-rendered decoy does not name the new pair: {(decoy.stdout or '').strip()}",
    )
    evidence["decoy"] = {
        "routes": dict(rendered["map"]),
        "lineage": lineage,
        "server_lines": (decoy.stdout or "").splitlines(),
        "certificate": certificate,
    }
    return evidence


# The Worker's edge as the host holds it: the three vhosts it renders, the stream
# map it loads, and the site those vhosts serve. The digests are read from the
# bytes on disk, so a case can put the same tree back and prove it came back, and
# the document bodies are read from the Worker's own cover root rather than the
# Master's, because each host renders its site from its own camouflage name.
WORKER_EDGE_FACTS = r"""python3 - <<'PY'
import base64
import hashlib
import os

VHOSTS = {
    "https": "/etc/nginx/conf.d/gowave-worker-https.conf",
    "decoy": "/etc/nginx/conf.d/gowave-worker-decoy.conf",
    "vision": "/etc/nginx/conf.d/gowave-worker-vision-fallback.conf",
}
ROOT = "/var/www/gowave-auto-nginx/cover-reality"
STREAM = "/etc/nginx/stream-enabled/gowave-worker-stream.conf"
DOCUMENTS = ("index.html", "404.html")


def emit(*fields):
    print("\t".join(str(field) for field in fields))


def digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def read_text(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    return raw, base64.b64encode(raw).decode("ascii")


for key, path in sorted(VHOSTS.items()):
    present = os.path.isfile(path)
    emit("vhost", key, "1" if present else "0")
    if present:
        raw, encoded = read_text(path)
        emit("sha", key, hashlib.sha256(raw).hexdigest())
        emit("text", key, encoded)

if os.path.isfile(STREAM):
    raw, encoded = read_text(STREAM)
    emit("stream", os.path.basename(STREAM), encoded)
    emit("sha", "stream", hashlib.sha256(raw).hexdigest())

for document in DOCUMENTS:
    path = os.path.join(ROOT, document)
    emit("cover", document, digest(path) if os.path.isfile(path) else "")
    if os.path.isfile(path):
        _, encoded = read_text(path)
        emit("body", document, encoded)

if os.path.isdir(ROOT):
    for directory, _, names in os.walk(ROOT):
        for name in sorted(names):
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, ROOT)
            if relative not in DOCUMENTS:
                emit("asset", relative, digest(path))

if os.path.isfile(STREAM):
    import re

    with open(STREAM, encoding="utf-8", errors="replace") as handle:
        block = re.search(
            r"map\s+\$ssl_preread_server_name\s+\$worker_dest\s*\{(.*?)\}",
            handle.read(), re.DOTALL,
        )
    for match in re.finditer(
        r"^\s*(\S+)\s+(127\.0\.0\.1:\d+);", block.group(1) if block else "", re.MULTILINE,
    ):
        emit("sni", match.group(1), match.group(2))
PY
"""


def parse_worker_edge_facts(output: str) -> Dict[str, Any]:
    """The Worker's vhosts, stream map, cover documents and assets, line by line."""
    facts: Dict[str, Any] = {
        "vhosts": {}, "stream": {"path": WORKER_EDGE_STREAM, "text": "", "sha256": ""},
        "cover": {}, "bodies": {}, "assets": {}, "routes": {},
    }
    for line in (output or "").splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind == "vhost" and len(fields) == 3:
            facts["vhosts"][fields[1]] = {"present": fields[2].strip() == "1", "text": "", "sha256": ""}
        elif kind == "sha" and len(fields) == 3:
            target = facts["stream"] if fields[1] == "stream" else facts["vhosts"].setdefault(
                fields[1], {"present": False, "text": "", "sha256": ""},
            )
            target["sha256"] = fields[2].strip()
        elif kind == "text" and len(fields) == 3:
            entry = facts["vhosts"].setdefault(fields[1], {"present": False, "text": "", "sha256": ""})
            entry["text"] = base64.b64decode(fields[2]).decode("utf-8", "replace")
        elif kind == "stream" and len(fields) == 3:
            facts["stream"]["text"] = base64.b64decode(fields[2]).decode("utf-8", "replace")
        elif kind == "cover" and len(fields) == 3:
            facts["cover"][fields[1]] = fields[2].strip()
        elif kind == "body" and len(fields) == 3:
            facts["bodies"][fields[1]] = base64.b64decode(fields[2]).decode("utf-8", "replace")
        elif kind == "asset" and len(fields) == 3:
            facts["assets"][fields[1]] = fields[2].strip()
        elif kind == "sni" and len(fields) == 3:
            facts["routes"][fields[1]] = fields[2].strip()
    return facts


def worker_edge_facts(product: MultiNodeProduct, case_id: str) -> Dict[str, Any]:
    """One read of the Worker's edge, refused by name when the host could not answer."""
    host = product.require_worker()
    read = product.podman.exec_bash(
        host.worker_name, WORKER_EDGE_FACTS, check=False, timeout=WORKER_EDGE_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        read.returncode == 0,
        f"the Worker could not read its own edge configuration: "
        f"{(read.stderr or read.stdout or '').strip()[-600:]}",
    )
    facts = parse_worker_edge_facts(read.stdout or "")
    require(
        case_id,
        facts["routes"],
        f"the Worker's stream map carries no SNI route at all: {(read.stdout or '')[:400]}",
    )
    return facts


def worker_vhost_value(text: str, directive: str) -> str:
    """One directive's whole argument, as the vhost states it."""
    match = re.search(rf"^\s*{re.escape(directive)}\s+([^;]+);", text, re.MULTILINE)
    return match.group(1).strip() if match else ""


def require_worker_edge_vhost(case_id: str, host: topology.MultiNodeTopology,
                             facts: Dict[str, Any]) -> Dict[str, Any]:
    """Each of the three vhosts is the shape this deployment owes, or is absent.

    The primary vhost is an ordinary website plus three transport locations, with
    the management surface closed by exactly one block: a second `/api/` location
    or an extra location beside the five the payload renders would be a route
    published on the public name. The decoy carries the site and no location at
    all, because any location there is a route the camouflage listener does not
    owe; a name it serves is answered by the site's own files. The Vision vhost
    exists exactly when the deployment has a delegated name.
    """
    vhosts = facts["vhosts"]

    def entry(key: str, label: str) -> Dict[str, Any]:
        require(
            case_id,
            vhosts.get(key, {}).get("present") and vhosts.get(key, {}).get("text"),
            f"the Worker has no {label} at all, so that part of its edge is not installed",
        )
        return vhosts[key]

    primary = entry("https", f"primary vhost {WORKER_EDGE_HTTPS_VHOST}")
    text = primary["text"]
    names = worker_vhost_value(text, "server_name").split()
    require(
        case_id,
        names == [host.worker_domain],
        f"{WORKER_EDGE_HTTPS_VHOST} answers for {names} instead of the primary name "
        f"{host.worker_domain}, so public 443 would serve a name it does not own",
    )
    require(
        case_id,
        worker_vhost_value(text, "root") == COVER_SITE_ROOT,
        f"{WORKER_EDGE_HTTPS_VHOST} serves {worker_vhost_value(text, 'root')!r} instead of the "
        f"rendered cover site {COVER_SITE_ROOT}",
    )
    require(
        case_id,
        worker_vhost_value(text, "index") == "index.html",
        f"{WORKER_EDGE_HTTPS_VHOST} indexes {worker_vhost_value(text, 'index')!r} instead of index.html",
    )
    require(
        case_id,
        worker_vhost_value(text, "error_page") == "404 /404.html",
        f"{WORKER_EDGE_HTTPS_VHOST} answers a missing path with "
        f"{worker_vhost_value(text, 'error_page')!r} instead of the brand's own 404 page",
    )
    require(
        case_id,
        "try_files $uri $uri/ =404;" in text,
        f"{WORKER_EDGE_HTTPS_VHOST} has no `try_files $uri $uri/ =404;`, so an unknown path "
        "would be answered by whatever NGINX falls back to",
    )
    blocks = text.count("location ^~ /api/")
    require(
        case_id,
        WORKER_EDGE_API_BLOCK in text and blocks == 1,
        f"{WORKER_EDGE_HTTPS_VHOST} declares {blocks} `location ^~ /api/` block(s) and the "
        f"refusal is {'present' if WORKER_EDGE_API_BLOCK in text else 'missing'}: the "
        "management surface has to be closed by exactly one block that returns 444",
    )
    missing = [block for block in WORKER_EDGE_TRANSPORT_BLOCKS if block not in text]
    require(
        case_id,
        not missing,
        f"{WORKER_EDGE_HTTPS_VHOST} is missing the transport locations {missing}, so a client "
        "dialling the primary name for its transport would not reach it",
    )
    locations = len(re.findall(r"^\s*location\s", text, re.MULTILINE))
    require(
        case_id,
        locations == 2 + len(WORKER_EDGE_TRANSPORT_BLOCKS),
        f"{WORKER_EDGE_HTTPS_VHOST} declares {locations} location blocks instead of the "
        f"{2 + len(WORKER_EDGE_TRANSPORT_BLOCKS)} the payload renders (the management "
        "refusal, the three transports and the static site)",
    )

    decoy = entry("decoy", f"camouflage vhost {WORKER_EDGE_DECOY_VHOST}")
    decoy_text = decoy["text"]
    require(
        case_id,
        worker_vhost_value(decoy_text, "server_name").split() == [host.worker_reality_domain],
        f"{WORKER_EDGE_DECOY_VHOST} answers for "
        f"{worker_vhost_value(decoy_text, 'server_name')!r} instead of the camouflage name "
        f"{host.worker_reality_domain}",
    )
    require(
        case_id,
        worker_vhost_value(decoy_text, "root") == COVER_SITE_ROOT,
        f"{WORKER_EDGE_DECOY_VHOST} serves {worker_vhost_value(decoy_text, 'root')!r} instead of "
        f"the rendered cover site {COVER_SITE_ROOT}",
    )
    require(
        case_id,
        worker_vhost_value(decoy_text, "error_page") == "404 /404.html",
        f"{WORKER_EDGE_DECOY_VHOST} answers a missing path with "
        f"{worker_vhost_value(decoy_text, 'error_page')!r} instead of the brand's own 404 page",
    )
    decoy_locations = re.findall(r"^\s*location\s+([^{]+)\{", decoy_text, re.MULTILINE)
    require(
        case_id,
        not decoy_locations,
        f"{WORKER_EDGE_DECOY_VHOST} declares the locations {decoy_locations}, so the "
        "camouflage listener publishes routes it owes no handler for",
    )

    vision = facts["vhosts"].get("vision") or {"present": False, "text": "", "sha256": ""}
    if host.worker_vision_domain:
        require(
            case_id,
            vision["present"] and vision["text"],
            f"the deployment carries the Vision name {host.worker_vision_domain}, but the Worker "
            f"has no {WORKER_EDGE_VISION_VHOST}",
        )
        require(
            case_id,
            worker_vhost_value(vision["text"], "server_name").split() == [host.worker_vision_domain],
            f"{WORKER_EDGE_VISION_VHOST} answers for "
            f"{worker_vhost_value(vision['text'], 'server_name')!r} instead of "
            f"{host.worker_vision_domain}",
        )
        require(
            case_id,
            "location ^~ /api/" not in vision["text"],
            f"{WORKER_EDGE_VISION_VHOST} carries a management refusal block, so the Vision "
            "fallback would answer differently from the site it is meant to look like",
        )
    else:
        require(
            case_id,
            not vision["present"],
            f"the Worker has a {WORKER_EDGE_VISION_VHOST} although this deployment has no "
            "Vision name, so a listener serves a name the product never configured",
        )

    return {
        "https": {"server_name": names, "sha256": primary["sha256"]},
        "decoy": {
            "server_name": worker_vhost_value(decoy_text, "server_name").split(),
            "sha256": decoy["sha256"],
        },
        "vision": {"present": vision["present"], "sha256": vision["sha256"]},
    }


def require_worker_edge_routes(case_id: str, host: topology.MultiNodeTopology,
                              facts: Dict[str, Any]) -> Dict[str, str]:
    """Each configured name keeps its own loopback port, and nothing lands on the decoy."""
    routes = dict(facts["routes"])
    wanted = {
        host.worker_domain: f"127.0.0.1:{WORKER_EDGE_PRIMARY_PORT}",
        host.worker_reality_domain: f"127.0.0.1:{WORKER_EDGE_REALITY_PORT}",
    }
    if host.worker_vision_domain:
        wanted[host.worker_vision_domain] = f"127.0.0.1:{WORKER_EDGE_VISION_PORT}"
    for name, backend in wanted.items():
        require(
            case_id,
            routes.get(name) == backend,
            f"the Worker's stream map sends {name} to {routes.get(name)!r} instead of {backend}, "
            "so that name does not reach the listener installed for it",
        )
    require(
        case_id,
        routes.get("default") == f"127.0.0.1:{WORKER_EDGE_REALITY_PORT}",
        f"the Worker's unmatched SNI falls back to {routes.get('default')!r} instead of its own "
        f"REALITY inbound 127.0.0.1:{WORKER_EDGE_REALITY_PORT}",
    )
    camouflage = sorted(
        name for name, backend in routes.items()
        if backend == f"127.0.0.1:{DECOY_LISTENER_PORT}"
    )
    require(
        case_id,
        not camouflage,
        f"the Worker's stream map sends {camouflage} straight to the camouflage listener; a "
        "Worker reaches that site through REALITY's own fallback and owns no route for it",
    )
    return routes


def worker_edge_read(case_id: str, host: topology.MultiNodeTopology, url: str,
                     **kwargs: Any) -> Dict[str, Any]:
    """One fetch from the independent client, with the probe's own report or its error."""
    report = host.client_http(url, timeout=WORKER_EDGE_PROBE_TIMEOUT_SECONDS, **kwargs)
    return {
        "url": url,
        "returncode": report.get("returncode"),
        "probe": report.get("probe") or {},
        "stderr": (report.get("stderr") or "").strip()[-300:],
    }


def require_worker_edge_served(case_id: str, label: str, observed: Dict[str, Any],
                              expected_sha256: str, document: str = "") -> Dict[str, Any]:
    """One path answered with exactly the document the Worker's cover root holds."""
    probe = observed["probe"]
    require(
        case_id,
        probe.get("status") == 200,
        f"{observed['url']} answered {probe.get('status')!r} instead of serving "
        f"{document or 'the cover site'}: "
        f"{(probe.get('error') or observed['stderr'] or 'no report')[:300]}",
    )
    require(
        case_id,
        probe.get("body_sha256") == expected_sha256,
        f"{observed['url']} served {probe.get('body_sha256')} instead of the Worker's own "
        f"{document or 'document'} {expected_sha256}, so the answer came from somewhere other "
        f"than the cover root: {(probe.get('body_snippet') or '')[:200]}",
    )
    peer = probe.get("peer") or {}
    return {
        "url": observed["url"],
        "status": probe.get("status"),
        "content_type": (probe.get("headers") or {}).get("content-type", ""),
        "body_sha256": probe.get("body_sha256"),
        "san": list(peer.get("san") or []),
        "tls_version": peer.get("tls_version", ""),
    }


def require_worker_edge_refused(case_id: str, label: str,
                               observed: Dict[str, Any]) -> Dict[str, Any]:
    """One path was closed without an HTTP status, and the closure is attributable.

    ``return 444`` is a closure, not a status: the probe reports an error and no
    response. An empty report would be a probe that never ran, so the error text
    is what makes the closure the listener's answer rather than the harness's.
    """
    probe = observed["probe"]
    require(
        case_id,
        observed.get("returncode") != 0 and probe.get("status") is None and probe.get("error"),
        f"{label} ({observed['url']}) answered {probe.get('status')!r} with "
        f"{probe.get('body_length')!r} bytes instead of closing the connection: "
        f"{(probe.get('body_snippet') or probe.get('error') or observed['stderr'] or 'no report')[:300]}",
    )
    return {
        "url": observed["url"],
        "returncode": observed.get("returncode"),
        "error": str(probe.get("error") or "")[:200],
        "closed": True,
    }


def require_worker_edge_not_found(case_id: str, label: str, observed: Dict[str, Any],
                                 not_found_sha256: str) -> Dict[str, Any]:
    """One path was answered by the brand's own 404 page, not a server default."""
    probe = observed["probe"]
    require(
        case_id,
        probe.get("status") == 404,
        f"{label} ({observed['url']}) answered {probe.get('status')!r} instead of the site's "
        f"404 page: {(probe.get('error') or probe.get('body_snippet') or 'no report')[:300]}",
    )
    require(
        case_id,
        probe.get("body_sha256") == not_found_sha256,
        f"{label} ({observed['url']}) was refused with {probe.get('body_sha256')} instead of the "
        f"cover site's own 404.html {not_found_sha256}, so the answer came from a bare server "
        f"error: {(probe.get('body_snippet') or '')[:200]}",
    )
    return {
        "url": observed["url"],
        "status": probe.get("status"),
        "body_sha256": probe.get("body_sha256"),
    }


def case_log_safe_both_nodes(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-LOG-SAFE: neither node of the cluster records the text it received.

    The same probe that reads the All-in-One host is run once per role, because
    the policy is emitted per role: the Master writes the Panel vhost and the
    Worker writes its own cover and refusal vhosts from a streamed payload. One
    marker is planted on each node's port 80, its HTTPS name, its cover, its
    Vision fallback when that node has one, an intentional refusal and a request
    line the parser rejects; then each node's appended records and journal are
    counted for it, beside the positive controls that show those records were
    written at all.

    Both roles are read before either is asserted about, so a Worker that leaks
    is not hidden by a Master that does not.
    """
    case = LOG_SAFE_BOTH_CASE_ID
    host = product.require_worker()

    master_facts = aio.http_log_probe_facts(
        product.podman, host.target_name, host.panel_domain,
        cover=host.reality_domain or "",
        vision=host.vision_domain or "",
        path=product.master.dashboard_path(),
        fault_upstream=True,
        case_id=case,
    )
    master = aio.require_safe_http_logs(
        case, master_facts, role="master",
        vision_exercised=bool(host.vision_domain),
    )

    # The refusal this probe reads is the managed worker name's own: /api/ is
    # closed there, while the camouflage name serves a site and answers an
    # unknown path with its own 404. Port 80, the HTTPS surface and the refusal
    # are therefore read on the worker's managed name, and the cover beside it.
    worker_facts = aio.http_log_probe_facts(
        product.podman, host.worker_name, host.worker_domain,
        cover=host.worker_reality_domain or "",
        vision=getattr(host, "worker_vision_domain", "") or "",
        verify=False,
        case_id=case,
    )
    worker = aio.require_safe_http_logs(
        case, worker_facts, role="worker",
        vision_exercised=bool(getattr(host, "worker_vision_domain", None)),
    )

    return {
        "master_marker_occurrences": master["marker_occurrences"],
        "master_refusal_events": master["refusal_events"],
        "master_cover_records": master["cover_records"],
        "master_edge_records": master["edge_records"],
        "master_vision_exercised": master["vision_exercised"],
        "master_missing_resource_status": master["missing_resource_status"],
        "master_upstream_down_status": master["upstream_down_status"],
        "master_upstream_restored": master["upstream_restored"],
        "worker_marker_occurrences": worker["marker_occurrences"],
        "worker_refusal_events": worker["refusal_events"],
        "worker_cover_records": worker["cover_records"],
        "worker_edge_records": worker["edge_records"],
        "worker_vision_exercised": worker["vision_exercised"],
        "worker_logs_inspected": worker["logs_inspected"],
        "worker_missing_resource_status": worker["missing_resource_status"],
    }


def case_worker_edge(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-WORKER-EDGE: the Worker's public 443 is the surface a scanner meets.

    The stream map reads the SNI before NGINX or a transport sees a byte, so
    every claim about the Worker's edge is made twice: once where the host keeps
    it — the three vhosts, the map, and the site those vhosts serve — and once
    from the independent client, which meets whatever the listener installed.

    The site is one claim: the primary name serves the cover root, every asset
    the front page points at is the Worker's own file byte for byte with the type
    NGINX's mime table gives it, and an unknown path keeps the brand's 404 page.
    The refusals are another: the four management paths are closed with no HTTP
    status at all, and the paths a scanner tries next are answered by the same
    404 page rather than by a server default. The name decides both: a client
    that asks for the primary name with the Panel in its Host header still gets
    the cover site and still meets the closure, and the certificate it receives
    names the name it asked for, never the header it sent.

    An unlisted name is the fallback's own claim. A handshake with no SNI at all
    — an IP literal, which CPython does not name — and a name the product never
    configured, written into the fixture zone for this case, both end on the
    camouflage site over the REALITY lineage instead of on a transport or an
    error. What a malformed ClientHello gets is a closure or a TLS alert, never
    an HTTP answer; a request that never completed a handshake may only be
    answered by the transport's own protocol. Public 443 keeps serving the site
    afterwards, so the malformed client did not take the listener with it.
    """
    case_id = WORKER_EDGE_CASE_ID
    host = product.require_worker()
    domain = host.worker_domain
    facts = worker_edge_facts(product, case_id)
    evidence: Dict[str, Any] = {"primary": domain, "camouflage": host.worker_reality_domain}

    evidence["vhost"] = require_worker_edge_vhost(case_id, host, facts)
    evidence["routes"] = require_worker_edge_routes(case_id, host, facts)

    index_sha256 = facts["cover"].get("index.html") or ""
    not_found_sha256 = facts["cover"].get("404.html") or ""
    require(
        case_id,
        index_sha256 and not_found_sha256,
        f"the Worker's cover root holds no index.html/404.html pair: {facts['cover']}",
    )
    require(
        case_id,
        index_sha256 != not_found_sha256,
        "the Worker's 404.html and index.html are the same document, so a missing path "
        "answered with the front page would read as a refusal",
    )
    index_text = facts["bodies"].get("index.html", "")
    require(
        case_id,
        index_text,
        "the Worker's front page could not be read, so the assets it points at cannot be "
        "measured",
    )
    evidence["site"] = {
        "root": require_worker_edge_served(
            case_id, "the primary name's front page",
            worker_edge_read(case_id, host, f"https://{domain}/"), index_sha256, "index.html",
        ),
    }
    require(
        case_id,
        domain in evidence["site"]["root"]["san"],
        f"https://{domain}/ presented a certificate for {evidence['site']['root']['san']}, "
        f"which does not name the primary name {domain}",
    )

    assets: Dict[str, Any] = {}
    for link in cover_site_links(index_text):
        document = cover_site_path(link)
        require(
            case_id,
            document in facts["assets"],
            f"the front page points at {link}, which the Worker's cover root does not ship: "
            f"{sorted(facts['assets'])}",
        )
        served = require_worker_edge_served(
            case_id, f"the asset {link}",
            worker_edge_read(case_id, host, f"https://{domain}{link}"),
            facts["assets"][document], document,
        )
        expected_type = COVER_SITE_ASSET_TYPES.get(os.path.splitext(document)[1].lower(), "")
        if expected_type:
            require(
                case_id,
                served["content_type"].startswith(expected_type),
                f"https://{domain}{link} was served as {served['content_type']!r} instead of "
                f"{expected_type!r}, so the page would not load it as it asks for it",
            )
        assets[link] = served
    require(
        case_id,
        any(asset["content_type"].startswith("text/css") for asset in assets.values()),
        f"none of the assets the front page points at is served as CSS: {sorted(assets)}",
    )
    require(
        case_id,
        any(asset["content_type"].startswith("image/svg") for asset in assets.values()),
        f"none of the assets the front page points at is served as SVG: {sorted(assets)}",
    )
    evidence["assets"] = assets
    evidence["unknown_path"] = require_worker_edge_not_found(
        case_id, "an unknown path",
        worker_edge_read(case_id, host, f"https://{domain}{WORKER_EDGE_UNKNOWN_PATH}"),
        not_found_sha256,
    )

    evidence["management"] = {
        path: require_worker_edge_refused(
            case_id, f"the management path {path}",
            worker_edge_read(case_id, host, f"https://{domain}{path}"),
        )
        for path in WORKER_EDGE_MANAGEMENT_PATHS
    }
    evidence["scanners"] = {
        path: require_worker_edge_not_found(
            case_id, f"the scanner path {path}",
            worker_edge_read(case_id, host, f"https://{domain}{path}"),
            not_found_sha256,
        )
        for path in WORKER_EDGE_SCANNER_PATHS
    }

    # The name decides the answer, not the header a client puts in its request:
    # the Panel's name in Host must not reach the Panel from this listener.
    mismatched_root = require_worker_edge_served(
        case_id, "the primary name carrying the Panel's Host header",
        worker_edge_read(
            case_id, host, f"https://{domain}/",
            headers=(f"Host: {host.panel_domain}",),
        ),
        index_sha256, "index.html",
    )
    require(
        case_id,
        host.panel_domain not in mismatched_root["san"],
        f"https://{domain}/ with Host: {host.panel_domain} presented a certificate naming "
        f"{host.panel_domain}: the Host header chose the answer, not the SNI",
    )
    evidence["mismatch"] = {
        "host_header": host.panel_domain,
        "site": mismatched_root,
        "management": require_worker_edge_refused(
            case_id, "a management path carrying the Panel's Host header",
            worker_edge_read(
                case_id, host, f"https://{domain}/api/nodes",
                headers=(f"Host: {host.panel_domain}",),
            ),
        ),
    }

    # An IP literal carries no SNI, which is the one handshake a client cannot
    # fake: whatever the fallback does with it is what an unconfigured scanner
    # meets. Either answer is the camouflage site's — a closure or the page.
    absent = worker_edge_read(case_id, host, f"https://{host.plan.worker_ip}/", insecure=True)
    if absent["probe"].get("status") is None:
        evidence["absent_sni"] = require_worker_edge_refused(
            case_id, "a handshake with no SNI", absent,
        )
    else:
        served = require_worker_edge_served(
            case_id, "a handshake with no SNI", absent, index_sha256, "index.html",
        )
        require(
            case_id,
            host.worker_reality_domain in served["san"],
            f"a handshake with no SNI was served the cover page over a certificate for "
            f"{served['san']}, which does not name the camouflage name "
            f"{host.worker_reality_domain}",
        )
        evidence["absent_sni"] = served

    # A name the product never configured, resolved to this host for the length
    # of the probe: the fallback can only be read as "this host answered it" if
    # the client resolves it to this host.
    base_zone = host.zone()
    try:
        zone = copy.deepcopy(base_zone)
        zone["records"][WORKER_EDGE_UNMAPPED_SNI] = {"A": [str(host.plan.worker_ip)]}
        host.write_dns_zone(zone)
        unmapped = require_worker_edge_served(
            case_id, "an SNI the product never configured",
            worker_edge_read(case_id, host, f"https://{WORKER_EDGE_UNMAPPED_SNI}/", insecure=True),
            index_sha256, "index.html",
        )
    finally:
        try:
            host.write_dns_zone(base_zone)
        except OSError:
            pass
    require(
        case_id,
        host.worker_reality_domain in unmapped["san"],
        f"https://{WORKER_EDGE_UNMAPPED_SNI}/ was served the cover page over a certificate for "
        f"{unmapped['san']}, which does not name the camouflage name "
        f"{host.worker_reality_domain}: the fallback did not reach the decoy",
    )
    evidence["unmapped_sni"] = dict(unmapped, name=WORKER_EDGE_UNMAPPED_SNI)

    # The malformed ClientHello is a TCP-level claim, so it is attempted over a
    # real socket from the client network that already reaches 443.
    attempts = [
        {"label": "worker-443", "address": str(host.plan.worker_ip), "port": 443,
         "timeout": WORKER_EDGE_PATH_TIMEOUT_SECONDS},
        {"label": f"worker-{DECOY_LISTENER_PORT}", "address": str(host.plan.worker_ip),
         "port": DECOY_LISTENER_PORT, "timeout": WORKER_EDGE_PATH_TIMEOUT_SECONDS},
        {"label": "worker-443-malformed", "address": str(host.plan.worker_ip), "port": 443,
         "timeout": WORKER_EDGE_PATH_TIMEOUT_SECONDS,
         "payload_b64": base64.b64encode(MALFORMED_CLIENT_HELLO).decode("ascii"),
         "read_reply": True},
    ]
    paths = denial.tcp_paths(product.podman, host.client_name, attempts)
    require(
        case_id,
        paths.get("returncode") == 0,
        f"the client could not attempt a connection to the Worker: {paths.get('detail') or ''}",
    )
    require(
        case_id,
        (paths.get("worker-443") or {}).get("outcome") == "CONNECTED",
        f"the client could not reach the Worker's 443 at all "
        f"({(paths.get('worker-443') or {}).get('outcome')}), so the attempts below prove "
        "nothing about this listener",
    )
    decoy_path = paths.get(f"worker-{DECOY_LISTENER_PORT}") or {}
    require(
        case_id,
        decoy_path.get("outcome") in ("REFUSED", "TIMEOUT", "UNREACHABLE"),
        f"the client reached the Worker's {DECOY_LISTENER_PORT} ({decoy_path.get('outcome')}), "
        "so the camouflage listener is a public surface",
    )
    malformed = paths.get("worker-443-malformed") or {}
    require(
        case_id,
        malformed.get("outcome") == "CONNECTED",
        f"the malformed ClientHello did not reach the Worker's 443 "
        f"({malformed.get('outcome')}), so its answer is not this listener's",
    )
    require(
        case_id,
        malformed.get("sent_bytes") == len(MALFORMED_CLIENT_HELLO),
        f"only {malformed.get('sent_bytes')!r} of the {len(MALFORMED_CLIENT_HELLO)} malformed "
        "bytes were sent, so the listener read something else",
    )
    reply = str(malformed.get("reply_preview") or "")
    require(
        case_id,
        "HTTP/" not in reply,
        f"a malformed ClientHello was answered with an HTTP response ({reply[:160]!r}), so "
        "public 443 speaks HTTP to a client that never completed a handshake",
    )
    require(
        case_id,
        malformed.get("reply_closed") or not reply or reply[:1] in ("\x15", "\x16"),
        f"after a malformed ClientHello the listener neither closed nor answered at the TLS "
        f"layer: {reply[:160]!r} ({malformed.get('reply_bytes')!r} bytes)",
    )
    evidence["paths"] = {
        "443": paths.get("worker-443", {}),
        f"{DECOY_LISTENER_PORT}": decoy_path,
        "malformed": malformed,
    }

    evidence["still_serving"] = require_worker_edge_served(
        case_id, "the primary name after the malformed handshake",
        worker_edge_read(case_id, host, f"https://{domain}/"), index_sha256, "index.html",
    )
    return evidence


def worker_edge_map_write_script(text: str) -> str:
    """Install one exact stream-map body on the Worker and reload what reads it.

    The body is written as a synced sibling renamed over the managed file, and
    the reload only runs once ``nginx -t`` accepted it: a migration the case
    simulates has to be a configuration the host actually serves, or the answer
    read from the client would be about a file nothing loaded.
    """
    payload = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"""set -Eeuo pipefail
target={shlex.quote(WORKER_EDGE_STREAM)}
tmp="${{target}}.e2e.$$"
trap 'rm -f "$tmp"' EXIT
printf '%s' {shlex.quote(payload)} | base64 -d > "$tmp"
sync
mv "$tmp" "$target"
sync
trap - EXIT
nginx -t
systemctl reload nginx
printf 'written\\t%s\\n' "$(sha256sum "$target" | cut -d' ' -f1)"
"""


def legacy_map_text(case_id: str, text: str, domain: str) -> str:
    """The same map with the primary name moved to the camouflage port, counted first.

    A legacy Worker is exactly this: a host whose primary name terminates on the
    site listener instead of on the transport vhost, so a management path is
    answered by the site rather than closed. The substitution is anchored on the
    whole line and refused unless it matches exactly once, because the same
    shape appears once per configured name.
    """
    old = f"    {domain} 127.0.0.1:{WORKER_EDGE_PRIMARY_PORT};"
    new = f"    {domain} 127.0.0.1:{DECOY_LISTENER_PORT};"
    matches = text.count(old)
    require(
        case_id,
        matches == 1,
        f"the Worker's stream map carries {matches} `{old.strip()}` lines instead of exactly "
        "one, so the legacy identity cannot be simulated without guessing which name it "
        "belonged to",
    )
    return text.replace(old, new)


def worker_cluster_identity(case_id: str, product: MultiNodeProduct) -> Dict[str, Any]:
    """What the Panel says the Worker is: its node record and the Hosts it owns.

    A re-provision rewrites the edge this host serves; it may not change which
    node that is or which Host records its clients were handed. The values are
    the Panel's own digests, so two reads of the same cluster compare equal
    without the report carrying an identifier.
    """
    cluster = product.cluster_facts(case_id)
    nodes = (cluster.get("nodes") or {}).get("records") or []
    node = next(
        (record for record in nodes if record.get("name") == topology.WORKER_NODE_NAME), None,
    )
    require(
        case_id,
        node is not None,
        f"GET /api/nodes lists no {topology.WORKER_NODE_NAME!r} node: "
        f"{[record.get('name') for record in nodes]}",
    )
    hosts = (cluster.get("hosts") or {}).get("records") or []
    owned = sorted(
        (
            str(record.get("uuid") or ""),
            str(record.get("remark") or ""),
            str(record.get("sni") or ""),
            str(record.get("inbound") or ""),
        )
        for record in hosts
        if node.get("uuid") in (record.get("nodes") or [])
    )
    require(
        case_id,
        owned,
        "the Panel publishes no Host that names the Worker, so its clients would be handed "
        "records that are not this node's",
    )
    return {
        "node": {
            "uuid": node.get("uuid"),
            "profile": node.get("profile"),
            "inbounds": list(node.get("inbounds") or []),
        },
        "hosts": owned,
    }


def worker_renewal_answer(case_id: str, product: MultiNodeProduct,
                          host: topology.MultiNodeTopology) -> Dict[str, Any]:
    """Port 80 answers an HTTP-01 challenge for the names this Worker owns.

    A re-provision that rewrites the edge carries the renewal path with it, so
    the case writes a token into the Worker's own webroot and fetches it through
    the product's port 80 vhost from the client — the exchange certbot performs
    when a lineage is renewed, read on the side the answer is served from.
    """
    written = product.podman.exec_bash(
        host.worker_name, acme_challenge_script(ACME_CHALLENGE_TOKEN),
        check=False, timeout=120,
    )
    require(
        case_id,
        written.returncode == 0,
        f"the Worker could not write its own challenge token: "
        f"{(written.stderr or '').strip()[-400:]}",
    )
    read = product.podman.exec_bash(
        host.worker_name, acme_vhost_script(ACME_WORKER_VHOST, host.panel_domain),
        check=False, timeout=120,
    )
    require(
        case_id,
        read.returncode == 0,
        f"the Worker could not read its port 80 tree: {(read.stderr or '').strip()[-400:]}",
    )
    facts = require_acme_vhost(
        case_id, "the Worker", parse_acme_vhost(read.stdout or ""),
        [host.worker_domain, host.worker_reality_domain], True,
    )
    return {
        "vhost": ACME_WORKER_VHOST,
        "server_name": facts["server_name"],
        "listen": facts["listen"],
        "root": facts["root"],
        "challenge": acme_challenge_fetch(
            case_id, host, host.worker_domain, ACME_CHALLENGE_TOKEN,
        ),
    }


def case_worker_migration(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-MIGRATE: re-provisioning an installed Worker rewrites its edge, on purpose.

    A Worker that still carries another edge identity — a primary name that
    terminated on the site listener — is what a host provisioned by an older
    payload looks like. The case builds that state from the running map (one
    counted line), reloads it, and reads the weaker answer from the client: the
    management path is answered by the site's 404 page instead of being closed.

    The operator's own `node reapply`, with no terminal and no confirmation,
    must then refuse before the payload is streamed: nothing about this host may
    change without the operator's word, and the preview it prints names the
    identity this run would serve. The confirmed run — the same command with the
    `GOWAVE_MIGRATE_EXISTING=yes` the preview asks for — has to adopt the edge:
    the routes, the three vhosts and the cover site come back byte for byte as
    the product renders them, the management path is closed again, the port 80
    vhost answers the same HTTP-01 challenge it answered before, and the Panel
    still reports the same node and the same Host records for this Worker.

    The map is restored from the snapshot before the case returns, so a defect
    here cannot leave the following cases reading a host this case broke.
    """
    case_id = WORKER_MIGRATION_CASE_ID
    host = product.require_worker()
    domain = host.worker_domain
    evidence: Dict[str, Any] = {"worker": host.worker_node_name, "primary": domain}

    baseline = worker_edge_facts(product, case_id)
    evidence["vhost"] = require_worker_edge_vhost(case_id, host, baseline)
    product_routes = require_worker_edge_routes(case_id, host, baseline)
    evidence["routes"] = product_routes
    original_text = baseline["stream"]["text"]
    not_found_sha256 = baseline["cover"].get("404.html") or ""
    require(
        case_id,
        original_text and baseline["stream"]["sha256"] and not_found_sha256,
        "the Worker's stream map or its 404 page could not be read, so the migration it "
        "carried could not be compared against what it serves now",
    )
    digests = {
        "stream": baseline["stream"]["sha256"],
        "vhosts": {key: entry["sha256"] for key, entry in baseline["vhosts"].items()},
        "cover": dict(baseline["cover"]),
        "assets": dict(baseline["assets"]),
    }
    identity = worker_cluster_identity(case_id, product)
    evidence["identity"] = identity
    renewal = worker_renewal_answer(case_id, product, host)
    evidence["renewal"] = renewal

    legacy_text = legacy_map_text(case_id, original_text, domain)
    legacy_sha256 = hashlib.sha256(legacy_text.encode("utf-8")).hexdigest()
    restored = False
    try:
        written = product.podman.exec_bash(
            host.worker_name, worker_edge_map_write_script(legacy_text),
            check=False, timeout=WORKER_EDGE_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            written.returncode == 0,
            "the Worker could not be put into the legacy identity this case needs: "
            f"{(written.stderr or written.stdout or '').strip()[-600:]}",
        )
        legacy = worker_edge_facts(product, case_id)
        require(
            case_id,
            legacy["routes"].get(domain) == f"127.0.0.1:{DECOY_LISTENER_PORT}",
            f"the legacy map did not take effect: {domain} goes to "
            f"{legacy['routes'].get(domain)!r}",
        )
        require(
            case_id,
            legacy["stream"]["sha256"] == legacy_sha256,
            f"the Worker reloaded a stream map that is not the legacy one "
            f"({legacy['stream']['sha256']} vs {legacy_sha256})",
        )
        weaker = worker_edge_read(case_id, host, f"https://{domain}/api/nodes", insecure=True)
        evidence["legacy"] = {
            "routes": dict(legacy["routes"]),
            "management_path": require_worker_edge_not_found(
                case_id, "the legacy edge's management path", weaker, not_found_sha256,
            ),
        }

        refused = product.podman.exec_bash(
            host.target_name, node_reapply_script(host.worker_node_name, confirmed=False),
            check=False, timeout=WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS,
        )
        output = f"{refused.stdout or ''}{refused.stderr or ''}"
        require(
            case_id,
            refused.returncode != 0,
            f"`node reapply` with no terminal and no confirmation exited 0, so a re-provision "
            f"rewrote this Worker's edge without the operator's word: {output.strip()[-600:]}",
        )
        for token, why in (
            (f"Edge migration preview for Worker {host.worker_node_name}",
             "the preview that names the Worker it would rewrite"),
            (f"{domain} -> 127.0.0.1:{WORKER_EDGE_PRIMARY_PORT}",
             "the identity this run would serve"),
            (f"{host.worker_reality_domain} -> 127.0.0.1:{WORKER_EDGE_REALITY_PORT}",
             "the camouflage route this run would serve"),
            ("GOWAVE_MIGRATE_EXISTING=yes", "the confirmation it asks the operator for"),
            ("there is no terminal to confirm it on", "the reason it refused"),
        ):
            require(
                case_id,
                token in output,
                f"the refused re-provision does not carry {why} ({token!r}): "
                f"{output.strip()[-600:]}",
            )
        require(
            case_id,
            "Re-applying the Worker payload" not in output,
            f"the refused re-provision streamed the payload anyway: {output.strip()[-600:]}",
        )
        unchanged = worker_edge_facts(product, case_id)
        require(
            case_id,
            unchanged["stream"]["sha256"] == legacy_sha256,
            f"the refused re-provision still rewrote the Worker's stream map "
            f"({unchanged['stream']['sha256']} vs {legacy_sha256}), so a run with no "
            "confirmation changed the host",
        )
        require(
            case_id,
            unchanged["routes"].get(domain) == f"127.0.0.1:{DECOY_LISTENER_PORT}",
            f"the refused re-provision moved {domain} to "
            f"{unchanged['routes'].get(domain)!r}, so it rewrote the edge it refused to migrate",
        )
        evidence["refused"] = {
            "returncode": refused.returncode,
            "preview": output.strip().splitlines()[-3:],
            "stream_sha256": unchanged["stream"]["sha256"],
        }

        confirmed = product.podman.exec_bash(
            host.target_name, node_reapply_script(host.worker_node_name),
            check=False, timeout=WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS,
        )
        require(
            case_id,
            confirmed.returncode == 0,
            f"the confirmed `node reapply` exited {confirmed.returncode}: "
            f"{(confirmed.stderr or confirmed.stdout or '').strip()[-800:]}",
        )
        adopted = worker_edge_facts(product, case_id)
        evidence["adopted"] = {
            "routes": require_worker_edge_routes(case_id, host, adopted),
            "vhost": require_worker_edge_vhost(case_id, host, adopted),
            "stream_sha256": adopted["stream"]["sha256"],
        }
        require(
            case_id,
            adopted["stream"]["sha256"] == digests["stream"],
            f"the adopted stream map is not the one the product rendered before the legacy "
            f"identity ({adopted['stream']['sha256']} vs {digests['stream']}): "
            f"{sorted(adopted['routes'].items())}",
        )
        adopted_vhosts = {key: entry["sha256"] for key, entry in adopted["vhosts"].items()}
        require(
            case_id,
            adopted_vhosts == digests["vhosts"],
            "the adopted vhosts differ from the ones the host served before the legacy "
            f"identity: {adopted_vhosts} vs {digests['vhosts']}",
        )
        require(
            case_id,
            dict(adopted["cover"]) == digests["cover"],
            f"the adopted cover site differs from the rendered one: {adopted['cover']} vs "
            f"{digests['cover']}",
        )
        require(
            case_id,
            dict(adopted["assets"]) == digests["assets"],
            "the adopted cover assets differ from the rendered ones: "
            f"{sorted(set(adopted['assets'].items()) ^ set(digests['assets'].items()))}",
        )
        restored = True
        evidence["adopted"]["management"] = require_worker_edge_refused(
            case_id, "the adopted edge's management path",
            worker_edge_read(case_id, host, f"https://{domain}/api/nodes"),
        )
        adopted_renewal = worker_renewal_answer(case_id, product, host)
        require(
            case_id,
            adopted_renewal == renewal,
            "the adopted edge does not answer the renewal path the host carried before the "
            f"legacy identity: {adopted_renewal} vs {renewal}, so a later `certbot renew` "
            "would have nothing to revalidate through",
        )
        evidence["renewal_unchanged"] = adopted_renewal == renewal
        after = worker_cluster_identity(case_id, product)
        require(
            case_id,
            after == identity,
            "re-provisioning the Worker changed what the Panel publishes about it: "
            f"{after} vs {identity}; the registration, node UUID, profile and Host records "
            "are reused, not recreated",
        )
        evidence["identity_unchanged"] = after == identity
        evidence["connected"] = bool(
            product.wait_for_worker_connection(
                case_id, True, RESTART_TIMEOUT_SECONDS,
            ).get("connected")
        )
    finally:
        if not restored:
            # The cluster is the state later cases read, so the map this case
            # replaced is put back even when a check above failed. A restore
            # failure must not replace the error being reported.
            try:
                product.podman.exec_bash(
                    host.worker_name, worker_edge_map_write_script(original_text),
                    check=False, timeout=WORKER_EDGE_TIMEOUT_SECONDS,
                )
            except Exception:  # noqa: BLE001 - the case's own failure is the report
                pass
    return evidence


def verify_public_tls_sni(
    product: MultiNodeProduct, case_id: str, domain: str, ip: str, port: int = 443
) -> bool:
    """Verify a domain's public TLS certificate from the independent client.

    The probe runs in the client container with the run's own CA anchored, which
    is the same vantage the data-plane cases use: the Master's system trust
    store does not carry the fixture CA. The URL is the
    name, not the address, so the handshake carries the SNI the certificate must
    cover; `expect_san` makes the probe fail unless the certificate names it.
    """
    host = product.require_installed()
    url = f"https://{domain}/" if port == 443 else f"https://{domain}:{port}/"
    report = host.client_http(url, expect_san=(domain,), timeout=WORKER_EDGE_PROBE_TIMEOUT_SECONDS)
    return report.get("returncode") == 0


def describe_security(security: Dict[str, Any]) -> str:
    """Name the controls that made a report not ready, not just the verdict.

    The diagnostic bundle is written `root:root 0700`, so a bare `'failed'` in a
    case message is not reproducible without root on the runner. The report is
    already in hand here, so the message carries the evidence instead.
    """
    report = security.get("report") or {}
    controls = report.get("controls") or {}
    broken = [
        f"{name}={control.get('status')}"
        + (f"/{control.get('reason_code')}" if control.get("reason_code") else "")
        + (f"/recovery={control.get('recovery')}" if control.get("recovery") not in (None, "verified") else "")
        for name, control in sorted(controls.items())
        if control.get("policy") == "required" and control.get("status") != "verified"
        or control.get("recovery") in {"failed", "unknown"}
        or (control.get("policy") == "best-effort"
            and control.get("status") == "failed"
            and control.get("recovery") != "verified")
    ]
    detail = ", ".join(broken) if broken else "no control reported a failure"
    # The age of the report is part of the answer: a verdict read while the
    # product is rewriting the report describes a moment, not a host, so the
    # message says when the report it judged was written.
    generated = report.get("generated_at") or report.get("generatedAt")
    age = f", report written {generated}" if generated else ""
    return f"{security.get('ready')!r} ({detail}{age}) {(security.get('error') or '')[:300]}".strip()


def verify_worker_security_readback_via_ssh(
    product: MultiNodeProduct, case_id: str, worker
) -> Dict[str, Any]:
    """Read a Worker's security report via SSH using the managed.py helper.

    The transport is the Worker's public address, the one the operator added the
    node by and the harness pinned the host key under: the containers' resolver
    is the fixture DNS, not podman's, so a container name does not resolve from
    the Master and `ssh root@worker-<id>` fails with `Could not resolve hostname`.

    The Master source is the run's own control address, not a fixed one: the
    install derived the Worker's allow rule from ``plan.target_ip``, and the
    subnet each cell draws is picked per run. A hard-coded address matched only
    the cell that drew that pool and made every other cell read a policy it had
    never been given.
    """
    cmd = (
        f"timeout 45 ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes "
        f"-o ConnectTimeout=5 -o ClearAllForwardings=yes -o ForwardAgent=no "
        f"-o UpdateHostKeys=no -p 22 root@{worker.plan.worker_ip} "
        f"'python3 - --worker-security-readback 3002 {worker.plan.target_ip} \"\" best-effort' "
        f"< {topology.REPO_IN_CONTAINER}/assets/security/managed.py"
    )
    # A re-apply next door rewrites the Worker's report, so the readback can
    # catch it mid-write and judge a moment instead of a host: this run read
    # `firewall=failed` while the same file said `verified` a minute later. The
    # readback therefore waits, bounded, for a report observed after the case
    # started, and says when it could not get one.
    from datetime import datetime, timezone
    from modules.security_report import observed_at, readiness

    started = datetime.now(timezone.utc)
    attempts = max(1, WORKER_REPORT_FRESH_SECONDS // WORKER_REPORT_POLL_SECONDS)
    last: Dict[str, Any] = {}
    for attempt in range(attempts + 1):
        result = product.podman.exec_bash(
            product.require_installed().target_name, cmd, check=False, timeout=60)
        if result.returncode != 0:
            return {"ready": "ssh_failed", "error": result.stderr}
        try:
            report = json.loads(result.stdout)
        except Exception as exc:
            return {"ready": "parse_failed", "error": str(exc)}
        try:
            fresh = observed_at(report) >= started
        except Exception:
            fresh = False
        last = {"ready": readiness(report), "report": report}
        if fresh or last["ready"] != "failed":
            return last
        if attempt == attempts:
            # The bound ran out with a report that predates the case: that is a
            # stale reading, not a failed control, and it says so.
            last["stale"] = True
            return last
        wait_for_fresh_report(WORKER_REPORT_POLL_SECONDS)
    return last


# ------------------------------------------------- NGX-PIN: the pinned NGINX on both roles
#
# The unit tests prove the selection logic against a stubbed toolchain, and the
# installer claims a specific package; neither of those is a fact about an
# installed host. This case reads the three things the pin promises from the
# hosts themselves: the package revision, the Stream SNI build flags, and the
# evidence that the package came from the downloaded pin rather than the
# distribution archive. The distribution revisions differ from the vendor's
# (`1.26.3-3+deb13u11` against `1.30.8-1~trixie`), so a suite-suffixed revision
# cannot be produced by the archive at all.
# How long a readback waits for a report the product has written since the case
# began, and how often it re-reads while waiting. A re-apply next door rewrites
# the Worker's report, so a verdict taken mid-write describes a moment rather
# than a host; the wait is bounded so a genuinely failed control still fails.
WORKER_REPORT_FRESH_SECONDS = 180
WORKER_REPORT_POLL_SECONDS = 10

NGINX_PIN_CASE_ID = "NGX-PIN"
NGINX_PIN_VERSION = "1.30.8"
NGINX_PIN_TIMEOUT_SECONDS = 420
NGINX_PIN_SUITE = {
    "debian-12": "bookworm",
    "debian-13": "trixie",
    "ubuntu-24.04": "noble",
    "ubuntu-26.04": "resolute",
}
NGINX_PIN_STREAM_FLAGS = ("--with-stream", "--with-stream_ssl_preread_module")


def nginx_pin_facts(product: MultiNodeProduct, case_id: str, role: str,
                    container: str, suite: str) -> Dict[str, Any]:
    """Read the installed revision, the Stream flags and the install's origin."""
    expected = f"{NGINX_PIN_VERSION}-1~{suite}"
    package = product.podman.exec_bash(container, "dpkg-query -W nginx", check=False, timeout=30)
    fields = package.stdout.split()
    require(case_id, len(fields) == 2 and fields[0] == "nginx" and fields[1] == expected,
            f"{role}: installed NGINX is {package.stdout.strip()!r}, "
            f"expected 'nginx {expected}'")
    built = product.podman.exec_bash(container, "nginx -V 2>&1", check=False, timeout=30)
    for flag in NGINX_PIN_STREAM_FLAGS:
        require(case_id, flag in built.stdout,
                f"{role}: nginx -V does not report {flag}, so the Stream SNI plane is "
                f"not built into the pinned package: {(built.stdout or built.stderr)[:300]!r}")
    history = product.podman.exec_bash(
        container, "cat /var/log/apt/history.log 2>/dev/null", check=False, timeout=30)
    require(case_id, f"nginx_{expected}_" in history.stdout,
            f"{role}: the package history never installed nginx_{expected}_<arch>.deb, so "
            f"the installed package did not come from the approved download")
    return {"version": fields[1], "stream": "static", "origin": "approved download"}


def case_nginx_pin(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-PIN: both roles run the pinned official NGINX with static Stream SNI."""
    case_id = NGINX_PIN_CASE_ID
    suite = NGINX_PIN_SUITE.get(product.distribution)
    require(case_id, suite is not None,
            f"the run's distribution {product.distribution!r} has no approved NGINX suite")
    master = nginx_pin_facts(
        product, case_id, "master", product.require_installed().target_name, suite)
    host = product.require_worker()
    worker = nginx_pin_facts(product, case_id, "worker", host.worker_name, suite)
    return {"suite": suite, "master": master, "worker": worker}


# ------------------------------------------------- MN-WORKER-RESUME: Worker resume verifies TLS and security
#
# A resumed run reaches `wizard_onboard_nodes` with `GOWAVE_DRAFT_RESUMED=1`:
# the Panel is verified without a reinstall, then every Worker with a
# `verified` checkpoint is rechecked by `_wizard_recheck_verified_node` -- the
# public TLS certificate for each name it owns (primary, camouflage, optional
# vision) at the Worker's public 443, and the effective-state security report
# over trusted, non-interactive SSH. A failure holds only that Worker as
# indeterminate; it neither repeats the registration nor touches the Master.
#
# The suite's NODE_ADD case already provisioned the Worker through the
# operator's command, so this case verifies the live host instead of
# reinstalling it: a reinstall would prove the install, not the re-verification
# the resume path performs.
def case_worker_resume(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-WORKER-RESUME: a resumed run re-verifies Worker TLS and security state."""
    case_id = WORKER_RESUME_CASE_ID
    host = product.require_worker()
    evidence: Dict[str, Any] = {"topology": "multi-node", "resume": True}

    record = product.wait_for_worker_connection(case_id, True, RESTART_TIMEOUT_SECONDS)
    require(case_id, record.get("connected") is True,
            f"the Panel does not report the Worker connected before resume: {record!r}")
    evidence["connected"] = True

    for label, domain in (("primary", host.worker_domain),
                          ("reality", host.worker_reality_domain),
                          ("vision", host.worker_vision_domain)):
        if not domain:
            continue
        tls_ok = verify_public_tls_sni(product, case_id, domain, host.plan.worker_ip, 443)
        require(case_id, tls_ok,
                f"the Worker does not serve a valid certificate for its {label} name {domain}")
        evidence[f"tls_{label}"] = "verified"

    security = verify_worker_security_readback_via_ssh(product, case_id, host)
    require(case_id, security.get("ready") in ("ready", "ready-with-warnings"),
            f"the Worker security readback is not ready: {describe_security(security)}")
    evidence["security"] = security.get("ready")

    # Holding one Worker must not take the Master with it: the Panel keeps
    # serving while the Worker is re-verified.
    master = product.podman.exec_bash(host.target_name, "systemctl is-active gowave.service", check=False)
    require(case_id, master.stdout.strip() == "active",
            f"the Master Panel is {master.stdout.strip()!r} during Worker re-verification")
    evidence["master_panel"] = "active"
    evidence["resume_verification"] = {
        "panel_verified": True,
        "tls": sorted(key for key in evidence if key.startswith("tls_")),
        "security": evidence["security"],
    }
    return evidence


# ------------------------------------------------- MN-RESUME-IDENTITY: a held Worker does not take its sibling
#
# A resumed draft can hold one Worker as indeterminate and leave another
# verified. The two promises are read here on the live cluster: the held Worker
# is stopped before any Panel write (its recorded machine does not answer), and
# the surviving Worker keeps the checkpoint key it was reviewed under instead of
# being renumbered onto its sibling's key. Neither Worker is registered again or
# reinstalled, so the Panel's UUID and the Worker's unit identity do not move.

def resume_identity_script(worker_domain: str, worker_ip: str, alias_domain: str) -> str:
    """The shipped resume path, given a replaced Worker and a healthy sibling.

    One process builds the draft the interrupted run would have left: two
    planned Workers, the first bound to a machine that does not answer, the
    second bound to the digest this host computes from the Worker's own
    `/etc/machine-id`. The Panel readback is the real one, and the only stub is
    the trusted SSH observation for the alias, which has no machine to answer.
    """
    return "\n".join([
        "set -Eeuo pipefail",
        f"source {topology.REPO_IN_CONTAINER}/gowave-auto.sh",
        "trap - ERR",
        "set +e",
        "GOWAVE_STATE_DIR=$(mktemp -d); export GOWAVE_STATE_DIR",
        'export GOWAVE_DRAFT_PATH="$GOWAVE_STATE_DIR/active.json"',
        "export GOWAVE_SSH_KNOWN_HOSTS=/root/.ssh/known_hosts",
        "export GOWAVE_PLAN_VARIANT=multi-node",
        "export GOWAVE_DRAFT_RESUMED=1",
        "export STATE_FILE=/var/lib/gowave-auto-nginx/state.json",
        "export CREDENTIALS_FILE=/root/gowave-credentials.txt",
        f"worker_domain={shlex.quote(worker_domain)}",
        f"worker_ip={shlex.quote(worker_ip)}",
        f"alias_domain={shlex.quote(alias_domain)}",
        'machine=$(timeout 10 ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes '
        '-o ConnectTimeout=5 "root@$worker_ip" cat /etc/machine-id 2>/dev/null || true)',
        'machine=$(printf "%s" "$machine" | tr -d "[:space:]")',
        'digest=$(printf "gowave-worker-binding-v1\\n%s" "$machine" | sha256sum | cut -d" " -f1)',
        'if [ ${#digest} != 64 ]; then echo "NO_DIGEST"; exit 3; fi',
        'revision=$(draft_installer_revision)',
        'echo "DIGEST_OK=1"',
        "python3 - \"$worker_domain\" \"$worker_ip\" \"$alias_domain\" \"$digest\" "
        "\"$STATE_FILE\" \"$GOWAVE_STATE_DIR\" \"$revision\" <<'PY'",
        "import json",
        "import sys",
        "",
        "worker, ip, alias, digest, state_path, out, revision = sys.argv[1:]",
        "state = json.load(open(state_path))",
        'entry = next(node for node in state["nodes"] if node["address"] == ip)',
        "plan = {",
        '    "kind": "install",',
        '    "topology": "multi-node",',
        '    "language": "en",',
        '    "installer_revision": revision,',
        '    "answers": {"primary_domain": worker},',
        '    "nodes": {',
        '        "node-1": {"primary_domain": alias, "ssh_port": 22},',
        '        "node-2": {"primary_domain": worker, "reality_domain": entry.get("realityDomain", ""), "ssh_port": 22},',
        "    },",
        "}",
        'open(out + "/plan.json", "w").write(json.dumps(plan))',
        "forged = {",
        '    "state": "verified",',
        '    "stage": "complete",',
        '    "attempt": 1,',
        '    "node_uuid": "deadbeef-dead-4ead-8ead-deadbeefdead",',
        '    "machine_binding": {"version": 1, "digest": "f" * 64},',
        "}",
        'open(out + "/node-1.json", "w").write(json.dumps(forged))',
        "real = {",
        '    "state": "verified",',
        '    "stage": "complete",',
        '    "attempt": 1,',
        '    "node_uuid": entry["uuid"],',
        '    "profile_uuid": entry.get("profileUuid", ""),',
        '    "host_uuids": entry.get("hostUuids") or [],',
        '    "node_name": entry["name"],',
        '    "machine_binding": {"version": 1, "digest": digest},',
        "}",
        'open(out + "/node-2.json", "w").write(json.dumps(real))',
        "PY",
        f'store() {{ PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -m modules.deployment_state --path "$GOWAVE_DRAFT_PATH" "$@"; }}',
        'store --plan < "$GOWAVE_STATE_DIR/plan.json" || { echo "PLAN_FAILED"; exit 4; }',
        'store --checkpoint node-1 < "$GOWAVE_STATE_DIR/node-1.json" || { echo "CP1_FAILED"; exit 4; }',
        'store --checkpoint node-2 < "$GOWAVE_STATE_DIR/node-2.json" || { echo "CP2_FAILED"; exit 4; }',
        'echo "DRAFT_OK=1"',
        'plan_document=$(draft_load)',
        'draft_restore <<< "$plan_document"',
        'expected=$(store --expectation node-2)',
        'verdict=0; verdict_text=$(recovery_binding_verdict "$expected" "$worker_domain" 22) || verdict=$?',
        'echo "VERDICT2=$verdict:$verdict_text"',
        "rc=0; recovery_reconcile_resume_nodes || rc=$?",
        'echo "RECONCILE_RC=$rc"',
        'echo "STOPPED=${RESUME_STOPPED_NODES[*]:-}"',
        'echo "REAPPLIED=${RESUME_REAPPLIED_NODES[*]:-}"',
        "recovery_exclude_stopped_nodes",
        'echo "KEYS=${GOWAVE_PLAN_NODE_KEYS[*]:-}"',
        'echo "NAMES=${GOWAVE_PLAN_NODE_NAMES[*]:-}"',
        'real_confirmed=0; _worker_binding_confirmed node-2 "$worker_domain" && real_confirmed=1',
        'echo "REAL_CONFIRMED=$real_confirmed"',
        'alias_confirmed=0; _worker_binding_confirmed node-1 "$alias_domain" && alias_confirmed=1',
        'echo "ALIAS_CONFIRMED=$alias_confirmed"',
        'GOWAVE_PLAN_NODE_NAMES=("$alias_domain")',
        'GOWAVE_PLAN_NODE_CAMOUFLAGE=("cam.$alias_domain")',
        'GOWAVE_PLAN_NODE_VISION=("")',
        'GOWAVE_PLAN_NODE_KEYS=(node-1)',
        'GOWAVE_PLAN_NODE_LABELS=("")',
        'retry_rows=("$(printf "%s\\tFAILED\\tscan\\tx" "$alias_domain")")',
        'retry_ran=0; _retry_single_node retry_rows "$alias_domain" 127.0.0.1 >/dev/null 2>&1 && retry_ran=1',
        'echo "RETRY_RAN=$retry_ran"',
        'echo "N1=$(draft_checkpoint_state node-1)"',
        'echo "N2=$(draft_checkpoint_state node-2)"',
        'echo "R1=$(draft_checkpoint_field node-1 reason_code)"',
        'echo "R2=$(draft_checkpoint_field node-2 reason_code)"',
    ])


def case_resume_identity(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-RESUME-IDENTITY: the held Worker stops, its sibling keeps its key."""
    case_id = RESUME_IDENTITY_CASE_ID
    host = product.require_installed()
    worker = product.require_worker()
    facts = product.panel_surface(case_id)
    nodes = (facts.get("surface") or {}).get("nodes") or {}
    uuids = nodes.get("uuids") or {}
    worker_uuid = uuids.get(topology.WORKER_NODE_NAME) or ""
    require(case_id, bool(worker_uuid),
            f"the Panel does not list {topology.WORKER_NODE_NAME!r}: {nodes!r}")

    before = product.podman.exec_bash(
        worker.target_name, "systemctl show gowave-node -p MainPID -p ActiveEnterTimestamp",
        check=False, timeout=30)
    require(case_id, before.returncode == 0,
            f"the Worker unit cannot be read before the resume: {before.stderr!r}")

    proc = product.podman.exec_bash(
        host.target_name,
        resume_identity_script(worker.worker_domain, str(host.plan.worker_ip),
                               f"worker-one.{topology.COVER_APEX}"),
        check=False, timeout=RESUME_IDENTITY_TIMEOUT_SECONDS)
    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    markers = dict(
        line.split("=", 1) for line in (proc.stdout or "").splitlines() if "=" in line
    )
    require(case_id, markers.get("DRAFT_OK") == "1",
            f"the resume draft was not written: {output[-1200:]}")
    require(case_id, markers.get("RECONCILE_RC") in ("0", "3"),
            f"reconciliation did not finish: {output[-1200:]}")
    require(case_id, markers.get("STOPPED") == "node-1",
            f"the replaced Worker was not the one held: {markers.get('STOPPED')!r}; "
            f"verdict={markers.get('VERDICT2')!r} reason1={markers.get('R1')!r} "
            f"reason2={markers.get('R2')!r}; {output[-800:]}")
    require(case_id, markers.get("REAPPLIED", "") == "",
            f"a held resume re-applied a Panel association: {markers.get('REAPPLIED')!r}")
    require(case_id, markers.get("KEYS") == "node-2",
            f"the surviving Worker was renumbered onto its sibling: {markers.get('KEYS')!r}")
    require(case_id, markers.get("NAMES") == worker.worker_domain,
            f"the batch was not left with the surviving Worker: {markers.get('NAMES')!r}")
    require(case_id, markers.get("REAL_CONFIRMED") == "1",
            "the surviving Worker's own machine binding was not confirmed")
    require(case_id, markers.get("ALIAS_CONFIRMED") == "0",
            "a Worker with no machine evidence was accepted")
    require(case_id, markers.get("RETRY_RAN") == "0",
            "the held Worker was offered for a blind retry")
    require(case_id, markers.get("N1") == "indeterminate",
            f"the held Worker's checkpoint was not stopped: {markers.get('N1')!r}")
    require(case_id, markers.get("N2") == "verified",
            f"the surviving Worker's checkpoint was changed: {markers.get('N2')!r}")

    after = product.podman.exec_bash(
        worker.target_name, "systemctl show gowave-node -p MainPID -p ActiveEnterTimestamp",
        check=False, timeout=30)
    require(case_id, (after.stdout or "") == (before.stdout or ""),
            "the surviving Worker's unit identity moved across the held resume")

    # A resume authorises no key of its own, and the onboarding that ran before it
    # must have revoked the temporary one: the Worker keeps neither the timer nor
    # the revoke helper.
    leftovers = product.podman.exec_bash(
        worker.target_name,
        "ls /etc/systemd/system/gowave-temp-key-*.timer 2>/dev/null | wc -l",
        check=False, timeout=30)
    require(case_id, (leftovers.stdout or "").strip() == "0",
            f"temporary access survives the resume: {leftovers.stdout!r}")

    facts_after = product.panel_surface(case_id)
    nodes_after = (facts_after.get("surface") or {}).get("nodes") or {}
    require(case_id,
            (nodes_after.get("uuids") or {}).get(topology.WORKER_NODE_NAME) == worker_uuid,
            "the Panel's Worker registration changed during a held resume")
    require(case_id,
            len((nodes_after.get("names") or [])) == len((nodes.get("names") or [])),
            "a held resume added or removed a Panel node")
    return {
        "topology": "multi-node",
        "held": markers.get("STOPPED"),
        "keys": markers.get("KEYS"),
        "reconcile_rc": markers.get("RECONCILE_RC"),
        "panel_uuid_unchanged": True,
        "temporary_access_revoked": True,
        "worker_unit_unchanged": True,
    }


# ------------------------------------------------- MN-COMPOSED-MIXED: failure, retry, interruption and restart
#
# A full mixed topology -- the Panel and its local Node on the Master, one remote
# Worker -- runs through the operator's own `node reapply`. The case breaks the
# Worker's SSH transport, proves the Master cannot reach it, restores the
# transport, interrupts the confirmed retry with SIGTERM in flight, proves the
# interruption did not damage the running Worker, retries to completion,
# restarts the Worker's unit, and reads the cluster back: TLS on every name, the
# security report over SSH, and the Panel's own node/Host identity unchanged
# across the whole cycle.
def wait_for_worker_transport(product: MultiNodeProduct, host: Any,
                              attempts: int = 60) -> bool:
    """Poll the Master's SSH path to the Worker until it answers or the bound ends."""
    for _ in range(attempts):
        probe = product.podman.exec_bash(
            host.target_name,
            f"timeout 5 ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no "
            f"root@{host.plan.worker_ip} true", check=False)
        if probe.returncode == 0:
            return True
        time.sleep(1)
    return False


def wait_for_fresh_report(seconds: float) -> None:
    """Pause between two reads of a report the product is still rewriting."""
    time.sleep(seconds)


def wait_before_interrupt(seconds: float) -> None:
    """Let the payload reach the mutation before it is interrupted.

    The pause is part of the scenario — a SIGTERM arriving before the re-apply
    starts would test nothing — so it lives in one named, bounded place instead
    of a bare `time.sleep` inside the case body.
    """
    time.sleep(seconds)


INTERRUPT_STATE_DIR = "/run/gowave-e2e-interrupt"
INTERRUPT_RETRY_STATE_DIR = f"{INTERRUPT_STATE_DIR}/retry"
INTERRUPT_PROBE_STATE_DIR = f"{INTERRUPT_STATE_DIR}/probe"
INTERRUPT_PID_TIMEOUT_SECONDS = 90


def interruption_launcher_script(body: str, state_dir: str = INTERRUPT_STATE_DIR) -> str:
    """Start a retry in its own session and record the status it exited with.

    The case has to signal the product and read the product's own status. A
    retry run as ``bash -lc '<script>'`` shares its argv with the wrapper, so
    matching that literal with ``pkill -f`` kills the wrapper first and its death
    is then the only status a naive assertion can see. Here the retry is written
    to a file, started under ``setsid`` (a session of its own, so a process-group
    id the case can address), and its exit status goes to a second file. The
    launcher itself always exits 0: a reader must not be able to mistake the
    wrapper for the product.
    """
    state = shlex.quote(state_dir)
    return f"""set -Eeuo pipefail
install -d -m 0700 {state}
rm -f {state}/pid {state}/status {state}/stdout {state}/stderr {state}/retry.sh
cat > {state}/retry.sh <<'GOWAVE_RETRY'
set -Eeuo pipefail
printf '%s\\n' "$$" > {state}/pid
{body.rstrip()}
GOWAVE_RETRY
chmod 0700 {state}/retry.sh
product_status=0
setsid --wait bash {state}/retry.sh </dev/null >{state}/stdout 2>{state}/stderr \
    || product_status=$?
printf '%s\\n' "$product_status" > {state}/status
exit 0
"""


def wait_for_recorded_pid(
    product: MultiNodeProduct,
    container: str,
    case_id: str,
    timeout: int = INTERRUPT_PID_TIMEOUT_SECONDS,
    state_dir: str = INTERRUPT_STATE_DIR,
) -> int:
    """The pid the interrupted retry wrote, once the product has started."""
    state = shlex.quote(state_dir)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = product.podman.exec_bash(
            container, f"cat {state}/pid 2>/dev/null || true", check=False,
        )
        text = (result.stdout or "").strip()
        if text.isdigit():
            return int(text)
        time.sleep(1)
    raise AssertionError(
        f"{case_id}: the interrupted retry recorded no pid within {timeout}s, so the "
        "signal cannot be attributed to the product"
    )


def signal_interrupted_product(
    product: MultiNodeProduct, container: str, pid: int,
) -> None:
    """Send SIGTERM to the product's own process group, and to nothing else."""
    product.podman.exec_bash(
        container,
        f"kill -TERM -- -{int(pid)} 2>/dev/null || kill -TERM {int(pid)} 2>/dev/null || true",
        check=False,
    )


def recorded_product_status(
    product: MultiNodeProduct, container: str, state_dir: str = INTERRUPT_STATE_DIR,
) -> Optional[int]:
    """The status the product itself exited with, or None when it wrote none."""
    state = shlex.quote(state_dir)
    result = product.podman.exec_bash(
        container, f"cat {state}/status 2>/dev/null || true", check=False,
    )
    text = (result.stdout or "").strip()
    return int(text) if text.lstrip("-").isdigit() else None


def require_interrupted_product(
    case_id: str, launcher, product_status: Optional[int],
) -> None:
    """A kill is proven by the product's own status, never by the wrapper's."""
    require(
        case_id, launcher is not None and launcher.returncode == 0,
        f"the interruption launcher exited {getattr(launcher, 'returncode', None)!r}; a "
        "wrapper's own death is not evidence that the product was signalled",
    )
    require(
        case_id, product_status is not None,
        "the interrupted retry recorded no product exit status, so the signal is not "
        "attributable to the product",
    )
    require(
        case_id, int(product_status) == 143,
        f"the product was not terminated by SIGTERM: its own exit status is "
        f"{product_status}, so either the signal missed it or the product kept running",
    )


INTERRUPT_TRAPPED_RETRY = "trap 'exit 0' TERM\nwhile :; do sleep 1; done\n"


def interruption_mutation_probe(
    product: MultiNodeProduct, case_id: str, host,
) -> Dict[str, Any]:
    """Apply the kill assertion to a product that traps SIGTERM and exits 0.

    This is the review's mutation probe: the product keeps a handler, so the
    signal no longer terminates it. The assertion must refuse that outcome — a
    case that accepted it would be green whether or not the signal ever reached
    the product. The probe reuses the launcher, the pid reader and the status
    reader, so what it falsifies is the assertion the case applies to the real
    retry, not a copy of it.
    """
    container = host.target_name
    # A state directory of its own: the real retry already wrote a pid here, and
    # a reader that polled the shared directory could take that dead pid for
    # this probe's and signal nothing.
    launcher_script = interruption_launcher_script(
        INTERRUPT_TRAPPED_RETRY, state_dir=INTERRUPT_PROBE_STATE_DIR,
    )
    observed: Dict[str, Any] = {}

    def run() -> None:
        observed["result"] = product.podman.exec_bash(
            container, launcher_script, check=False, timeout=300,
        )

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    pid = wait_for_recorded_pid(
        product, container, case_id, state_dir=INTERRUPT_PROBE_STATE_DIR,
    )
    signal_interrupted_product(product, container, pid)
    thread.join(timeout=120)
    if thread.is_alive():
        signal_interrupted_product(product, container, pid)
        thread.join(timeout=30)
        raise AssertionError(
            f"{case_id}: the trapped-signal probe never exited, so the interruption "
            "assertion could not be applied to it"
        )
    launcher = observed.get("result")
    status = recorded_product_status(product, container, INTERRUPT_PROBE_STATE_DIR)
    try:
        require_interrupted_product(case_id, launcher, status)
    except AssertionError as error:
        return {
            "mutation": "the product traps SIGTERM and exits 0",
            "product_exit": status,
            "outcome": str(error)[:400],
        }
    raise AssertionError(
        f"{case_id}: the interruption assertion accepted a product that trapped SIGTERM "
        f"and exited {status}, so it cannot prove that a signal terminated anything"
    )


def case_composed_mixed_topology(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-COMPOSED-MIXED: failure, retry, interruption and restart on a mixed topology."""
    case_id = COMPOSED_MIXED_CASE_ID
    host = product.require_worker()
    evidence: Dict[str, Any] = {"topology": "multi-node", "mixed": True}

    record = product.wait_for_worker_connection(case_id, True, RESTART_TIMEOUT_SECONDS)
    require(case_id, record.get("connected") is True,
            f"the Panel does not report the Worker connected before the cycle: {record!r}")
    master_health = product.podman.exec_bash(
        host.target_name,
        "systemctl is-active gowave.service; systemctl is-active nginx.service", check=False)
    require(case_id, master_health.stdout.split().count("active") == 2,
            f"the Master services are not both active: {master_health.stdout.strip()!r}")
    identity = worker_cluster_identity(case_id, product)
    evidence["identity"] = identity

    def require_tls(stage: str) -> None:
        for label, domain in (("primary", host.worker_domain),
                              ("reality", host.worker_reality_domain),
                              ("vision", host.worker_vision_domain)):
            if not domain:
                continue
            ok = verify_public_tls_sni(product, case_id, domain, host.plan.worker_ip, 443)
            require(case_id, ok,
                    f"the Worker does not serve a valid certificate for its {label} name "
                    f"{domain} {stage}")

    require_tls("before the cycle")
    evidence["tls_before"] = "verified"

    # 1. Failure: the Worker's SSH transport goes away.
    product.podman.exec_bash(
        host.worker_name,
        "systemctl stop ssh.socket 2>/dev/null; systemctl stop ssh.service 2>/dev/null; true",
        check=False)
    unreachable = product.podman.exec_bash(
        host.target_name,
        f"timeout 5 ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no "
        f"root@{host.plan.worker_ip} true 2>&1", check=False)
    require(case_id, unreachable.returncode != 0,
            "the Master still reaches the Worker over SSH after the fault: "
            f"{(unreachable.stdout or '').strip()[-300:]!r}")
    evidence["failure"] = "ssh_stopped"

    # 2. Recovery: the transport comes back and the Master can reach it again.
    product.podman.exec_bash(
        host.worker_name,
        "systemctl start ssh.socket 2>/dev/null; systemctl start ssh.service 2>/dev/null; true",
        check=False)
    recovered = wait_for_worker_transport(product, host)
    require(case_id, recovered, "the Master could not reach the Worker after the transport restarted")
    evidence["recovered"] = True

    # 3. Retry with an interruption: the confirmed `node reapply` is killed with
    # SIGTERM in flight. `GOWAVE_MIGRATE_EXISTING=yes` is the confirmation the
    # preview asks for, so the interrupted payload's partial regular files are
    # adopted on the retry instead of refused. The signal goes to the process
    # group the retry recorded for itself, and the assertion reads the status the
    # product exited with — the launcher's own exit says only that it waited.
    retry_script = node_reapply_script(host.worker_node_name)
    launcher_script = interruption_launcher_script(
        f"exec env {retry_script.strip()}", state_dir=INTERRUPT_RETRY_STATE_DIR,
    )
    interrupted: Dict[str, Any] = {}

    def run_retry() -> None:
        # The interruption is what ends this call, but the budget still has to be
        # the migration one: the default probe timeout would cut the payload at
        # 300 s and the case would report its own deadline as a resume failure.
        interrupted["result"] = product.podman.exec_bash(
            host.target_name, launcher_script, check=False,
            timeout=WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS,
        )

    thread = threading.Thread(target=run_retry, daemon=True)
    thread.start()
    product_pid = wait_for_recorded_pid(
        product, host.target_name, case_id, state_dir=INTERRUPT_RETRY_STATE_DIR,
    )
    wait_before_interrupt(3)
    signal_interrupted_product(product, host.target_name, product_pid)
    thread.join(timeout=180)
    require(case_id, not thread.is_alive(), "the interrupted retry did not exit after SIGTERM")
    killed = interrupted.get("result")
    product_status = recorded_product_status(
        product, host.target_name, INTERRUPT_RETRY_STATE_DIR,
    )
    require_interrupted_product(case_id, killed, product_status)
    evidence["interrupted"] = {
        "product_exit": product_status,
        "launcher_exit": getattr(killed, "returncode", None),
        "signal_target": f"-{product_pid}",
    }
    # The assertion above is only evidence if it can refuse a product that keeps
    # running: the probe applies it to a retry that traps SIGTERM and exits 0.
    evidence["mutation_probe"] = interruption_mutation_probe(product, case_id, host)

    # 4. The interruption must not damage the Worker that is already serving.
    still = product.wait_for_worker_connection(case_id, True, RESTART_TIMEOUT_SECONDS)
    require(case_id, still.get("connected") is True,
            "the Worker stopped being connected after the interrupt")

    # 5. Retry to completion, once the killed run has actually let go. SIGTERM
    # reaches the product inside the container, but its canceller releases the
    # mutation lock asynchronously: retrying after a fixed pause raced it and
    # failed with "Another process currently holds the mutation lock", which
    # then left the Worker half-applied for every case after this one. The lock
    # itself is the only authoritative signal, so wait on it and on nothing
    # else: a `pgrep` here would match this very script's own command line.
    #
    # One free instant is not enough: a cancellation that spawns its compensating
    # run hands the lock straight to it, so a single successful `flock -n` can
    # land in the gap between the parent's death and that child's acquisition —
    # measured on debian-13, where the retry was refused right after the wait had
    # passed. The wait therefore requires the lock to stay free for a settle
    # window, which no handover shorter than that window can satisfy.
    freed = product.podman.exec_bash(
        host.target_name,
        "timeout 180 sh -c 'free=0; while [ \"$free\" -lt 5 ]; do "
        "if flock -n /run/lock/gowave-managed-mutation.lock -c true 2>/dev/null; "
        "then free=$((free + 1)); else free=0; fi; sleep 1; done'; echo rc=$?",
        check=False, timeout=200,
    )
    require(case_id, "rc=0" in freed.stdout,
            "the interrupted run still holds the mutation lock 180 s after SIGTERM "
            f"({(freed.stdout or freed.stderr).strip()[:200]!r}); a retry now would "
            "measure the lock, not the resume")
    # The retry re-provisions the Worker, which is the same work the migration
    # case budgets for: a default 300 s exec timeout cut it off mid-run and the
    # case reported its own timeout as a resume failure.
    retried = product.podman.exec_bash(
        host.target_name, retry_script, check=False,
        timeout=WORKER_MIGRATION_TIMEOUT_ONE_RUN_SECONDS,
    )
    require(case_id, retried.returncode == 0,
            f"the retry after the interrupt exited {retried.returncode}:\n"
            f"{(retried.stderr or retried.stdout or '')[-3000:]}")
    evidence["retried"] = {"returncode": retried.returncode}

    # 6. Restart the Worker's own unit and read the cluster back.
    product.podman.exec_bash(host.worker_name, "systemctl restart gowave-node.service", check=False)
    product.wait_for_worker_connection(case_id, True, RESTART_TIMEOUT_SECONDS)
    require_tls("after the restart")
    security = verify_worker_security_readback_via_ssh(product, case_id, host)
    require(case_id, security.get("ready") in ("ready", "ready-with-warnings"),
            f"the Worker security readback is not ready after the cycle: "
            f"{describe_security(security)}")
    after = worker_cluster_identity(case_id, product)
    require(case_id, after == identity,
            f"the Panel's node/Host identity changed across the cycle: "
            f"before={identity!r} after={after!r}")
    evidence["identity_preserved"] = True
    evidence["security_after"] = security.get("ready")
    evidence["tls_after"] = "verified"
    return evidence


# ------------------------------------------------- VIS-06: incomplete compensation
# The resolver is asked from the Master, because that is the host whose own
# `node add` precondition and whose certbot both read it: an answer observed
# anywhere else would not be the one the failing stage sees.
NAME_RESOLUTION_SCRIPT = r"""
import json, socket, sys


def answer(name):
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(name, None)})
    except OSError as error:
        return [type(error).__name__]


names = sys.argv[1:]
print(json.dumps({name: answer(name) for name in names}, sort_keys=True))
"""

# Detached, so the dispatch below is the product's own command with no wrapper
# around it. It writes the journal the way the product does -- a synced sibling
# renamed over the file -- and only ever removes the ledger, so what the product
# then refuses to do is refused because its own record is incomplete.
LEDGER_WATCH_SCRIPT = r"""
import json, os, sys, time

path, seconds = sys.argv[1], float(sys.argv[2])
deadline = time.monotonic() + seconds


def rewrite(data):
    temporary = path + ".e2e"
    handle = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    directory = os.open(os.path.dirname(path), os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


while time.monotonic() < deadline:
    try:
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, ValueError):
        time.sleep(0.05)
        continue
    if data.get("op") == "node_add" and data.get("state") == "NODE_ADD_VERIFYING":
        if not data.get("entities"):
            print("the ledger was already empty at NODE_ADD_VERIFYING", flush=True)
            raise SystemExit(1)
        data["entities"] = {}
        rewrite(data)
        print("emptied the ledger for " + str(data.get("node_name")), flush=True)
        raise SystemExit(0)
    time.sleep(0.05)
print("the journal never reached NODE_ADD_VERIFYING", file=sys.stderr, flush=True)
raise SystemExit(2)
"""

JOURNAL_FACTS_SCRIPT = r"""
import json, os, sys

journal_path, state_path, watch_log = sys.argv[1:]


def read_json(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError) as error:
        return {"unreadable": type(error).__name__}


journal = read_json(journal_path)
state = read_json(state_path)
try:
    with open(watch_log, encoding="utf-8") as stream:
        watcher = stream.read().strip()
except OSError as error:
    watcher = "unreadable: " + type(error).__name__
print(json.dumps({
    "journal": journal,
    "journal_present": os.path.isfile(journal_path),
    "state_nodes": [
        str(node.get("name") or "") for node in (state.get("nodes") or [])
        if isinstance(node, dict)
    ],
    "watcher_log": watcher[-800:],
}, sort_keys=True))
"""

# What the compensation left on the Worker itself. Recorded rather than asserted:
# the scenario is about the report, and a rollback that removed exactly what the
# failed transaction created is VIS-05's subject, not this one's.
WORKER_AFTERMATH_SCRIPT = r"""
printf 'service=%s\n' "$(systemctl is-active gowave-node.service 2>/dev/null || true)"
printf 'install_root=%s\n' "$([ -d /opt/gowave-node ] && echo present || echo absent)"
printf 'acme_vhost=%s\n' "$([ -f /etc/nginx/conf.d/00-worker-acme-challenge.conf ] && echo present || echo absent)"
printf 'worker_vhost=%s\n' "$([ -f /etc/nginx/conf.d/gowave-worker-https.conf ] && echo present || echo absent)"
printf 'stream_map=%s\n' "$([ -f /etc/nginx/stream-enabled/gowave-worker-stream.conf ] && echo present || echo absent)"
printf 'nginx_test=%s\n' "$(nginx -t >/dev/null 2>&1 && echo 0 || echo 1)"
"""


def second_node_address_script(address: str) -> str:
    """Give the Worker a second address of its own, and report what it holds.

    The Panel refuses two node records with one address, so the second record
    reaches the Worker through an alias on the interface that already carries it.
    The prefix length is read from that interface rather than assumed, and the
    address is printed back from the kernel: a write that never landed would
    otherwise surface as the product's own "connection refused" much later.

    The ``read`` line ends its fields with a newline on purpose: bash's ``read``
    returns 1 at EOF without a delimiter, and under ``set -e`` that would end the
    script with the variables already assigned and no message at all.
    """
    return (
        "set -Eeuo pipefail\n"
        "read -r dev cidr < <(ip -4 -o addr show scope global | awk 'NR==1{printf \"%s %s\\n\", $2, $4}')\n"
        f"ip addr add '{address}'/\"${{cidr#*/}}\" dev \"$dev\"\n"
        "ip -4 -o addr show dev \"$dev\"\n"
    )


def second_worker_add_script(host: topology.MultiNodeTopology) -> str:
    """The operator's own ``node add``, addressed to a second node on the Worker.

    Both Panel records reach the same Worker container, so the second add meets
    the files the first install wrote. `GOWAVE_MIGRATE_EXISTING=yes` is the
    operator's confirmation the preview asks for: it lets the Worker adopt those
    regular files and reach the stage this case needs to fail (the Vision
    certificate whose name has no record), instead of stopping at the ownership
    gate and reporting a different failure.
    """
    return (
        f"GOWAVE_MIGRATE_EXISTING=yes bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node add "
        f"--vision-domain '{SECOND_WORKER_VISION_DOMAIN}' "
        f"'{SECOND_WORKER_NODE_NAME}' '{host.plan.second_node_ip}' "
        f"'{SECOND_WORKER_DOMAIN}' '{SECOND_WORKER_REALITY_DOMAIN}'"
    )


def ledger_watch_start_script() -> str:
    """Install the journal watcher on the Master and leave it running detached."""
    return (
        f"cat > {LEDGER_WATCH_PATH} <<'PY'\n{LEDGER_WATCH_SCRIPT}\nPY\n"
        f"chmod 0600 {LEDGER_WATCH_PATH}\n"
        f"rm -f {LEDGER_WATCH_LOG}\n"
        f"setsid python3 {LEDGER_WATCH_PATH} {NODE_ADD_JOURNAL} {LEDGER_WATCH_SECONDS} "
        f"</dev/null >{LEDGER_WATCH_LOG} 2>&1 &\n"
        'printf \'watcher_pid=%s\\n\' "$!"\n'
    )


def journal_facts_command() -> str:
    """Read the transaction's own record, the state file, and the watcher's log."""
    arguments = " ".join(
        shlex.quote(path) for path in (NODE_ADD_JOURNAL, NODE_ADD_STATE, LEDGER_WATCH_LOG)
    )
    return f"python3 - {arguments} <<'PY'\n{JOURNAL_FACTS_SCRIPT}\nPY"


def name_resolution_command() -> str:
    arguments = " ".join(
        shlex.quote(name) for name in (
            SECOND_WORKER_DOMAIN, SECOND_WORKER_REALITY_DOMAIN, SECOND_WORKER_VISION_DOMAIN,
        )
    )
    return f"python3 - {arguments} <<'PY'\n{NAME_RESOLUTION_SCRIPT}\nPY"


def case_vision_incomplete_compensation(product: MultiNodeProduct) -> Dict[str, Any]:
    """VIS-06: a compensation that could not finish is reported, not called clean.

    Two faults are injected, and neither is in the code under test. The first is
    the product's own failure path: a second Worker provisioning asks for a
    Vision name the fixture resolver answers with NXDOMAIN, so the stage that
    runs last fails after that node's own and REALITY lineages exist. The second
    damages the record the compensation reads: a detached watcher on the Master
    empties the transaction's action ledger once it reaches
    ``NODE_ADD_VERIFYING``, so ``rollback_provisioning`` cannot enumerate what
    the transaction created and refuses to delete anything.

    The second record needs an address of its own, because the Panel holds one
    node per address: the case adds an alias to the Worker's interface and pins
    the Worker's existing host key under it, so both records reach the same host
    over the same key.

    What is asserted is the reporting, in the order the scenario states it: the
    remote failure that starts compensation is named, both rollback results are
    printed -- the remote one as success, the API one as refused -- the refusal
    is not suppressed, the aggregate line says the rollback failed and the
    journal was retained, the success line is absent, the retained journal
    records ``NODE_ADD_ROLLBACK_REQUIRED`` with that refusal as its reason, and
    the Panel still holds the node whose cleanup was refused, which is what makes
    the incomplete claim true rather than cautious.

    Not exercised: the branch where the *remote* rollback is the one that fails.
    Faulting SSH between the dispatch and its compensation is not a seam this
    contour has, so the case proves the aggregate line over one failing result
    and names the other as succeeded.
    """
    case_id = VIS_COMPENSATION_CASE_ID
    host = product.require_worker()
    master = host.target_name
    node_address = host.plan.second_node_ip
    evidence = {
        "node_name": SECOND_WORKER_NODE_NAME,
        "node_address": str(node_address),
        "worker_ip": str(host.plan.worker_ip),
        "worker_domain": SECOND_WORKER_DOMAIN,
        "worker_reality_domain": SECOND_WORKER_REALITY_DOMAIN,
        "vision_domain": SECOND_WORKER_VISION_DOMAIN,
    }

    # The Panel keys a node by its address, so the second record needs an address
    # the first one does not already hold. It is an alias on the Worker's own
    # interface: one host, two records, and the key the operator pinned is the
    # same key under both addresses.
    addressed = product.podman.exec_bash(
        host.worker_name, second_node_address_script(node_address), check=False, timeout=120,
    )
    require(
        case_id,
        addressed.returncode == 0 and node_address in (addressed.stdout or ""),
        f"the Worker does not hold the second address {node_address} the Panel record "
        f"needs (exit {addressed.returncode}): "
        f"{(addressed.stderr or addressed.stdout or '').strip()[-600:]}",
    )
    evidence["address_pinned"] = host.pin_worker_address(node_address)

    # The second node's own names answer with that address, so the bootstrap
    # vhost this transaction creates can validate them; the Vision name has no
    # record, so the stage that is supposed to fail cannot succeed.
    zone = json.loads(host.dns_zone_file().read_text(encoding="utf-8"))
    records = zone.setdefault("records", {})
    records[SECOND_WORKER_DOMAIN] = {"A": [str(node_address)]}
    records[SECOND_WORKER_REALITY_DOMAIN] = {"A": [str(node_address)]}
    records.pop(SECOND_WORKER_VISION_DOMAIN, None)
    host.write_dns_zone(zone)

    resolution = aio.probe_json(
        case_id, "the Master's answer for the second node's names",
        product.podman.exec_bash(master, name_resolution_command(), check=False, timeout=120),
    )
    evidence["resolved"] = resolution
    require(
        case_id,
        str(node_address) in (resolution.get(SECOND_WORKER_DOMAIN) or []),
        f"the Worker's own name {SECOND_WORKER_DOMAIN} does not answer with "
        f"{node_address}: {resolution.get(SECOND_WORKER_DOMAIN)!r}",
    )
    require(
        case_id,
        str(node_address) not in (resolution.get(SECOND_WORKER_VISION_DOMAIN) or []),
        f"the Vision name {SECOND_WORKER_VISION_DOMAIN} answers with the Worker address, "
        "so the stage this case needs to fail would have validated",
    )

    started = product.podman.exec_bash(
        master, ledger_watch_start_script(), check=False, timeout=120,
    )
    require(
        case_id,
        started.returncode == 0 and "watcher_pid=" in (started.stdout or ""),
        f"the ledger watcher could not be started on the Master "
        f"(exit {started.returncode}): {(started.stderr or started.stdout or '').strip()[-600:]}",
    )
    evidence["watcher_start"] = (started.stdout or "").strip()

    command = second_worker_add_script(host)
    started_at = time.monotonic()
    attempt = product.podman.exec_bash(
        master, command, check=False, timeout=NODE_ADD_TIMEOUT_SECONDS,
    )
    elapsed = time.monotonic() - started_at
    stdout, stderr = attempt.stdout or "", attempt.stderr or ""
    output = stdout + "\n" + stderr
    product.context.evidence_text("mn-node-add-vision-incomplete.stdout.log", stdout)
    product.context.evidence_text("mn-node-add-vision-incomplete.stderr.log", stderr)
    evidence["command"] = command.strip()
    evidence["attempt_returncode"] = attempt.returncode
    evidence["attempt_seconds"] = round(elapsed, 1)

    require(
        case_id,
        attempt.returncode != 0,
        f"the second Worker provisioning exited 0, so there was no failure to "
        f"compensate:\n{output.strip()[-1500:]}",
    )
    require(
        case_id,
        VISION_STAGE_LINE in output,
        f"the failure never reached the Vision certificate stage on the Worker, so this "
        f"case observed a different failure:\n{output.strip()[-1500:]}",
    )
    require(
        case_id,
        REMOTE_FAILURE_LINE in output,
        f"the operator did not report the remote failure that starts compensation:\n"
        f"{output.strip()[-1500:]}",
    )
    require(
        case_id,
        LEDGER_REFUSAL in output,
        f"the API rollback's own refusal is missing from the report, so the reason the "
        f"compensation could not complete was suppressed:\n{output.strip()[-1500:]}",
    )
    require(
        case_id,
        API_CRITICAL in output,
        f"the incomplete API rollback was not reported as a CRITICAL result:\n"
        f"{output.strip()[-1500:]}",
    )
    require(
        case_id,
        REMOTE_CRITICAL not in output,
        "the compensating rollback reports the Worker host as failed as well, so this run "
        f"cannot attribute the incomplete result to the API side:\n{output.strip()[-1500:]}",
    )
    require(
        case_id,
        AGGREGATE_CRITICAL in output,
        f"the aggregate result of both rollbacks was not reported, so a failed "
        f"compensation would read as a clean one:\n{output.strip()[-1500:]}",
    )
    require(
        case_id,
        SUCCESS_LINE not in output,
        f"the product reports the Worker as added and deployed after a compensation that "
        f"did not complete:\n{output.strip()[-1500:]}",
    )

    facts = aio.probe_json(
        case_id, "the Master's recovery journal and installation state",
        product.podman.exec_bash(master, journal_facts_command(), check=False, timeout=120),
    )
    journal = facts.get("journal") or {}
    evidence["journal"] = {
        "state": journal.get("state"),
        "op": journal.get("op"),
        "transaction_id": journal.get("transaction_id"),
        "node_name": journal.get("node_name"),
        "rollback_error": journal.get("rollback_error"),
        "entities": journal.get("entities"),
        "present": facts.get("journal_present"),
    }
    evidence["state_nodes"] = facts.get("state_nodes")
    evidence["watcher_log"] = facts.get("watcher_log")
    require(
        case_id,
        facts.get("journal_present") is True,
        "the recovery journal was removed, so the incomplete transaction is not retained "
        f"for an operator: {facts.get('journal')!r}",
    )
    require(
        case_id,
        journal.get("state") == "NODE_ADD_ROLLBACK_REQUIRED",
        f"the retained journal records {journal.get('state')!r} instead of "
        "NODE_ADD_ROLLBACK_REQUIRED, so the run's status was not recorded as incomplete",
    )
    require(
        case_id,
        journal.get("rollback_error") == LEDGER_REFUSAL,
        f"the retained journal does not carry the refusal as its reason: "
        f"{journal.get('rollback_error')!r}",
    )
    require(
        case_id,
        journal.get("node_name") == SECOND_WORKER_NODE_NAME,
        f"the retained journal names {journal.get('node_name')!r} instead of "
        f"{SECOND_WORKER_NODE_NAME!r}",
    )
    require(
        case_id,
        not journal.get("entities"),
        "the ledger the watcher emptied is back in the journal, so the refusal this case "
        f"observes was produced by something else: {journal.get('entities')!r}",
    )

    cluster = product.cluster_facts(case_id)
    nodes = (cluster.get("nodes") or {}).get("records") or []
    node = panel_node(cluster, SECOND_WORKER_NODE_NAME, case_id)
    names = sorted(str(record.get("name") or "") for record in nodes)
    require(
        case_id,
        len(nodes) == 3,
        f"the Panel lists {len(nodes)} nodes ({names}) instead of the Master, the Worker "
        "and the node whose cleanup was refused",
    )
    require(
        case_id,
        (node.get("address"), node.get("port")) == (str(node_address), NODE_PORT),
        f"the Panel lists {SECOND_WORKER_NODE_NAME} at {node.get('address')!r}:"
        f"{node.get('port')!r} instead of {node_address}:{NODE_PORT}",
    )
    hosts = [
        record for record in (cluster.get("hosts") or {}).get("records") or []
        if str(record.get("address") or "") in (SECOND_WORKER_DOMAIN, SECOND_WORKER_REALITY_DOMAIN)
    ]
    evidence["panel"] = {
        "nodes": names,
        "node_address": node.get("address"),
        "node_connected": node.get("connected"),
        "hosts": [
            {"address": record.get("address"), "sni": record.get("sni")} for record in hosts
        ],
    }

    aftermath = product.podman.exec_bash(
        host.worker_name, WORKER_AFTERMATH_SCRIPT, check=False, timeout=120,
    )
    evidence["worker_aftermath"] = parse_key_value_fields(worker_aftermath_text(aftermath))
    return evidence


def worker_aftermath_text(result: Any) -> str:
    """The Worker probe's own lines; a probe that could not run says so."""
    if result.returncode != 0:
        return "probe=failed\n" + str(result.stderr or result.stdout or "").strip()[-400:]
    return result.stdout or ""


def backup_script(type_name: str) -> str:
    """The operator's own backup command for one archive type."""
    return (
        f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh backup "
        f"--type {shlex.quote(type_name)}\n"
    )


def backup_verify_script(archive: str, type_name: str) -> str:
    """The product's own validator, run against the archive it just wrote."""
    return (
        f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh verify "
        f"{shlex.quote(archive)} {shlex.quote(type_name)}\n"
    )


def backup_volume_probe_script() -> str:
    """Inside one role: what the archive directory is, and whether it is a volume.

    The root filesystem is read beside it, because a directory that is merely part
    of the container layer would report the same filesystem type and would vanish
    with the container — the archive store has to be a mount of its own.
    """
    store = topology.BACKUP_STORE
    return (
        "set -u\n"
        f"target=$(stat -f -c '%T' {store} 2>/dev/null || echo missing)\n"
        "root=$(stat -f -c '%T' / 2>/dev/null || echo missing)\n"
        f"owner=$(stat -c '%U' {store} 2>/dev/null || echo missing)\n"
        f"mode=$(stat -c '%a' {store} 2>/dev/null || echo missing)\n"
        f"mounts=$(grep -c ' {store} ' /proc/self/mounts 2>/dev/null || true)\n"
        "printf 'target_type=%s root_type=%s owner=%s mode=%s mounts=%s\\n' "
        '"${target}" "${root}" "${owner}" "${mode}" "${mounts:-0}"\n'
    )


def require_backup_volume(
    case_id: str, label: str, facts: Dict[str, str],
) -> None:
    """The archive store is a root-only mount of its own, not part of the image."""
    require(
        case_id,
        facts.get("target_type") not in ("", "missing", None)
        and facts.get("target_type") != facts.get("root_type"),
        f"{label}: the archive store reports filesystem {facts.get('target_type')!r} "
        f"while the root is {facts.get('root_type')!r}, so the archives sit in the "
        "container layer rather than on a volume of their own",
    )
    require(
        case_id,
        facts.get("owner") == "root",
        f"{label}: the archive store is owned by {facts.get('owner')!r}, so an "
        "unencrypted archive would be readable by another user",
    )
    require(
        case_id,
        facts.get("mode") == BACKUP_VOLUME_DIRECTORY_MODE,
        f"{label}: the archive store is mode {facts.get('mode')!r} instead of "
        f"{BACKUP_VOLUME_DIRECTORY_MODE}, so an unencrypted archive would be "
        "readable by another user",
    )
    require(
        case_id,
        facts.get("mounts") == "1",
        f"{label}: the archive store has {facts.get('mounts')!r} mount entries "
        "instead of exactly one, so it is not the single run-owned volume",
    )


def artifact_leaks(directory: Path, archive_names: Sequence[str]) -> Dict[str, Any]:
    """What an artifact tree holds, scanned by shape rather than by name.

    The archives are secret-bearing, so the check is on what they *are*: a gzip
    stream, a file named after an archive, or a line a probe would only write if it
    printed a value. Everything here is a fact about the tree, never content.
    """
    files = [path for path in directory.rglob("*") if path.is_file()]
    gzip_files: List[str] = []
    named: List[str] = []
    markers: List[str] = []
    suffixes: List[str] = []
    for path in files:
        relative = str(path.relative_to(directory))
        if any(name and name in path.name for name in archive_names):
            named.append(relative)
        if path.name.endswith(ARTIFACT_ARCHIVE_SUFFIXES):
            suffixes.append(relative)
        try:
            content = path.read_bytes()
        except OSError:
            continue
        if content[:2] == b"\x1f\x8b":
            gzip_files.append(relative)
        for marker in ARTIFACT_FORBIDDEN_MARKERS:
            if marker.encode("utf-8") in content:
                markers.append(f"{relative}:{marker}")
    return {
        "files": len(files),
        "gzip_files": sorted(gzip_files),
        "archive_names": sorted(named),
        "archive_suffixes": sorted(suffixes),
        "secret_markers": sorted(markers),
    }


def case_backup_volume(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-BACKUP-VOL: the archives live on a run-owned volume no artifact can reach.

    Both archives are unencrypted copies of a role's credentials and lineage, so
    where they are written is part of the format's contract: the store is a mount
    of its own, root-only, named after this run, removed by the same label the
    cleanup uses — and nothing in the artifact tree is an archive, a gzip stream,
    or a line carrying a value the archive protects.
    """
    case_id = BACKUP_VOLUME_CASE_ID
    host = product.require_worker()
    volumes = getattr(host, "backup_volumes", None) or {}
    require(
        case_id,
        {"master", "worker"} <= set(volumes),
        f"the roles do not each carry an archive volume: {sorted(volumes)}",
    )
    run_suffix = str(product.podman.context.run_id).rsplit("-", 1)[-1]
    owned = product.podman.labelled_volumes()
    artifacts = Path(product.podman.context.artifact_dir)
    evidence: Dict[str, Any] = {"roles": {}}
    archive_names: List[str] = []

    for role, container, label, type_name in (
        ("master", host.target_name, "the Master", "panel"),
        ("worker", host.worker_name, "the Worker", "node"),
    ):
        name = str(volumes[role].get("name") or "")
        mountpoint = Path(str(volumes[role].get("mountpoint") or ""))
        require(
            case_id,
            name and run_suffix in name,
            f"{label}'s archive volume is named {name!r}, so it is not scoped to this run",
        )
        require(
            case_id,
            name in owned,
            f"{label}'s archive volume {name!r} does not carry this run's cleanup "
            f"label, so cleanup would leave it behind ({sorted(owned)})",
        )
        require(
            case_id,
            mountpoint.is_dir(),
            f"{label}'s archive volume {name!r} has no directory at {mountpoint}",
        )
        require(
            case_id,
            stat.S_IMODE(mountpoint.stat().st_mode) == 0o700,
            f"{label}'s archive volume {name!r} is mode "
            f"{oct(stat.S_IMODE(mountpoint.stat().st_mode))} on the host, so it is "
            "not root-only",
        )

        probed = product.podman.exec_bash(
            container, backup_volume_probe_script(), check=False,
            timeout=BACKUP_READ_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            probed.returncode == 0,
            f"{label} could not describe its archive store: "
            f"{(probed.stderr or probed.stdout or '').strip()[-400:]}",
        )
        facts = parse_key_value_fields(probed.stdout or "")
        require_backup_volume(case_id, label, facts)

        created = product.podman.exec_bash(
            container, backup_script(type_name), check=False,
            timeout=BACKUP_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            created.returncode == 0,
            f"{label} could not write a {type_name} archive into its volume: "
            f"{(created.stderr or created.stdout or '').strip()[-400:]}",
        )
        archive = parse_backup_archive(created.stdout or "")
        require(
            case_id,
            archive.startswith(topology.BACKUP_STORE.rstrip("/") + "/"),
            f"{label}'s {type_name} archive is at {archive!r}, which is not inside "
            f"the archive store {topology.BACKUP_STORE}",
        )
        stored = mountpoint / Path(archive).name
        require(
            case_id,
            stored.is_file(),
            f"{label}'s {type_name} archive {Path(archive).name} is not on the host "
            f"volume at {stored}",
        )
        require(
            case_id,
            stat.S_IMODE(stored.stat().st_mode) == 0o600,
            f"{label}'s {type_name} archive is mode "
            f"{oct(stat.S_IMODE(stored.stat().st_mode))} instead of 0o600",
        )
        archive_names.append(Path(archive).name)
        evidence["roles"][role] = {
            "volume": name,
            "volume_mode": "0o700",
            "filesystem": facts.get("target_type"),
            "root_filesystem": facts.get("root_type"),
            "owner": facts.get("owner"),
            "directory_mode": facts.get("mode"),
            "archive": archive,
            "archive_mode": "0o600",
            "archive_on_volume": True,
        }

    leaks = artifact_leaks(artifacts, archive_names)
    require(
        case_id,
        not leaks["gzip_files"],
        f"the artifact tree holds gzip files, so an archive reached it: {leaks['gzip_files']}",
    )
    require(
        case_id,
        not leaks["archive_names"] and not leaks["archive_suffixes"],
        f"the artifact tree holds an archive by name: {leaks['archive_names'] + leaks['archive_suffixes']}",
    )
    require(
        case_id,
        not leaks["secret_markers"],
        "the artifact tree holds a line a probe would only write by printing a "
        f"protected value: {leaks['secret_markers']}",
    )
    evidence["artifacts"] = leaks
    evidence["cleanup"] = {"labelled_volumes": sorted(owned)}
    return evidence


def master_state_probe_script() -> str:
    """What a refused restore must leave exactly as it found it.

    The service, its NGINX in front of it, the two files a panel archive replaces
    and the count of recovery snapshots: a restore that rejects its input before
    preflight changes none of them, and one that half-applies an archive changes
    at least one.
    """
    return (
        "set -u\n"
        "unit=$(systemctl is-active gowave.service 2>/dev/null || true)\n"
        "nginx=$(systemctl is-active nginx 2>/dev/null || true)\n"
        "env=$(sha256sum /opt/gowave/.env 2>/dev/null | cut -d' ' -f1 || true)\n"
        "db=$(sha256sum /opt/gowave/gowave.db 2>/dev/null | cut -d' ' -f1 || true)\n"
        "snapshots=$(find /var/lib/gowave-auto-nginx/recovery -maxdepth 1 -name 'restore-*' "
        "2>/dev/null | wc -l)\n"
        "printf 'unit=%s nginx=%s env=%s db=%s snapshots=%s\\n' "
        '"${unit}" "${nginx}" "${env}" "${db}" "${snapshots}"\n'
    )


def restore_command(archive: str, type_name: str) -> str:
    """The operator's own restore verb, on an archive the case chose."""
    return (
        f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh restore "
        f"{shlex.quote(archive)} --type {shlex.quote(type_name)}\n"
    )


def rewrite_archive(
    source: Path,
    target: Path,
    drop: Sequence[str] = (),
    replace: Optional[Dict[str, bytes]] = None,
    manifest_drop: Sequence[str] = (),
    rehash: Sequence[str] = (),
) -> Path:
    """Copy a real archive while breaking exactly one thing about it.

    Members keep their type, mode and link target, so the only difference the
    validator can see is the one the case asked for: a removed member, a rewritten
    payload under an unchanged checksum, or a manifest that no longer declares it.
    ``rehash`` is the other direction — the payload is rewritten and the manifest
    is made to agree with it, which leaves the corruption for whatever reads the
    content instead of the container.
    """
    replaced = dict(replace or {})
    dropped = set(drop)
    with tarfile.open(source, "r:gz") as src:
        members = src.getmembers()
        payloads = {
            member.name: (src.extractfile(member).read() if member.isreg() else None)
            for member in members
        }
    manifest_name = next(
        (name for name in payloads if name in ("meta.json", "./meta.json")), "",
    )
    if not manifest_name:
        raise AssertionError(f"{source} carries no manifest to rewrite")
    manifest = json.loads((payloads[manifest_name] or b"{}").decode("utf-8"))
    if manifest_drop:
        manifest["files"] = [
            entry for entry in manifest.get("files") or []
            if entry.get("path") not in set(manifest_drop)
        ]
    for entry in manifest.get("files") or []:
        path = entry.get("path")
        if path not in set(rehash):
            continue
        payload = replaced.get(f"files/{path}")
        if payload is None:
            raise AssertionError(f"{path} is asked to be rehashed without being replaced")
        entry["sha256"] = hashlib.sha256(payload).hexdigest()
    with tarfile.open(target, "w:gz") as dst:
        for member in members:
            clean = member.name[2:] if member.name.startswith("./") else member.name
            if clean in dropped or clean == "meta.json":
                continue
            data = payloads[member.name]
            if member.isreg() and clean in replaced:
                data = replaced[clean]
            info = copy.copy(member)
            if data is not None:
                info.size = len(data)
            dst.addfile(info, io.BytesIO(data) if data is not None else None)
        blob = json.dumps(manifest).encode("utf-8")
        info = tarfile.TarInfo(manifest_name)
        info.size = len(blob)
        info.mode = 0o600
        dst.addfile(info, io.BytesIO(blob))
    target.chmod(0o600)
    return target


def rejected_archives(
    store: Path, panel: str, worker_store: Path, node: str,
) -> Dict[str, Path]:
    """One broken archive per promise of the format, all written beside the real one."""
    panel_source = store / Path(panel).name
    node_source = worker_store / Path(node).name
    created: Dict[str, Path] = {}

    truncated = store / "rejected-truncated.tar.gz"
    content = panel_source.read_bytes()
    truncated.write_bytes(content[: max(1, len(content) // 3)])
    truncated.chmod(0o600)
    created["truncated"] = truncated

    garbage = store / "rejected-garbage.tar.gz"
    garbage.write_bytes(b"not a Format v1 archive\n")
    garbage.chmod(0o600)
    created["garbage"] = garbage

    created["checksum"] = rewrite_archive(
        panel_source, store / "rejected-checksum.tar.gz",
        replace={"files/opt/gowave/.env": b"APP_SECRET=replaced-by-the-case\n"},
    )
    created["incomplete"] = rewrite_archive(
        panel_source, store / "rejected-incomplete.tar.gz",
        drop=("files/opt/gowave/.env",),
    )
    created["no-database"] = rewrite_archive(
        panel_source, store / "rejected-no-database.tar.gz",
        drop=("files/opt/gowave/gowave.db",),
        manifest_drop=("opt/gowave/gowave.db",),
    )
    wrong_type = store / "rejected-wrong-type.tar.gz"
    wrong_type.write_bytes(node_source.read_bytes())
    wrong_type.chmod(0o600)
    created["wrong-type"] = wrong_type

    # NEG-12's corruption is the one the manifest cannot catch: the archive is
    # well formed, the member is still a SQLite file with its header intact, and
    # the manifest names the digest of exactly these bytes. Half a database keeps
    # the format readable and fails `PRAGMA integrity_check` with
    # `database disk image is malformed`, so the refusal has to come from the
    # product's own check of the copy it staged.
    with tarfile.open(panel_source, "r:gz") as panel_tar:
        member = panel_tar.extractfile(REJECT_DATABASE_MEMBER)
        if member is None:
            raise AssertionError(
                f"{panel_source} carries no regular {REJECT_DATABASE_MEMBER} to corrupt"
            )
        database = member.read()
    created["sqlite"] = rewrite_archive(
        panel_source, store / "rejected-sqlite.tar.gz",
        replace={REJECT_DATABASE_MEMBER: database[: max(1, len(database) // 2)]},
        rehash=(REJECT_DATABASE_PATH,),
    )
    return created


def case_backup_rejected(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-BACKUP-BAD: an archive that cannot deliver its contract is refused, untouched.

    A restore of a corrupt archive must not be a partial restore. Each variant below
    breaks exactly one promise the format makes — the stream reads, the manifest
    names every member, the manifest's checksums hold, the mandatory member is
    there, the archive is the type it is applied as, and the database it carries is
    the database the product can still open — and each attempt has to be refused
    with a message naming that promise while the Master's service, its NGINX, its
    database, its environment and the recovery snapshot count stay exactly as they
    were.
    """
    case_id = REJECT_CASE_ID
    host = product.require_worker()
    volumes = getattr(host, "backup_volumes", None) or {}
    require(
        case_id,
        {"master", "worker"} <= set(volumes),
        f"the roles do not each carry an archive volume: {sorted(volumes)}",
    )
    stores = {role: Path(str(volumes[role].get("mountpoint") or "")) for role in ("master", "worker")}

    archives: Dict[str, str] = {}
    for role, container, type_name in (
        ("master", host.target_name, "panel"),
        ("worker", host.worker_name, "node"),
    ):
        created = product.podman.exec_bash(
            container, backup_script(type_name), check=False,
            timeout=BACKUP_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            created.returncode == 0,
            f"{container} could not write the {type_name} archive this case corrupts: "
            f"{(created.stderr or created.stdout or '').strip()[-400:]}",
        )
        archive = parse_backup_archive(created.stdout or "")
        require(
            case_id,
            archive.startswith(topology.BACKUP_STORE.rstrip("/") + "/"),
            f"{container} wrote its {type_name} archive to {archive!r}, which is not "
            f"inside {topology.BACKUP_STORE}",
        )
        archives[role] = archive

    # The control: the archives the variants come from are accepted by the same
    # validator, so a rejection below is the corruption and not a broken fixture.
    for role, container, type_name in (
        ("master", host.target_name, "panel"),
        ("worker", host.worker_name, "node"),
    ):
        verified = product.podman.exec_bash(
            container, backup_verify_script(archives[role], type_name), check=False,
            timeout=BACKUP_READ_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            verified.returncode == 0
            and "15-point preflight archive validation PASSED" in (verified.stdout or ""),
            f"the product's own validator refuses the untouched {type_name} archive, so "
            f"a rejection below would prove nothing: {(verified.stderr or '').strip()[-400:]}",
        )

    before = product.podman.exec_bash(
        host.target_name, master_state_probe_script(), check=False,
        timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        before.returncode == 0,
        f"the Master state probe exited {before.returncode}: {(before.stderr or '').strip()[-400:]}",
    )
    before_facts = parse_key_value_fields(before.stdout or "")
    require(
        case_id,
        before_facts.get("unit") == "active",
        f"gowave.service is {before_facts.get('unit')!r} before the first rejection, so a "
        "service that stays up afterwards would prove nothing",
    )

    variants = rejected_archives(stores["master"], archives["master"],
                                 stores["worker"], archives["worker"])
    evidence: Dict[str, Any] = {"refused": []}
    for name, fragments in REJECT_VARIANTS:
        path = variants[name]
        inside = f"{topology.BACKUP_STORE}/{path.name}"
        result = product.podman.exec_bash(
            host.target_name, restore_command(inside, "panel"), check=False,
            timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
        )
        output = (result.stdout or "") + (result.stderr or "")
        require(
            case_id,
            result.returncode != 0,
            f"the {name} archive was not refused: restore exited 0 with "
            f"{output.strip()[-400:]}",
        )
        require(
            case_id,
            "Restore completed and verified successfully." not in output,
            f"the {name} archive was refused and still reported success: "
            f"{output.strip()[-400:]}",
        )
        require(
            case_id,
            any(fragment in output for fragment in fragments),
            f"the {name} archive was refused for another reason than {fragments}: "
            f"{output.strip()[-400:]}",
        )
        require(
            case_id,
            "Traceback" not in output,
            f"the {name} archive crashed the validator instead of being refused: "
            f"{output.strip()[-400:]}",
        )
        after = product.podman.exec_bash(
            host.target_name, master_state_probe_script(), check=False,
            timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
        )
        after_facts = parse_key_value_fields(after.stdout or "")
        require(
            case_id,
            after_facts == before_facts,
            f"the refused {name} archive changed the Master: it was {before_facts} and "
            f"is now {after_facts}",
        )
        message = next(
            (line.strip() for line in output.splitlines()
             if "Validation Error:" in line or line.startswith("[FAIL]")),
            output.strip().splitlines()[-1] if output.strip() else "",
        )
        evidence["refused"].append({
            "variant": name,
            "archive": inside,
            "returncode": result.returncode,
            "message": message,
            "state": after_facts,
        })

    # The Worker path is refused the same way, before its own unit is touched.
    node_before = product.podman.exec_bash(
        host.worker_name, node_env_probe_script(), check=False,
        timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
    )
    node_before_facts = parse_node_env_probe(node_before.stdout or "")
    require(
        case_id,
        node_before_facts.get("active") == "active" and bool(node_before_facts.get("digest")),
        f"the Worker is not healthy enough for a refusal to mean anything: {node_before_facts}",
    )
    node_variant = stores["worker"] / "rejected-node-truncated.tar.gz"
    node_content = (stores["worker"] / Path(archives["worker"]).name).read_bytes()
    node_variant.write_bytes(node_content[: max(1, len(node_content) // 3)])
    node_variant.chmod(0o600)
    refused_node = product.podman.exec_bash(
        host.worker_name,
        restore_command(f"{topology.BACKUP_STORE}/{node_variant.name}", "node"),
        check=False, timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
    )
    node_output = (refused_node.stdout or "") + (refused_node.stderr or "")
    require(
        case_id,
        refused_node.returncode != 0,
        f"the truncated Worker archive was not refused: {node_output.strip()[-400:]}",
    )
    require(
        case_id,
        "not a readable Format v1 tar.gz" in node_output
        or "could not be read back" in node_output,
        f"the truncated Worker archive was refused for another reason: {node_output.strip()[-400:]}",
    )
    node_after = product.podman.exec_bash(
        host.worker_name, node_env_probe_script(), check=False,
        timeout=REJECT_COMMAND_TIMEOUT_SECONDS,
    )
    require_node_env(case_id, "after a refused Worker restore",
                     parse_node_env_probe(node_after.stdout or ""),
                     node_before_facts.get("digest", ""))

    evidence["node_refused"] = {
        "archive": f"{topology.BACKUP_STORE}/{node_variant.name}",
        "returncode": refused_node.returncode,
        "unit": parse_node_env_probe(node_after.stdout or "").get("active"),
        "environment_unchanged": True,
    }
    evidence["control"] = {
        "panel": archives["master"],
        "node": archives["worker"],
        "validation": "15-point preflight archive validation PASSED.",
    }
    evidence["master_state"] = before_facts
    return evidence


def backup_probe_script(archive: str) -> str:
    """Read an archive back without printing a single value it protects."""
    return (
        "set -u\n"
        f"python3 - {shlex.quote(archive)} <<'PY'\n"
        "import hashlib\n"
        "import json\n"
        "import os\n"
        "import tarfile\n"
        "import sys\n"
        "\n"
        "archive = sys.argv[1]\n"
        "facts = {'path': archive}\n"
        "stat = os.stat(archive)\n"
        "facts['mode'] = oct(stat.st_mode & 0o777)\n"
        "facts['size'] = stat.st_size\n"
        "digest = hashlib.sha256()\n"
        "with open(archive, 'rb') as handle:\n"
        "    for block in iter(lambda: handle.read(65536), b''):\n"
        "        digest.update(block)\n"
        "facts['sha256'] = digest.hexdigest()\n"
        "facts['paths'] = []\n"
        "facts['declared'] = []\n"
        "facts['env_keys'] = {}\n"
        "facts['private_key_members'] = []\n"
        "facts['sqlite_header'] = False\n"
        "with tarfile.open(archive, 'r:gz') as tar:\n"
        "    members = tar.getmembers()\n"
        "    meta_name = next(\n"
        "        m.name for m in members if m.name in ('meta.json', './meta.json')\n"
        "    )\n"
        "    meta = json.load(tar.extractfile(meta_name))\n"
        "    facts['format_version'] = meta.get('format_version')\n"
        "    facts['type'] = meta.get('backup_type')\n"
        "    facts['declared'] = sorted(\n"
        "        entry.get('path', '') for entry in meta.get('files', []) if isinstance(entry, dict)\n"
        "    )\n"
        "    for member in members:\n"
        "        name = member.name\n"
        "        if member.isdir() or name in ('meta.json', './meta.json'):\n"
        "            continue\n"
        "        rel = name[6:] if name.startswith('files/') else name\n"
        "        facts['paths'].append(rel)\n"
        "        # The live/ members are symlinks into archive/; a link is counted\n"
        "        # where it sits and is never resolved, so a dangling one cannot\n"
        "        # turn a readable archive into a probe failure.\n"
        "        if member.issym() or member.islnk():\n"
        "            continue\n"
        "        payload = tar.extractfile(member)\n"
        "        if payload is None:\n"
        "            continue\n"
        "        if rel.endswith('/.env'):\n"
        "            text = payload.read().decode('utf-8', 'replace')\n"
        "            facts['env_keys'][rel] = sorted(\n"
        "                line.split('=', 1)[0].strip() for line in text.splitlines()\n"
        "                if '=' in line and not line.lstrip().startswith('#')\n"
        "            )\n"
        "        elif rel.endswith('gowave.db'):\n"
        "            facts['sqlite_header'] = payload.read(16).startswith(b'SQLite format 3')\n"
        "        elif rel.startswith('etc/letsencrypt/archive/') and rel.endswith('.pem'):\n"
        "            if b'PRIVATE KEY' in payload.read():\n"
        "                facts['private_key_members'].append(rel)\n"
        "facts['paths'] = sorted(facts['paths'])\n"
        "print(json.dumps(facts))\n"
        "PY\n"
    )


def parse_backup_archive(stdout: str) -> str:
    """The path the product reports for the archive it just wrote.

    Both archive types end with `... backup created successfully: <path>
    (mode 0600).`, and nothing else on stdout carries an absolute path, so the
    last such line names the archive that has to be read back.
    """
    for line in reversed(stdout.splitlines()):
        if "created successfully:" not in line:
            continue
        _, _, rest = line.partition("created successfully:")
        candidate = rest.strip().split(" ")[0]
        return candidate if candidate.startswith("/") else ""
    return ""


def require_backup_archive(case_id: str, role: str, facts: Dict[str, Any],
                           type_name: str) -> None:
    """One archive type carries exactly what its restore contract promises."""
    require(
        case_id,
        facts.get("format_version") == 1,
        f"{role}'s archive declares format version {facts.get('format_version')!r}, "
        "so it is not the Backup & Restore Format v1 the product documents",
    )
    require(
        case_id,
        facts.get("type") == type_name,
        f"{role}'s archive declares backup_type {facts.get('type')!r} instead of "
        f"{type_name!r}, so a restore would apply the wrong contract",
    )
    require(
        case_id,
        facts.get("mode") == "0o600",
        f"{role}'s archive is mode {facts.get('mode')} instead of 0600, so the "
        "credentials it carries are not root-only",
    )
    paths = set(facts.get("paths") or ())
    declared = set(facts.get("declared") or ())
    require(
        case_id,
        paths and declared,
        f"{role}'s archive lists its members as {sorted(paths)} and declares "
        f"{sorted(declared)}, so there is nothing to compare",
    )
    require(
        case_id,
        declared <= paths,
        f"{role}'s meta.json declares checksums for members the archive does not "
        f"carry: {sorted(declared - paths)}",
    )
    if type_name == "panel":
        missing = [path for path in BACKUP_PANEL_REQUIRED_PATHS if path not in paths]
        require(
            case_id,
            not missing,
            f"{role}'s Panel archive is missing {missing}, so a restore would not "
            "bring back that part of the installation",
        )
        for prefix in BACKUP_PANEL_REQUIRED_PREFIXES:
            require(
                case_id,
                any(path.startswith(prefix) for path in paths),
                f"{role}'s Panel archive carries no {prefix}* member, so a restore "
                "would lose that part of the installation",
            )
        require(
            case_id,
            facts.get("sqlite_header") is True,
            f"{role}'s opt/gowave/gowave.db is not a SQLite database, so the Panel "
            "archive holds no usable database",
        )
        require(
            case_id,
            facts.get("private_key_members"),
            f"{role}'s Panel archive carries no TLS private key, so it could not "
            "restore a lineage",
        )
        require(
            case_id,
            "opt/gowave/gowave-server" not in paths,
            "the Panel archive carries the Panel binary, which the archive format "
            "forbids and a restore would overwrite",
        )
        require(
            case_id,
            not any(path.startswith("opt/gowave-node/") for path in paths),
            "the Panel archive carries the Worker's credentials, so the two role "
            "archives are mixed",
        )
    else:
        require(
            case_id,
            paths == set(BACKUP_NODE_PATHS),
            f"{role}'s Worker archive carries {sorted(paths)} instead of exactly "
            f"{list(BACKUP_NODE_PATHS)}, so it is not the documented "
            "credentials-only archive",
        )
    secret_keys = facts.get("env_keys") or {}
    required_key = BACKUP_SECRET_KEYS[type_name]
    require(
        case_id,
        any(required_key in names for names in secret_keys.values()),
        f"{role}'s archive carries no {required_key} in any environment file "
        f"({sorted(secret_keys)}), so it does not hold the credential its own "
        "restore contract promises",
    )


def case_backup_types(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-BACKUP: both archive types come out of the operator's own interface.

    The archives are unencrypted and secret-bearing, so the evidence keeps the
    inventory -- member paths, declared checksums, environment key names, where
    private keys sit -- and the archive's own digest, and never a value.
    """
    case_id = BACKUP_CASE_ID
    host = product.require_worker()
    evidence: Dict[str, Any] = {"roles": {}}
    for role, container, label in (
        ("master", host.target_name, "the Master"),
        ("worker", host.worker_name, "the Worker"),
    ):
        type_name = BACKUP_TYPES[role]
        created = product.podman.exec_bash(
            container, backup_script(type_name), check=False, timeout=BACKUP_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            created.returncode == 0,
            f"{label} could not create a {type_name} archive: "
            f"{(created.stderr or created.stdout or '').strip()[-400:]}",
        )
        archive = parse_backup_archive(created.stdout or "")
        require(
            case_id,
            bool(archive),
            f"{label}'s {type_name} backup did not name the archive it wrote: "
            f"{(created.stdout or '').strip()[-400:]}",
        )
        read = product.podman.exec_bash(
            container, backup_probe_script(archive), check=False,
            timeout=BACKUP_READ_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            read.returncode == 0,
            f"{label} could not read its own {type_name} archive {archive}: "
            f"{(read.stderr or '').strip()[-400:]}",
        )
        try:
            facts = json.loads(read.stdout or "")
        except json.JSONDecodeError:
            raise AssertionError(
                f"{case_id}: {label} did not describe its {type_name} archive: "
                f"{(read.stdout or '').strip()[-400:]}"
            )
        require_backup_archive(case_id, label, facts, type_name)
        verified = product.podman.exec_bash(
            container, backup_verify_script(archive, type_name), check=False,
            timeout=BACKUP_READ_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            verified.returncode == 0 and "PASSED" in (verified.stdout or ""),
            f"{label}'s own validator refused its {type_name} archive "
            f"{(verified.stderr or verified.stdout or '').strip()[-400:]}",
        )
        evidence["roles"][role] = {
            "type": type_name,
            "path": archive,
            "mode": facts["mode"],
            "size": facts["size"],
            "sha256": facts["sha256"],
            "members": facts["paths"],
            "declared": facts["declared"],
            "secret_keys": facts["env_keys"],
            "private_key_members": facts["private_key_members"],
            "validation": (verified.stdout or "").strip().splitlines()[-1:],
        }
    return evidence


def restore_step_script(step: str) -> str:
    """One Panel-side restore step, run where the loopback API lives."""
    return (
        f"python3 {aio.PANEL_SURFACE_SCRIPT} --scope restore --step {step} "
        f"--payload-dir {topology.PAYLOAD_MOUNT}\n"
    )


def node_env_probe_script() -> str:
    """The Worker environment's fingerprint, and nothing out of the file itself."""
    return (
        "set -u\n"
        f"digest=$(sha256sum {RESTORE_NODE_ENV} 2>/dev/null | awk '{{print $1}}')\n"
        f"sentinel=$(grep -c '^{RESTORE_SENTINEL_KEY}=' {RESTORE_NODE_ENV} 2>/dev/null || true)\n"
        "active=$(systemctl is-active gowave-node.service 2>/dev/null || true)\n"
        'printf \'digest=%s sentinel=%s active=%s\\n\' '
        '"${digest:-}" "${sentinel:-0}" "${active:-unknown}"\n'
    )


def parse_key_value_fields(output: str) -> Dict[str, str]:
    """The key=value fields a role-side probe prints, however it lays them out.

    Role probes print their facts as ``key=value`` tokens, either one per line or
    all on one line, so the report is read as a token stream; a token without a
    value carries no fact and is dropped.
    """
    values: Dict[str, str] = {}
    for token in (output or "").split():
        key, separator, value = token.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


def parse_node_env_probe(output: str) -> Dict[str, str]:
    return parse_key_value_fields(output)


def require_node_env(
    case_id: str, label: str, facts: Dict[str, str], digest: str,
) -> None:
    """The Worker environment is back to the exact bytes the archive captured."""
    require(
        case_id,
        facts.get("digest") == digest and bool(digest),
        f"{label}: the Worker environment hashes to {facts.get('digest')!r} instead of "
        f"the captured {digest!r}, so the restore did not restore its credentials",
    )
    require(
        case_id,
        facts.get("sentinel", "0") == "0",
        f"{label}: the Worker environment still carries the injected "
        f"{RESTORE_SENTINEL_KEY} marker, so the restore did not replace the file",
    )
    require(
        case_id,
        facts.get("active") == "active",
        f"{label}: gowave-node.service is {facts.get('active')!r} after the restore",
    )


def case_backup_restore(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-RESTORE: the product restores what a backup captured, on both roles.

    The targets are the ones this run provisioned through the operator, so a
    restore is asked to put back state those very commands created. What the
    restore has to undo is chosen to be observable without reading a secret: a
    client created through the Panel API and then deleted, and a Worker
    environment file with one marker appended. Each archive is written by the
    product, each restore is the product's own command, and the verdict comes
    from the Panel's API, the Worker's own unit, and every served outbound
    carrying a payload again.
    """
    case_id = RESTORE_CASE_ID
    host = product.require_worker()
    evidence: Dict[str, Any] = {"roles": {}}

    # ---------------------------------------------------------------- capture
    captured = product.podman.exec_bash(
        host.target_name, restore_step_script("capture"), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        captured.returncode == 0,
        f"the Panel probe could not capture a client before the backup: "
        f"{(captured.stderr or captured.stdout or '').strip()[-400:]}",
    )
    try:
        capture_facts = (json.loads(captured.stdout or "") or {}).get("restore") or {}
    except json.JSONDecodeError:
        raise AssertionError(
            f"{case_id}: the capture step did not print a JSON object: "
            f"{(captured.stdout or '')[:400]}"
        )
    require(
        case_id,
        capture_facts.get("create_status") == 201,
        f"POST /api/users returned {capture_facts.get('create_status')!r} instead of 201, "
        "so there is no client for the restore to bring back",
    )
    require(
        case_id,
        capture_facts.get("readback_username_matches") is True,
        "the Panel did not read back the client it had just created",
    )
    served = {
        name: entry
        for name, entry in (capture_facts.get("representations") or {}).items()
        if isinstance(entry, dict)
    }
    require(
        case_id,
        served and all(entry.get("status") == 200 for entry in served.values()),
        f"the captured client was not served every representation: {served}",
    )
    evidence["roles"]["master"] = {
        "users_in_archive": capture_facts.get("users_in_archive"),
        "create_status": capture_facts.get("create_status"),
        "representations": served,
    }

    # ------------------------------------------------------------- the Worker
    before = product.podman.exec_bash(
        host.worker_name, node_env_probe_script(), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        before.returncode == 0,
        f"the Worker environment probe exited {before.returncode}: "
        f"{(before.stderr or '').strip()[-400:]}",
    )
    env_before = parse_node_env_probe(before.stdout or "")
    require(
        case_id,
        bool(env_before.get("digest")),
        f"the Worker environment probe reported no digest: {(before.stdout or '').strip()[:200]}",
    )
    require(
        case_id,
        env_before.get("sentinel", "0") == "0",
        "the Worker environment already carries the restore marker, so the case cannot "
        "tell whether the restore replaced the file",
    )

    # ---------------------------------------------------------------- backups
    archives: Dict[str, str] = {}
    for role, container, type_name in (
        ("master", host.target_name, "panel"),
        ("worker", host.worker_name, "node"),
    ):
        created = product.podman.exec_bash(
            container, backup_script(type_name), check=False,
            timeout=BACKUP_TIMEOUT_SECONDS,
        )
        require(
            case_id,
            created.returncode == 0,
            f"the {type_name} backup this restore needs exited {created.returncode}: "
            f"{(created.stderr or created.stdout or '').strip()[-400:]}",
        )
        archive = parse_backup_archive(created.stdout or "")
        require(
            case_id,
            bool(archive),
            f"the {type_name} backup did not name the archive it wrote: "
            f"{(created.stdout or '').strip()[-400:]}",
        )
        archives[role] = archive

    # ----------------------------------------------------------- destroy state
    mutated = product.podman.exec_bash(
        host.target_name, restore_step_script("mutate"), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        mutated.returncode == 0,
        f"the Panel probe could not delete the captured client: "
        f"{(mutated.stderr or mutated.stdout or '').strip()[-400:]}",
    )
    try:
        mutate_facts = (json.loads(mutated.stdout or "") or {}).get("restore") or {}
    except json.JSONDecodeError:
        raise AssertionError(
            f"{case_id}: the mutate step did not print a JSON object: "
            f"{(mutated.stdout or '')[:400]}"
        )
    require(
        case_id,
        mutate_facts.get("delete_status") == 204,
        f"DELETE /api/users/{{id}} returned {mutate_facts.get('delete_status')!r} instead of 204",
    )
    require(
        case_id,
        mutate_facts.get("user_present_after_delete") is False,
        "the Panel still lists the client after deleting it, so the restore has "
        "nothing to prove",
    )
    require(
        case_id,
        mutate_facts.get("subscription_after_delete_status") != 200,
        "the deleted client's subscription route still answered 200, so the Panel's "
        "own change never reached it",
    )

    marked = product.podman.exec_bash(
        host.worker_name,
        f"printf '%s\\n' '{RESTORE_SENTINEL_KEY}=1' >> {RESTORE_NODE_ENV}\n",
        check=False, timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        marked.returncode == 0,
        f"the case could not mark the Worker environment: {(marked.stderr or '').strip()[-400:]}",
    )
    edited = product.podman.exec_bash(
        host.worker_name, node_env_probe_script(), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    env_edited = parse_node_env_probe(edited.stdout or "")
    require(
        case_id,
        env_edited.get("sentinel") == "1" and env_edited.get("digest") != env_before["digest"],
        f"the Worker environment did not change after the injected marker: {env_edited}",
    )

    # --------------------------------------------------------------- restores
    restored: Dict[str, Any] = {}
    for role, container, type_name in (
        ("master", host.target_name, "panel"),
        ("worker", host.worker_name, "node"),
    ):
        result = product.podman.exec_bash(
            container,
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh restore "
            f"{shlex.quote(archives[role])} --type {type_name}\n",
            check=False, timeout=RESTORE_COMMAND_TIMEOUT_SECONDS,
        )
        output = (result.stdout or "") + (result.stderr or "")
        require(
            case_id,
            result.returncode == 0,
            f"the {type_name} restore exited {result.returncode}: {output.strip()[-800:]}",
        )
        require(
            case_id,
            "Restore completed and verified successfully." in output,
            f"the {type_name} restore did not report its own success: {output.strip()[-800:]}",
        )
        restored[role] = {
            "type": type_name,
            "archive": archives[role],
            "returncode": result.returncode,
            "tail": output.strip().splitlines()[-3:],
        }

    # ---------------------------------------------------------------- verify
    verify = product.podman.exec_bash(
        host.target_name, restore_step_script("verify"), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require(
        case_id,
        verify.returncode == 0,
        f"the Panel probe could not verify the restored state: "
        f"{(verify.stderr or verify.stdout or '').strip()[-400:]}",
    )
    try:
        verify_facts = (json.loads(verify.stdout or "") or {}).get("restore") or {}
    except json.JSONDecodeError:
        raise AssertionError(
            f"{case_id}: the verify step did not print a JSON object: "
            f"{(verify.stdout or '')[:400]}"
        )
    require(
        case_id,
        verify_facts.get("readback_status") == 200,
        f"GET /api/users/{{id}} returned {verify_facts.get('readback_status')!r} after the "
        "restore, so the deleted client did not come back",
    )
    require(
        case_id,
        verify_facts.get("username_restored") is True
        and verify_facts.get("short_uuid_restored") is True,
        f"the restored client is {verify_facts.get('username_restored')!r}/"
        f"{verify_facts.get('short_uuid_restored')!r} rather than the captured identity",
    )
    require(
        case_id,
        verify_facts.get("inventory_restored") is True,
        f"the Panel lists {verify_facts.get('users_restored')!r} clients after the "
        "restore instead of the inventory the archive captured",
    )
    identical = verify_facts.get("representations_identical") or {}
    require(
        case_id,
        identical and all(identical.values()),
        f"the restored client is not served the bytes it was served before the restore: {identical}",
    )

    after = product.podman.exec_bash(
        host.worker_name, node_env_probe_script(), check=False,
        timeout=RESTORE_STEP_TIMEOUT_SECONDS,
    )
    require_node_env(case_id, "after the restore", parse_node_env_probe(after.stdout or ""),
                     env_before["digest"])

    # The engines are only ready when a payload really leaves: the client's
    # payloads are fetched here so the readiness wait has something to send.
    product.master.subscription_payloads(case_id)
    nodes = product.wait_for_nodes(case_id, expected=2)
    traffic = product.master.wait_tunnel_ready(case_id)

    after_facts = parse_node_env_probe(after.stdout or "")
    evidence["roles"]["worker"] = {
        "environment_sha256": env_before["digest"],
        "environment_restored": after_facts.get("digest") == env_before["digest"],
        "unit": after_facts.get("active"),
    }
    evidence.update({
        "restore": restored,
        "panel": {
            "users_in_archive": capture_facts.get("users_in_archive"),
            "users_restored": verify_facts.get("users_restored"),
            "identity_restored": verify_facts.get("readback_status") == 200
            and verify_facts.get("username_restored") is True
            and verify_facts.get("short_uuid_restored") is True,
            "representations_identical": identical,
        },
        "nodes": nodes,
        "data_plane": traffic.get("delivered"),
    })
    return evidence


def cover_probe_matrix(server_ip: str, other_ip: str) -> Sequence[Dict[str, Any]]:
    """Every way the installed apex pair can fail to resolve to one role.

    One probe withholds `www.<apex>`, one withholds the apex itself, and one
    answers both with a foreign address. Each is relative to the role running
    it, so the pair is steered towards that role's own address and the refusal
    has to name exactly the half the zone failed to answer.
    """
    apex = topology.COVER_APEX
    return (
        {
            "label": "www_missing",
            "domain": topology.PANEL_DOMAIN,
            "server_ip": server_ip,
            "zone": {apex: [server_ip]},
            "answers": {apex: server_ip, f"www.{apex}": ""},
        },
        {
            "label": "apex_missing",
            "domain": topology.PANEL_DOMAIN,
            "server_ip": server_ip,
            "zone": {f"www.{apex}": [server_ip]},
            "answers": {apex: "", f"www.{apex}": server_ip},
        },
        {
            "label": "both_elsewhere",
            "domain": topology.PANEL_DOMAIN,
            "server_ip": server_ip,
            "zone": {apex: [other_ip], f"www.{apex}": [other_ip]},
            "answers": {apex: other_ip, f"www.{apex}": other_ip},
        },
    )


def cover_probe_zone(host: topology.MultiNodeTopology,
                     records: Dict[str, Sequence[str]]) -> Dict[str, Any]:
    """The installed zone with both halves of the apex answered from a probe.

    Only the two apex records are replaced: every other name keeps the answer the
    install published, so steering a probe cannot change what a later case
    resolves.
    """
    data = json.loads(json.dumps(host.zone()))
    published = data["records"]
    apex = topology.COVER_APEX
    for name in (apex, f"www.{apex}"):
        published.pop(name, None)
    for name, values in records.items():
        published[name] = {"A": list(values)}
    return data


def cover_published_answers(zone: Dict[str, Any]) -> Dict[str, str]:
    """The zone's own A answers for the apex pair, as the resolver reports them."""
    records = zone.get("records") or {}
    answers: Dict[str, str] = {}
    for name in (topology.COVER_APEX, f"www.{topology.COVER_APEX}"):
        addresses = (records.get(name) or {}).get("A") or [""]
        answers[name] = str(addresses[0])
    return answers


def cover_probe_script(role: str, probe: Dict[str, Any],
                       attempts: int = COVER_PROBE_SETTLE_ATTEMPTS,
                       settle: str = COVER_PROBE_SETTLE_SECONDS) -> str:
    """One steered pair read through this role's own answer.

    The probe waits for the steered answers to be live before it reads: the
    fixture reloads its zone on a poll and the resolver has already cached what
    the install asked it, so every attempt flushes and only a settled pair is
    handed to the decision. What the resolver finally answered is printed either
    way, so a pair that never settled is still reported rather than hidden.

    The Master hands the settled pair to its decision. The Worker has none: the
    same probe proves that no steering of the apex makes it name one, and reports
    any apex function its payload still defines.
    """
    apex = topology.COVER_APEX
    www = f"www.{apex}"
    answers = probe["answers"]
    if role == "master":
        prologue = f"{cover_decision_loader(role)}\n{cover_selection_exports(role)}"
        decision = (
            f"decided=$(cover_domain_for {shlex.quote(probe['domain'])} "
            f"{shlex.quote(probe['server_ip'])} 2>/dev/null || true)\n"
            f"reason=$(cover_domain_for {shlex.quote(probe['domain'])} "
            f"{shlex.quote(probe['server_ip'])} 2>&1 >/dev/null || true)\n"
            f"printf 'decision\\t%s\\t%s\\t%s\\n' {shlex.quote(probe['domain'])} "
            "\"$decided\" \"$reason\""
        )
    elif role == "worker":
        prologue = worker_apex_absence_lines()
        decision = (
            f"printf 'decision\\t%s\\t\\t\\n' {shlex.quote(probe['domain'])}"
        )
    else:
        raise ValueError(f"unknown cover-domain role: {role!r}")
    return f"""set -eu
{prologue}
want_apex={shlex.quote(answers[apex])}
want_www={shlex.quote(answers[www])}
read_half() {{
    getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1 {{print $1}}' || true
}}
for _ in {{1..{attempts}}}; do
    {COVER_FLUSH_SCRIPT.rstrip()}
    apex_ip=$(read_half {shlex.quote(apex)})
    www_ip=$(read_half {shlex.quote(www)})
    if [ "$apex_ip" = "$want_apex" ] && [ "$www_ip" = "$want_www" ]; then
        break
    fi
    sleep {settle}
done
printf 'resolved\\t%s\\t%s\\n' {shlex.quote(apex)} "$apex_ip"
printf 'resolved\\t%s\\t%s\\n' {shlex.quote(www)} "$www_ip"
{decision}
"""


def cover_state_script(role: str, domain: str, server_ip: str,
                       answers: Dict[str, str]) -> str:
    """This role's real decision plus every file a rendered apex would leave.

    The case steered the zone and then restored it, so the pair is read the same
    way a probe reads it: flushed and retried until the restored answers are live.
    The vhost claims are read from both directories NGINX loads, and the lineage
    is read from the certificate files themselves, so "no partial decoy" and "no
    lineage issued" are facts about the deployable state rather than about the
    decision's wording.

    Both roles read the selected apex pair: the Master decides it, and the Worker
    reads the same names to prove that nothing on it claims or received them.
    """
    apex = topology.COVER_APEX
    if role == "master":
        prologue = f"{cover_decision_loader(role)}\n{cover_selection_exports(role)}"
        decide = (
            f"decision_apex=$(cover_domain_for {shlex.quote(domain)} \"$server_ip\" "
            "2>/dev/null || true)\n"
            f"decision_reason=$(cover_domain_for {shlex.quote(domain)} \"$server_ip\" "
            "2>&1 >/dev/null || true)\n"
            f"printf 'decision\\t%s\\t%s\\t%s\\n' {shlex.quote(domain)} "
            "\"$decision_apex\" \"$decision_reason\""
        )
    elif role == "worker":
        prologue = worker_apex_absence_lines()
        decide = f"printf 'decision\\t%s\\t\\t\\n' {shlex.quote(domain)}"
    else:
        raise ValueError(f"unknown cover-domain role: {role!r}")
    dirs = " ".join(shlex.quote(path) for path in COVER_VHOST_DIRS)
    return f"""set -u
{prologue}
server_ip={shlex.quote(server_ip)}
apex={shlex.quote(apex)}
want_apex={shlex.quote(answers.get(apex, ""))}
want_www={shlex.quote(answers.get(f"www.{apex}", ""))}
read_half() {{
    getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1 {{print $1}}' || true
}}
for _ in {{1..{COVER_PROBE_SETTLE_ATTEMPTS}}}; do
    {COVER_FLUSH_SCRIPT.rstrip()}
    apex_ip=$(read_half "$apex")
    www_ip=$(read_half "www.$apex")
    if [ "$apex_ip" = "$want_apex" ] && [ "$www_ip" = "$want_www" ]; then
        break
    fi
    sleep {COVER_PROBE_SETTLE_SECONDS}
done
printf 'resolved\\t%s\\t%s\\n' "$apex" "$apex_ip"
printf 'resolved\\t%s\\t%s\\n' "www.$apex" "$www_ip"
hostname -I 2>/dev/null | tr ' ' '\\n' | sed '/^$/d; s/^/self\\t/' || true
{decide}
printf 'site\\t%s\\t%s\\n' {shlex.quote(COVER_SITE_INDEX)} "$(stat -c '%s' {shlex.quote(COVER_SITE_INDEX)} 2>/dev/null || true)"
for dir in {dirs}; do
    [ -d "$dir" ] || continue
    grep -rHnE '^[[:space:]]*server_name[[:space:]]' "$dir" 2>/dev/null | sed 's/^/claim\\t/' || true
done
for cert in /etc/letsencrypt/live/*/cert.pem; do
    [ -f "$cert" ] || continue
    printf 'lineage\\t%s\\t%s\\n' "$cert" "$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | tr '\\n' ' ' || true)"
done
"""


def parse_cover_state(output: str) -> Dict[str, Any]:
    """Every line the probe and state scripts print, keyed by what it measures.

    A probe script reports one decision per steered domain and the state script
    reports one for the installed domain, so decisions are keyed by the domain
    they were asked about instead of by the order they arrived in.
    """
    facts: Dict[str, Any] = {
        "resolved": {}, "self": [], "decisions": {}, "site_size": "",
        "claims": [], "lineages": {}, "apexdef": [], "apexfile": "",
    }
    for line in output.splitlines():
        fields = line.split("\t")
        kind = fields[0] if fields else ""
        if kind == "resolved" and len(fields) == 3:
            facts["resolved"][fields[1]] = fields[2]
        elif kind == "decision" and len(fields) == 4:
            facts["decisions"][fields[1]] = {"apex": fields[2], "reason": fields[3]}
        elif kind == "self" and len(fields) == 2:
            facts["self"].append(fields[1])
        elif kind == "site" and len(fields) == 3:
            facts["site_size"] = fields[2]
        elif kind == "claim" and len(fields) == 2:
            facts["claims"].append(fields[1])
        elif kind == "lineage" and len(fields) == 3:
            facts["lineages"][fields[1]] = fields[2]
        elif kind == "apexdef" and len(fields) >= 2:
            facts["apexdef"].append(fields[1])
        elif kind == "apexfile" and len(fields) >= 2:
            facts["apexfile"] = fields[1]
    return facts


def cover_decision_for(case_id: str, role: str, domain: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """The decision a role printed for one domain, or a failure naming the gap."""
    decision = facts["decisions"].get(domain)
    require(
        case_id,
        decision is not None,
        f"{role} printed no cover decision for {domain}: {sorted(facts['decisions'])}",
    )
    return decision or {}


def require_worker_apex_absent(case_id: str, label: str, facts: Dict[str, Any]) -> None:
    """A Worker has no apex to decide, so neither its payload nor its answer may name one.

    The state and decision readers both feed this: an apex function left in the
    installed payload and a decision that named an apex are the two ways a Worker
    would take a name the Master selected, and each has to be reported as its own
    defect instead of only failing later through a missing route.
    """
    require(
        case_id,
        facts["apexfile"] == "",
        f"{label} could not read its installed payload {WORKER_PAYLOAD!r}, so "
        "'no apex function' would be an answer about a missing file",
    )
    require(
        case_id,
        facts["apexdef"] == [],
        f"{label}'s payload still defines the cover-apex decision "
        f"{facts['apexdef']!r} although a Worker owns no apex",
    )
    decided = {
        domain: entry for domain, entry in facts["decisions"].items()
        if entry.get("apex")
    }
    require(
        case_id,
        not decided,
        f"{label} decided a cover apex it does not own: {decided}",
    )


def cover_refusal_message(names: Sequence[str], server_ip: str) -> str:
    """The operator-facing refusal, worded the way the product words it."""
    verb = "do not resolve" if len(names) > 1 else "does not resolve"
    return (
        f"Camouflage apex disabled — {' '.join(names)} {verb} to {server_ip}, "
        "so HTTP-01 would fail."
    )


def cover_claim_names(claim: str) -> List[str]:
    """The names one `server_name` line claims, read as NGINX reads them."""
    match = re.search(r"server_name[ \t]+([^;]+);", claim)
    return match.group(1).split() if match else []


def cover_lineage_sans(text: str) -> List[str]:
    """The DNS entries of one certificate's subjectAltName extension."""
    return [token for token in re.findall(r"DNS:([^,\s]+)", text)]


def require_cover_probe(case_id: str, role: str, probe: Dict[str, Any],
                        facts: Dict[str, Any]) -> Dict[str, Any]:
    """A steered probe: the records the fixture withheld are the records named."""
    server_ip = probe["server_ip"]
    for name, expected in probe["answers"].items():
        require(
            case_id,
            facts["resolved"].get(name, "") == expected,
            f"{role}: the fixture answered {name} with "
            f"{facts['resolved'].get(name, '')!r} instead of {expected!r}, so the "
            f"{probe['label']} probe cannot stand for the pair it was steered to withhold",
        )
    failing = [name for name, expected in probe["answers"].items() if expected != server_ip]
    require(
        case_id,
        failing,
        f"{role}: the {probe['label']} probe resolves every record to {server_ip}, so it "
        "shows no refusal at all",
    )
    decision = cover_decision_for(case_id, role, probe["domain"], facts)
    require(
        case_id,
        decision.get("apex") == "",
        f"{role} rendered the apex {decision.get('apex')!r} for {probe['domain']} on the "
        f"{probe['label']} probe although only {failing} resolve to {server_ip}, so a "
        "lineage ACME cannot validate would be requested",
    )
    expected = cover_refusal_message(failing, server_ip)
    require(
        case_id,
        decision.get("reason") == expected,
        f"{role} refuses {probe['domain']} on the {probe['label']} probe with "
        f"{decision.get('reason')!r} instead of naming the records that did not resolve, "
        f"{expected!r}",
    )
    return {
        "domain": probe["domain"],
        "steered": probe["answers"],
        "apex_rendered": decision.get("apex", ""),
        "refusal": decision.get("reason", ""),
    }


def require_worker_probe(case_id: str, role: str, probe: Dict[str, Any],
                         facts: Dict[str, Any]) -> Dict[str, Any]:
    """A steered probe on the role that has no apex: it never decides one.

    The steering still has to be real — the fixture answered the pair the probe
    asked for, with at least one half pointed away from this host — because a
    probe that changed nothing would not show that this role ignores the apex
    rather than merely agreeing with the zone. What the role then answers is
    "nothing": no apex function in its payload, no apex, and no refusal wording
    for a decision it does not make.
    """
    server_ip = probe["server_ip"]
    for name, expected in probe["answers"].items():
        require(
            case_id,
            facts["resolved"].get(name, "") == expected,
            f"{role}: the fixture answered {name} with "
            f"{facts['resolved'].get(name, '')!r} instead of {expected!r}, so the "
            f"{probe['label']} probe cannot stand for the pair it was steered to withhold",
        )
    failing = [name for name, expected in probe["answers"].items() if expected != server_ip]
    require(
        case_id,
        failing,
        f"{role}: the {probe['label']} probe resolves every record to {server_ip}, so it "
        "shows no steering at all",
    )
    decision = cover_decision_for(case_id, role, probe["domain"], facts)
    require_worker_apex_absent(case_id, role, facts)
    require(
        case_id,
        decision.get("reason") == "",
        f"{role} explains a refusal for {probe['domain']} on the {probe['label']} probe "
        f"({decision.get('reason')!r}) although it has no apex to refuse",
    )
    return {
        "domain": probe["domain"],
        "steered": probe["answers"],
        "apex_rendered": decision.get("apex", ""),
        "refusal": decision.get("reason", ""),
    }


def require_cover_rendered(case_id: str, role: str, domain: str, apex: str,
                           server_ip: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """Both halves resolve here, so the decoy, the page and the lineage exist."""
    require(
        case_id,
        server_ip in facts["self"],
        f"{role} does not hold {server_ip} among its own addresses {facts['self']}, so the "
        "apex cannot resolve to it",
    )
    for name in (apex, f"www.{apex}"):
        require(
            case_id,
            facts["resolved"].get(name) == server_ip,
            f"{role}: {name} resolves to {facts['resolved'].get(name)!r} instead of the "
            f"host's own {server_ip}, so this run cannot show the rendering precondition",
        )
    decision = cover_decision_for(case_id, role, domain, facts)
    require(
        case_id,
        decision.get("apex") == apex and decision.get("reason") == "",
        f"{role} decided {decision.get('apex')!r} with {decision.get('reason')!r} although "
        f"{apex} and www.{apex} both resolve to {server_ip}",
    )
    require(
        case_id,
        facts["site_size"].isdigit() and int(facts["site_size"]) > 0,
        f"{role} accepted the apex but left no rendered cover page at {COVER_SITE_INDEX}",
    )
    claimed = [name for claim in facts["claims"] for name in cover_claim_names(claim)]
    for name in (apex, f"www.{apex}"):
        require(
            case_id,
            name in claimed,
            f"{role} rendered no vhost claiming {name}: {claimed}",
        )
    sans = {path: cover_lineage_sans(text) for path, text in facts["lineages"].items()}
    covering = [
        path for path, names in sans.items()
        if apex in names and f"www.{apex}" in names
    ]
    require(
        case_id,
        covering,
        f"{role} holds no certificate covering both {apex} and www.{apex}, so the decoy "
        f"would serve a lineage ACME cannot validate: {sans}",
    )
    return {
        "server_ip": server_ip,
        "own_addresses": facts["self"],
        "apex_rendered": decision.get("apex", ""),
        "cover_page_bytes": int(facts["site_size"]),
        "covered_by": covering,
    }


def require_worker_owns_no_apex(case_id: str, role: str, domain: str, apex: str,
                                server_ip: str, answers: Dict[str, str],
                                reality: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """A Worker never takes the apex the Master selected, whatever the zone says.

    This is the Worker's half of the restored read, and it is the opposite claim
    to the Master's: not "the apex is rendered" but "nothing here is". The zone
    has to be the restored one — otherwise the run would be evidence about a
    steering, not about the installation — and then no vhost may claim either half
    of the pair, no installed lineage may name it, and the camouflage vhost must
    carry exactly the camouflage name its site was rendered for.
    """
    for name, expected in answers.items():
        require(
            case_id,
            facts["resolved"].get(name, "") == expected,
            f"{role}: {name} resolves to {facts['resolved'].get(name, '')!r} instead of "
            f"{expected!r}, so this run cannot show the installed state",
        )
    require_worker_apex_absent(case_id, role, facts)
    claimed = [name for claim in facts["claims"] for name in cover_claim_names(claim)]
    for name in (apex, f"www.{apex}"):
        require(
            case_id,
            name not in claimed,
            f"{role} owns no apex but a vhost still claims {name}, leaving a partial "
            f"decoy or a stale sites-enabled entry: {claimed}",
        )
    decoy = [claim for claim in facts["claims"] if "gowave-worker-decoy.conf" in claim]
    require(
        case_id,
        decoy,
        f"{role} has no camouflage vhost, so the site it serves has no name of its "
        f"own: {facts['claims']}",
    )
    decoy_names = [name for claim in decoy for name in cover_claim_names(claim)]
    require(
        case_id,
        decoy_names == [reality],
        f"{role}'s camouflage vhost has to name only {reality!r}: {decoy_names}",
    )
    sans = {path: cover_lineage_sans(text) for path, text in facts["lineages"].items()}
    covering = [
        path for path, names in sans.items()
        if apex in names or f"www.{apex}" in names
    ]
    require(
        case_id,
        not covering,
        f"{role} owns no apex but holds a lineage naming it ({covering}), so the "
        f"Master's names would be issued on the wrong host: {sans}",
    )
    return {
        "server_ip": server_ip,
        "apex_rendered": "",
        "decoy_names": decoy_names,
        "claimed_names": claimed,
        "lineages": sans,
    }


def case_cover_unresolved(product: MultiNodeProduct) -> Dict[str, Any]:
    """NGX-COVER-UNRESOLVED: resolution, not intent, decides whether the apex is rendered.

    The install publishes one apex pair for the cluster, so a single run cannot
    show what a half-missing pair refuses unless the fixture zone is steered. The
    apex is a name the deployment selected, so a probe domain cannot carry one of
    its own: the probes steer the installed pair itself instead. The Master is
    asked three times — once with `www.<apex>` withheld, once with the apex
    withheld, once with both answered elsewhere — and every probe must refuse,
    name exactly the records that did not resolve, and render nothing.

    The Worker is asked the same three steered pairs, and its answer is the same
    each time: it has no apex decision in its payload, so no zone content makes it
    name one. A Worker that started rendering the Master's names would be issuing
    a lineage for a name it cannot validate from its own port 80.

    The installed apex is then read on both roles against the restored zone: the
    Master holds the address and must show a rendered page, a claiming vhost and a
    lineage covering the pair, while the Worker must claim neither half and hold
    no lineage naming one. The zone is restored before the case returns, because
    the cases after it resolve the installed names.
    """
    case_id = COVER_UNRESOLVED_CASE_ID
    host = product.require_worker()
    master_ip = str(host.plan.target_ip)
    worker_ip = str(host.plan.worker_ip)
    other_ip = str(host.plan.echo_ip)
    base_zone = host.zone()
    evidence: Dict[str, Any] = {"installed_cover_domain": topology.COVER_APEX}
    try:
        probe_evidence: Dict[str, Any] = {}
        for key, label, container, server_ip in (
            ("master", "the Master", host.target_name, master_ip),
            ("worker", "the Worker", host.worker_name, worker_ip),
        ):
            seen: Dict[str, Any] = {}
            for probe in cover_probe_matrix(server_ip, other_ip):
                host.write_dns_zone(cover_probe_zone(host, probe["zone"]))
                steered = product.podman.exec_bash(
                    container, cover_probe_script(key, probe), check=False, timeout=120,
                )
                require(
                    case_id,
                    steered.returncode == 0,
                    f"{label} could not run the {probe['label']} cover probe: "
                    f"{(steered.stderr or '').strip()[-500:]}",
                )
                facts = parse_cover_state(steered.stdout or "")
                checked = (require_cover_probe if key == "master"
                           else require_worker_probe)
                seen[probe["label"]] = checked(case_id, label, probe, facts)
            probe_evidence[key] = seen
        evidence["probes"] = probe_evidence

        host.write_dns_zone(base_zone)
        restored = cover_published_answers(base_zone)
        for key, label, container, domain, server_ip, answers, rendered in (
            ("master", "the Master", host.target_name, topology.PANEL_DOMAIN, master_ip,
             {topology.COVER_APEX: master_ip,
              f"www.{topology.COVER_APEX}": master_ip}, True),
            ("worker", "the Worker", host.worker_name, host.worker_domain, worker_ip,
             {topology.COVER_APEX: master_ip,
              f"www.{topology.COVER_APEX}": master_ip}, False),
        ):
            state = product.podman.exec_bash(
                container, cover_state_script(key, domain, server_ip, restored),
                check=False, timeout=120,
            )
            require(
                case_id,
                state.returncode == 0,
                f"{label} could not report its cover state: "
                f"{(state.stderr or '').strip()[-500:]}",
            )
            facts = parse_cover_state(state.stdout or "")
            if rendered:
                evidence[key] = require_cover_rendered(
                    case_id, label, domain, topology.COVER_APEX, server_ip, facts,
                )
            else:
                evidence[key] = require_worker_owns_no_apex(
                    case_id, label, domain, topology.COVER_APEX, server_ip, answers,
                    host.worker_reality_domain, facts,
                )
    finally:
        # A restore failure must not replace the error the case is reporting, and
        # the zone is the fixture's own state: later cases resolve the installed
        # names, so it is put back even when a check above failed.
        try:
            host.write_dns_zone(base_zone)
        except OSError:
            pass
    evidence["zone_restored"] = True
    return evidence


def case_worker_outage(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-OUTAGE: stopping the Worker degrades the cluster, and removing the fault restores it.

    One subscription is seen three times. It has to carry a payload *before* the
    fault, or a refusal afterwards says nothing about the fault. It has to be
    refused while the Worker's own unit is stopped and the Panel has noticed,
    while the Master keeps delivering — a cluster-wide silence would be an outage
    of the test rather than the degradation this case claims. And after the unit
    is started again the same captured payload has to transfer through the Worker
    once more, with no client re-import and no reseeding.

    The fault is the case's own to remove: the unit is restored even when a
    check fails, so a defect here cannot turn every later case into evidence
    about a cluster left broken.
    """
    host = product.require_worker()
    # Nothing is re-fetched after the fault: the client's payload is the one the
    # Panel issued while the cluster was still healthy.
    product.master.subscription_payloads(OUTAGE_CASE_ID)
    inbound, client = product.worker_tuple()

    baseline = product.node_transfer(
        OUTAGE_CASE_ID, "worker", inbound, client, expect_refusal=True,
    )
    require(
        OUTAGE_CASE_ID,
        baseline.get("delivered"),
        f"the Worker never carried a payload before the fault, so a refusal afterwards "
        f"would not be the outage's: {baseline.get('reason', '')}",
    )
    require(
        OUTAGE_CASE_ID,
        baseline.get("status") == 200
        and baseline.get("request_id_match")
        and baseline.get("body_match"),
        f"the Worker's baseline transfer returned {baseline.get('status')!r} without the "
        "endpoint echoing the payload",
    )
    require(
        OUTAGE_CASE_ID,
        baseline.get("source_ip") == host.plan.data_worker_ip,
        f"the baseline payload left from {baseline.get('source_ip')!r} instead of the "
        f"Worker's own data address {host.plan.data_worker_ip}, so it did not traverse it",
    )

    stopped = product.worker_service("stop", OUTAGE_CASE_ID)
    require(
        OUTAGE_CASE_ID,
        stopped.get("returncode") == 0,
        f"`systemctl stop {WORKER_UNIT}` on the Worker exited {stopped.get('returncode')!r}: "
        f"{stopped.get('detail') or 'no output'}",
    )
    require(
        OUTAGE_CASE_ID,
        stopped.get("state") != "active",
        f"{WORKER_UNIT} still reports {stopped.get('state')!r} after `systemctl stop`, so "
        "the Worker was never taken down",
    )

    offline_at = time.monotonic()
    try:
        product.wait_for_worker_connection(OUTAGE_CASE_ID, False, OUTAGE_TIMEOUT_SECONDS)
        degraded = product.cluster_facts(OUTAGE_CASE_ID)
        offline = panel_node(degraded, topology.WORKER_NODE_NAME, OUTAGE_CASE_ID)
        master_record = panel_node(degraded, LOCAL_NODE_NAME, OUTAGE_CASE_ID)
        require(
            OUTAGE_CASE_ID,
            master_record.get("connected") is True,
            "the Master's own node is reported offline too, so this is a cluster outage "
            "rather than the Worker's",
        )
        offline_seconds = round(time.monotonic() - offline_at, 1)

        refused = product.node_transfer(
            OUTAGE_CASE_ID, "worker", inbound, client, expect_refusal=True,
        )
        require(
            OUTAGE_CASE_ID,
            refused.get("delivered") is False,
            f"the stopped Worker still carried a payload through {inbound['id']} "
            f"(status {refused.get('status')!r}), so its unit was not what served it",
        )

        master_inbound, master_client = product.master_tuple()
        control = product.node_transfer(
            OUTAGE_CASE_ID, "master", master_inbound, master_client, expect_refusal=True,
        )
        require(
            OUTAGE_CASE_ID,
            control.get("delivered")
            and control.get("status") == 200
            and control.get("request_id_match")
            and control.get("body_match"),
            f"the Master stopped delivering at the same time as the Worker, so the "
            f"refusal cannot be attributed to the Worker: {control.get('reason', '')}",
        )
    finally:
        restored = product.worker_service("start", OUTAGE_CASE_ID)

    require(
        OUTAGE_CASE_ID,
        restored.get("returncode") == 0 and restored.get("state") == "active",
        f"`systemctl start {WORKER_UNIT}` left the Worker at {restored.get('state')!r} "
        f"(exit {restored.get('returncode')!r}): {restored.get('detail') or 'no output'}",
    )

    recovered_at = time.monotonic()
    product.wait_for_worker_connection(OUTAGE_CASE_ID, True, RESTART_TIMEOUT_SECONDS)
    # A connected node is not yet a serving one: the Master's own control dial has
    # to come back before the Panel can re-apply the Worker's users.
    healthy = product.wait_for_worker_peer(OUTAGE_CASE_ID, RESTART_TIMEOUT_SECONDS)

    attempt: Dict[str, Any] = {}

    def delivers() -> bool:
        facts = product.node_transfer(
            OUTAGE_CASE_ID, "worker", inbound, client, expect_refusal=True,
        )
        attempt.clear()
        attempt.update(facts)
        return (
            bool(facts.get("delivered"))
            and facts.get("status") == 200
            and bool(facts.get("request_id_match"))
            and bool(facts.get("body_match"))
        )

    delivered = wait_until(
        delivers, RESTART_TIMEOUT_SECONDS,
        f"{OUTAGE_CASE_ID} Worker data plane after recovery",
        interval_seconds=RECOVERY_INTERVAL_SECONDS,
    )
    require(
        OUTAGE_CASE_ID,
        delivered,
        f"the Worker never carried the same subscription again within "
        f"{RESTART_TIMEOUT_SECONDS}s of its unit coming back: "
        f"{attempt.get('reason') or attempt.get('status') or 'no transfer completed'}",
    )
    require(
        OUTAGE_CASE_ID,
        attempt.get("source_ip") == host.plan.data_worker_ip,
        f"the recovered payload left from {attempt.get('source_ip')!r} instead of the "
        f"Worker's data address {host.plan.data_worker_ip}",
    )
    return {
        "worker_inbound": inbound["id"],
        "worker_client": client,
        "baseline_status": baseline.get("status"),
        "baseline_source_ip": baseline.get("source_ip"),
        "worker_unit_after_stop": stopped.get("state"),
        "worker_unit_after_start": restored.get("state"),
        "panel_worker_offline": offline.get("connected") is False,
        "panel_master_connected": master_record.get("connected") is True,
        "offline_seconds": offline_seconds,
        "refused_status": refused.get("status"),
        "refused_reason": (refused.get("reason") or "")[:160],
        "master_control_status": control.get("status"),
        "master_control_source_ip": control.get("source_ip"),
        "control_peers": ",".join(healthy.get("peers") or []),
        "control_plane_seconds": healthy.get("peer_wait_seconds"),
        "recovered_source_ip": attempt.get("source_ip"),
        "recovery_seconds": round(time.monotonic() - recovered_at, 1),
    }


def case_worker_restart(product: MultiNodeProduct) -> Dict[str, Any]:
    """MN-RESTART: restarting the Worker's unit is maintenance, not a re-registration.

    The restart is bounded the way an operator would bound it, and the Panel's
    own record is what proves the node stayed the node: the same registry uuid,
    endpoint, assigned inbounds and version, connected again. The main PID is read
    on the Worker itself, because a Panel that never noticed the blip would let
    the whole case pass without a restart ever happening. The subscription
    captured before the restart then has to carry a payload through the Worker
    again — no client re-import, no new credentials, no reseeding.
    """
    host = product.require_worker()
    product.master.subscription_payloads(RESTART_CASE_ID)
    inbound, client = product.worker_tuple()
    before = product.wait_for_worker_report(RESTART_CASE_ID)
    before_pid = product.worker_main_pid(RESTART_CASE_ID)
    require(
        RESTART_CASE_ID,
        before_pid not in ("", "0"),
        f"the Worker's unit reported no main PID before the restart ({before_pid!r}), so the "
        "restart could not be told from a unit that was never running",
    )

    restarted = product.worker_service("restart", RESTART_CASE_ID)
    require(
        RESTART_CASE_ID,
        restarted.get("returncode") == 0,
        f"`systemctl restart {WORKER_UNIT}` on the Worker exited {restarted.get('returncode')!r}: "
        f"{restarted.get('detail') or 'no output'}",
    )
    require(
        RESTART_CASE_ID,
        restarted.get("state") == "active",
        f"{WORKER_UNIT} reports {restarted.get('state')!r} right after the restart",
    )
    require(
        RESTART_CASE_ID,
        restarted.get("main_pid") not in ("", "0", before_pid),
        f"{WORKER_UNIT} kept main PID {before_pid!r} across the restart, so no new node "
        "process was started",
    )

    after = product.wait_for_worker_connection(RESTART_CASE_ID, True, RESTART_TIMEOUT_SECONDS)
    changed = [
        f"{field}: {before.get(field)!r} -> {after.get(field)!r}"
        for field in ("uuid", "address", "port", "profile")
        if before.get(field) != after.get(field)
    ]
    require(
        RESTART_CASE_ID,
        not changed,
        "the restart re-registered the Worker instead of restarting it: " + "; ".join(changed),
    )
    require(
        RESTART_CASE_ID,
        (after.get("inbounds") or []) == (before.get("inbounds") or []),
        f"the Panel now assigns the Worker {after.get('inbounds')} instead of the "
        f"{before.get('inbounds')} it was serving",
    )
    require(
        RESTART_CASE_ID,
        (after.get("versions") or {}).get("node") == (before.get("versions") or {}).get("node"),
        f"the Panel records the Worker's node version as "
        f"{(after.get('versions') or {}).get('node')!r} after the restart, was "
        f"{(before.get('versions') or {}).get('node')!r}",
    )
    require(
        RESTART_CASE_ID,
        not (after.get("state") or {}).get("status_message"),
        f"the Panel records a node status message after the restart: "
        f"{(after.get('state') or {}).get('status_message')!r}",
    )
    # The Panel's flag survives a restart this short, so the dial has to be seen on
    # the Worker itself before the case may call the control plane recovered.
    healthy = product.wait_for_worker_peer(RESTART_CASE_ID, RESTART_TIMEOUT_SECONDS)

    recovered_at = time.monotonic()
    attempt: Dict[str, Any] = {}

    def delivers() -> bool:
        facts = product.node_transfer(
            RESTART_CASE_ID, "worker", inbound, client, expect_refusal=True,
        )
        attempt.clear()
        attempt.update(facts)
        return (
            bool(facts.get("delivered"))
            and facts.get("status") == 200
            and bool(facts.get("request_id_match"))
            and bool(facts.get("body_match"))
        )

    delivered = wait_until(
        delivers, RESTART_TIMEOUT_SECONDS,
        f"{RESTART_CASE_ID} Worker data plane after the restart",
        interval_seconds=RECOVERY_INTERVAL_SECONDS,
    )
    require(
        RESTART_CASE_ID,
        delivered,
        f"the Worker never carried the subscription captured before the restart within "
        f"{RESTART_TIMEOUT_SECONDS}s: "
        f"{attempt.get('reason') or attempt.get('status') or 'no transfer completed'}",
    )
    require(
        RESTART_CASE_ID,
        attempt.get("source_ip") == host.plan.data_worker_ip,
        f"the recovered payload left from {attempt.get('source_ip')!r} instead of the "
        f"Worker's data address {host.plan.data_worker_ip}",
    )
    return {
        "worker_inbound": inbound["id"],
        "worker_client": client,
        "unit_after_restart": restarted.get("state"),
        "main_pid_before": before_pid,
        "main_pid_after": restarted.get("main_pid"),
        "panel_node_uuid": str(after.get("uuid") or ""),
        "panel_node_endpoint": f"{after.get('address')}:{after.get('port')}",
        "panel_inbound_count": len(after.get("inbounds") or []),
        "panel_node_version": (after.get("versions") or {}).get("node"),
        "control_peers": ",".join(healthy.get("peers") or []),
        "control_plane_seconds": healthy.get("peer_wait_seconds"),
        "recovered_status": attempt.get("status"),
        "recovered_source_ip": attempt.get("source_ip"),
        "recovery_seconds": round(time.monotonic() - recovered_at, 1),
    }


def data_plane_case(
    product: MultiNodeProduct, inbound: Dict[str, Any], client: str, node: str,
) -> Dict[str, Any]:
    """Run one matrix tuple and keep the address its payload actually left from.

    The shared body already records the tuple's verdict for the count case; the
    source address is the separate fact the egress case needs, so a Worker tuple
    that left from the Master's address is caught by name instead of passing on
    the strength of a 200.
    """
    # A Worker tuple is served by the Worker's core, not the Master's: passing it
    # in keeps the client/server core comparison about the host that carried the
    # payload.
    case_id = matrix_data.case_id(
        product.matrix, matrix_data.MULTI_NODE, str(inbound["id"]), client, node=node,
    )
    deployed_core = product.worker_core_version(case_id) if node == "worker" else ""
    evidence = aio._data_plane_case(
        product.master, inbound, client, node=node, deployed_core=deployed_core,
    )
    product.record_data_plane_source(case_id, str(evidence.get("source_ip") or ""))
    return evidence


PKT_WRONG_HOST_CASE_ID = "MN-PKT-03"
PKT_WRONG_HOST_TIMEOUT_SECONDS = aio.DATA_PLANE_TIMEOUT_SECONDS + 300


def case_packet_wrong_host(product: MultiNodeProduct) -> Dict[str, Any]:
    """PKT-03: a packet at the other node fails the case, whatever the egress says.

    The sentence is short and absolute: if the VPS that was *not* supposed to serve
    the request captured matching inbound packets, the case is FAIL even though
    the payload left from the address the endpoint expected. Both nodes here serve
    the same transport, so the only thing standing between a Worker tuple and a
    Master one is which host the packets reached — and a runner that never
    compared the two captures would still report a 200, the right SNI, and the
    right egress address.

    The case produces that confusion the way the live runner would have suffered
    it: a real Worker request, bracketed by both captures, judged as if the Master
    had carried it. Everything about the payload is correct, so a FAIL here can
    only come from the packet evidence, and the case requires both — the verdict
    and the harness assertion a failing case raises.
    """
    host = product.master.require_installed()
    inbound = matrix_data.inbound(product.matrix, "REALITY")
    worker_tuple = matrix_data.case_id(
        product.matrix, matrix_data.MULTI_NODE, str(inbound["id"]), "xray", node="worker",
    )

    measurement = product.master.bracket_request(
        lambda: product.master.transfer_facts(
            PKT_WRONG_HOST_CASE_ID, str(inbound["id"]), "xray", node="worker",
        ),
        inbound, "worker", intended="master",
    )
    facts = ingress.evaluate(measurement)
    payload = measurement.request or {}

    require(PKT_WRONG_HOST_CASE_ID, payload.get("status") == 200,
            f"the {worker_tuple} payload returned {payload.get('status')!r}, so this case would "
            "be reporting a broken transfer rather than a misplaced one")
    require(PKT_WRONG_HOST_CASE_ID, payload.get("source_ip") == str(host.plan.data_worker_ip),
            f"the payload left from {payload.get('source_ip')!r} instead of the Worker's "
            f"{host.plan.data_worker_ip}, so the egress half of the sentence is not met")
    require(PKT_WRONG_HOST_CASE_ID, facts["verdict"] == ingress.FAIL,
            f"a request the {facts['intended']} host did not carry came back "
            f"{facts['verdict']} instead of FAIL")
    require(PKT_WRONG_HOST_CASE_ID, facts["intended_matched"] == 0,
            f"the {facts['intended']} host captured {facts['intended_matched']} segment(s) from "
            "the client, so the request was not the mislabelled one this case needs")

    refused = False
    try:
        ingress.require(PKT_WRONG_HOST_CASE_ID, facts)
    except AssertionError:
        refused = True
    require(PKT_WRONG_HOST_CASE_ID, refused,
            "the bracket returned FAIL but the case body was not stopped, so a misplaced request "
            "would have been recorded as a pass")

    return {
        "worker_tuple": worker_tuple,
        "intended_host": facts["intended"],
        "capturing_host": facts["other"],
        "capturing_matched": facts["other_matched"],
        "intended_matched": facts["intended_matched"],
        "egress_source_ip": payload.get("source_ip"),
        "egress_expected": str(host.plan.data_worker_ip),
        "verdict": facts["verdict"],
        "reason": facts["reason"],
    }


def data_plane_cases(product: MultiNodeProduct) -> List[Tuple[str, Dict[str, Any], str, str]]:
    """Every matrix tuple this cluster owes: each node's inbounds, both clients.

    The node is part of the tuple, not of the payload: both nodes serve the same
    transport/security pairs, so a case that named only the pair would run
    whichever outbound matched first. Each node contributes the inbounds its own
    Vision configuration gave it, which is what makes the count 16, 18 or 20.
    """
    cases = []
    for node, node_vision in (("master", product.vision), ("worker", product.worker_vision)):
        for inbound, client in matrix_data.tuples(product.matrix, node_vision):
            case_id = matrix_data.case_id(
                product.matrix, matrix_data.MULTI_NODE, str(inbound["id"]), client, node=node,
            )
            cases.append((case_id, inbound, client, node))
    return cases


def cases(
    podman: Any, distribution: str = "ubuntu-24.04",
    vision: bool = False, worker_vision: bool = False,
    adopted: Optional[topology.MultiNodeTopology] = None, source_run_id: str = "",
    worker_registered: bool = False,
) -> List[Case]:
    """The Multi-Node suite: install, Worker provisioning, then observation.

    ``adopted`` is a kept run's Master, Worker and vantages rebuilt from its setup
    record; the install and the Worker provisioning stay declared and an adopting
    run refuses to select them, because both would provision a second time.
    """
    product = MultiNodeProduct(
        podman, distribution, vision=vision, worker_vision=worker_vision,
    )
    if adopted is not None:
        product.adopt(adopted, source_run_id, worker_registered=worker_registered)
    data_plane = data_plane_cases(product)
    product.declare_data_plane([case_id for case_id, _inbound, _client, _node in data_plane])
    from tools.podman_e2e import distribution_cases
    suite = [
        Case(INSTALL_CASE_ID, "multi-node", lambda context: product.install(),
             timeout_seconds=aio.INSTALL_TIMEOUT_SECONDS),
        Case(distribution_cases.CASE_ID, 'multi-node', lambda context: distribution_cases.case_runtime(product),
             timeout_seconds=distribution_cases.TIMEOUT_SECONDS),
        Case(distribution_cases.REFUSED_CASE_ID, 'multi-node', lambda context: distribution_cases.case_runtime_refused(product),
             timeout_seconds=distribution_cases.TIMEOUT_SECONDS),
        Case("AIO-06", "multi-node", lambda context: case_panel_policy(product), timeout_seconds=45),
        # The trust the provisioning path depends on is proven before that path
        # runs: a wrong pin and a rotated host key must both stop the controller.
        Case(SSH_KEY_CASE_ID, "multi-node", lambda context: case_ssh_host_key(product),
             timeout_seconds=SSH_TRUST_TIMEOUT_SECONDS),
        # Two dispatches: the deployment the case is about, and the control that
        # repeats it on a disposable host with the pin opted out.
        Case(NODE_ADD_CASE_ID, "multi-node", lambda context: case_worker_registration(product),
             timeout_seconds=2 * topology.NODE_ADD_TIMEOUT_SECONDS + NODE_HEALTH_TIMEOUT_SECONDS),
        # The Worker's own package transition: the shipped payload gains
        # `systemd-resolved` before it downloads from nginx.org, and the policy
        # matrix must not lose DNS or claim a mode it did not apply.
        Case(dot_policy.DOT_TRANSITION_WORKER_CASE_ID, "multi-node",
             lambda context: dot_policy.case_package_transition(
                 product, role="worker", case_id=dot_policy.DOT_TRANSITION_WORKER_CASE_ID),
             timeout_seconds=dot_policy.DOT_TRANSITION_TIMEOUT_SECONDS),
        # The environment contract: a Worker onboarded via environment variables
        # instead of positional arguments is registered correctly.
        Case(ENV_CONTRACT_CASE_ID, "multi-node", lambda context: case_env_contract(product),
             timeout_seconds=NODE_ADD_TIMEOUT_SECONDS + NODE_HEALTH_TIMEOUT_SECONDS),
        # Partial success: one Worker fails, another succeeds, Panel continues.
        Case(PARTIAL_SUCCESS_CASE_ID, "multi-node", lambda context: case_partial_success(product),
             timeout_seconds=WIZARD_OFFLINE_TIMEOUT_SECONDS),
        # The composed wizard above the same boundary: a plan card that refuses
        # one duplicate field, a batch that mixes a real registration with a
        # failed node, the retry of that node, and the menu it returns to.
        Case(WIZARD_FLOW_CASE_ID, "multi-node", lambda context: case_wizard_flow(product),
             timeout_seconds=WIZARD_OFFLINE_TIMEOUT_SECONDS),
        # Add-node refused by Panel API verification failure.
        Case(ADD_NODE_REFUSED_CASE_ID, "multi-node", lambda context: case_add_node_refused(product),
             timeout_seconds=WIZARD_OFFLINE_TIMEOUT_SECONDS),
        # The dispatch that case just ran was traced; this case reads the trace,
        # proves the observer can see a sentinel whole, and removes the file.
        Case(ARGV_OBSERVER_CASE_ID, "multi-node", lambda context: case_argv_observer(product),
             timeout_seconds=argv_probe.FIXTURE_TIMEOUT_SECONDS + argv_probe.SCAN_TIMEOUT_SECONDS),
        # The registration above is committed, so the same verb run again is the
        # duplicate the product must refuse from `state.json` alone. It runs here,
        # before the lock cases take the canonical path and before anything that
        # rewrites the journal, so "unchanged" is read against a healthy pair.
        Case(DUPLICATE_ADD_CASE_ID, "multi-node", lambda context: case_duplicate_add(product),
             timeout_seconds=DUPLICATE_ADD_CASE_TIMEOUT_SECONDS),
        # The name a node is given and the country its record keeps. The reader
        # counts the live inventory, so the throwaway record this case creates is
        # removed before it returns and the country it writes is restored.
        Case(NODE_NAME_CASE_ID, "multi-node", lambda context: case_node_name(product),
             timeout_seconds=NODE_NAME_CASE_TIMEOUT_SECONDS),
        Case(MASTER_ADDRESS_CASE_ID, "multi-node", lambda context: case_master_address(product),
             timeout_seconds=300),
        # The pair-wide lock every mutating command on these two hosts competes
        # for. The holder is the product's own program, started over real SSH into
        # both containers, so the case needs a python3 on each of them: the Master
        # gets one from its install and the Worker from `node add` above, which is
        # why these run after the provisioning instead of beside it.
        # `MN-LOCK-PATH` replaces the canonical lock path for the length of one
        # acquisition and restores it, and `MN-LOCK-LOSS` terminates its own
        # holder, so neither is run beside another case.
        Case(lock_cases.LOCK_CASE_ID, "multi-node",
             lambda context: lock_cases.case_pair_lock(product),
             timeout_seconds=LOCK_TIMEOUT_SECONDS),
        Case(lock_cases.LOCK_LOSS_CASE_ID, "multi-node",
             lambda context: lock_cases.case_lock_loss(product),
             timeout_seconds=LOCK_TIMEOUT_SECONDS),
        Case(lock_cases.LOCK_PATH_CASE_ID, "multi-node",
             lambda context: lock_cases.case_lock_path(product),
             timeout_seconds=LOCK_PATH_TIMEOUT_SECONDS),
        # The lock's other side: the shipped commands an operator would run on
        # these hosts, each refused by the same canonical path, and the nested
        # command the run itself is allowed to hand its own lease to.
        Case(lock_cases.CLI_CASE_ID, "multi-node",
             lambda context: lock_cases.case_cli_entry_points(product),
             timeout_seconds=LOCK_PATH_TIMEOUT_SECONDS),
        Case(lock_cases.NESTED_CASE_ID, "multi-node",
             lambda context: lock_cases.case_nested_lease(product),
             timeout_seconds=LOCK_PATH_TIMEOUT_SECONDS),
        Case("MTLS-01", "multi-node", lambda context: case_mtls_verifier(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-02", "multi-node", lambda context: case_mtls_http_classification(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-03", "multi-node", lambda context: case_mtls_panel_auth(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-04", "multi-node", lambda context: case_mtls_untrusted_client(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-05", "multi-node", lambda context: case_mtls_absent_client(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-06", "multi-node", lambda context: case_mtls_mismatched_pair(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-07", "multi-node", lambda context: case_mtls_untrusted_ca(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case("MTLS-08", "multi-node", lambda context: case_mtls_wrong_sni(product),
             timeout_seconds=MTLS_TIMEOUT_SECONDS),
        Case(MANAGEMENT_DENIAL_CASE_ID, "multi-node",
             lambda context: case_management_denial(product),
             timeout_seconds=DENIAL_TIMEOUT_SECONDS),
        Case(DENIAL_CLASSIFICATION_CASE_ID, "multi-node",
             lambda context: case_denial_classification(product),
             timeout_seconds=DENIAL_TIMEOUT_SECONDS),
        # The Master's rule set is read twice around this case's own connections,
        # so it runs while nothing else is dialling the host and its counters only
        # move for the attempts below.
        Case(MASTER_ACCESS_CASE_ID, "multi-node",
             lambda context: case_master_access(product),
             timeout_seconds=FIREWALL_TIMEOUT_SECONDS),
        # Both IPv6 branches in one case: the Master was installed on a host with
        # an address and the Worker on one without, so each role's own surfaces
        # say which branch its install took.
        Case(IPV6_CASE_ID, "multi-node",
             lambda context: case_ipv6_policy(product),
             timeout_seconds=IPV6_TIMEOUT_SECONDS),
        # Both rule sets of the pair as one ingress decision: the Master denies
        # the local Node port to every source, the Worker grants exactly its
        # Master, the shipped renderer answers the same way for a port the
        # install never used, and each host reads back its own rules after the
        # unit a reboot runs re-applies them.
        Case(ingress_matrix.WORKER_CASE_ID, "multi-node",
             lambda context: ingress_matrix.case_worker_ingress(product, context),
             timeout_seconds=2 * (ingress_matrix.POLICY_TIMEOUT_SECONDS
                                  + 2 * ingress_matrix.FACTS_TIMEOUT_SECONDS)),
        Case("CLUS-01", "multi-node", lambda context: case_cluster_hosts(product),
             timeout_seconds=CLUSTER_TIMEOUT_SECONDS),
        Case("CLUS-02", "multi-node", lambda context: case_cluster_squad(product),
             timeout_seconds=CLUSTER_TIMEOUT_SECONDS),
        Case("CLUS-03", "multi-node", lambda context: case_cluster_nodes(product),
             timeout_seconds=CLUSTER_TIMEOUT_SECONDS),
        Case(WORKER_STATE_CASE_ID, "multi-node", lambda context: case_worker_state(product),
             timeout_seconds=WORKER_STATE_TIMEOUT_SECONDS),
        Case(WORKER_CONFIG_CASE_ID, "multi-node", lambda context: case_worker_config(product),
             timeout_seconds=WORKER_STATE_TIMEOUT_SECONDS),
        Case(VISION_CASE_ID, "multi-node", lambda context: case_vision_independence(product),
             timeout_seconds=CLUSTER_TIMEOUT_SECONDS),
    ]
    for case_id, inbound, client, node in data_plane:
        suite.append(Case(
            case_id, "multi-node",
            lambda context, inbound=inbound, client=client, node=node: data_plane_case(
                product, inbound, client, node),
            timeout_seconds=aio.DATA_PLANE_TIMEOUT_SECONDS,
        ))
    # The count case closes the matrix: it reads the verdicts the tuples above
    # recorded, so it runs once every one of them had its chance to report.
    suite.append(Case(
        MATRIX_CASE_ID, "multi-node", lambda context: case_matrix(product),
        timeout_seconds=MATRIX_TIMEOUT_SECONDS,
    ))
    # The misplaced-request control runs after the count so a FAIL it produces on
    # purpose cannot be read as a matrix tuple's own verdict, and before any
    # lifecycle case revokes the client whose packets it captures.
    suite.append(Case(
        PKT_WRONG_HOST_CASE_ID, "multi-node",
        lambda context: case_packet_wrong_host(product),
        timeout_seconds=PKT_WRONG_HOST_TIMEOUT_SECONDS,
    ))
    # Attribution reads what the tuples left behind, so it belongs immediately
    # after the count and before any lifecycle case revokes a client.
    suite.append(Case(
        EGRESS_CASE_ID, "multi-node", lambda context: case_egress(product),
        timeout_seconds=EGRESS_TIMEOUT_SECONDS,
    ))
    # Losing the Worker's daemon is the same trust question as SSHKEY asked from
    # the other side. It cannot run before the Worker is registered: its baseline
    # payload has to traverse the Worker, which only the provisioned cluster
    # carries. It runs here because the matrix above has warmed both nodes' data
    # planes, and it restores the unit itself before returning.
    suite.append(Case(
        SSH_DOWN_CASE_ID, "multi-node", lambda context: case_ssh_service_down(product),
        timeout_seconds=SSH_DOWN_TIMEOUT_SECONDS,
    ))
    suite.extend([
        # The Master's own TLS/SNI probe, asked what decides its answer: the
        # per-run bundle, and not what the host trusts without one. It reloads
        # nothing, so it runs here, before the cases that change the tree.
        Case(aio.TLS_CA_CASE_ID, "multi-node", lambda context: aio.case_tls_ca_bundle(product.master),
             timeout_seconds=aio.TLS_CA_TIMEOUT_SECONDS),
        # Both nodes' Vision contours, read from the running configuration and
        # from the traffic each name receives, before the cases below change the
        # tree. A node without a delegated name owes its absence, which is read
        # by the same contract rather than assumed.
        Case(aio.VISION_ROUTE_CASE_ID, "multi-node",
             lambda context: case_vision_route(product),
             timeout_seconds=2 * aio.VISION_ROUTE_TIMEOUT_SECONDS),
        Case("SUB-SERVED", "multi-node", lambda context: aio.case_subscriptions(product.master),
             timeout_seconds=SUB_SERVED_TIMEOUT_SECONDS),
        Case("SUB-B64", "multi-node", lambda context: aio.case_share_links(product.master),
             timeout_seconds=SUB_SHARE_LINK_TIMEOUT_SECONDS),
        # Both roles' trees are validated and reloaded before the lifecycle cases:
        # revocation and the Worker's own outage must not be read through a
        # configuration change this case made.
        Case(NGINX_CONFIG_CASE_ID, "multi-node", lambda context: case_nginx_config(product),
             timeout_seconds=NGX_CONFIG_CASE_TIMEOUT_SECONDS),
        # Both roles' public certificates are measured before the lifecycle cases
        # for the same reason: a Worker outage or restart must not be read
        # through a handshake this case would otherwise have taken first.
        Case(aio.TLS_CASE_ID, "multi-node", lambda context: case_tls_surface(product),
             timeout_seconds=TLS_CASE_TIMEOUT_SECONDS),
        # Both decoys are read while the cluster is healthy: the apex a vhost is
        # bound to is install-time state, so a later outage cannot change it.
        Case(COVER_DERIVE_CASE_ID, "multi-node",
             lambda context: case_cover_derive(product),
             timeout_seconds=COVER_DERIVE_TIMEOUT_SECONDS),
        # The site the apex serves is read in the same healthy window: it is the
        # page the fallback hands out, so it is measured before any case can
        # change the tree or the listener it is served from.
        Case(COVER_SITE_CASE_ID, "multi-node",
             lambda context: case_cover_site(product),
             timeout_seconds=COVER_SITE_TIMEOUT_SECONDS),
        # The decoy's route is install-time state on both roles, so it is read in
        # the same healthy window: the socket bindings, the stream map and the
        # lineage cannot change behind a case that faulted a role later.
        Case(DECOY_ROUTE_CASE_ID, "multi-node",
             lambda context: case_decoy_route(product),
             timeout_seconds=DECOY_ROUTE_TIMEOUT_SECONDS),
        # Public 443 on the Worker is the surface a scanning client meets, so it
        # is read in the same healthy window: the site, the refusals and the
        # fallback are install-time state of the host, and it is untouched by
        # the cases below until the migration case rewrites its edge on purpose.
        Case(WORKER_EDGE_CASE_ID, "multi-node",
             lambda context: case_worker_edge(product),
             timeout_seconds=WORKER_EDGE_TIMEOUT_SECONDS),
        # Read in the same healthy window: the logging policy is install-time
        # state of both roles, and the case plants its own marker on each.
        Case(LOG_SAFE_BOTH_CASE_ID, "multi-node",
             lambda context: case_log_safe_both_nodes(product),
             timeout_seconds=WORKER_EDGE_TIMEOUT_SECONDS),
        # The refusal case steers the fixture zone and puts it back before it
        # returns, so it runs beside the other reads of a healthy cluster.
        Case(COVER_UNRESOLVED_CASE_ID, "multi-node",
             lambda context: case_cover_unresolved(product),
             timeout_seconds=COVER_UNRESOLVED_TIMEOUT_SECONDS),
        # Both archive types are read while the cluster is healthy and before the
        # lifecycle cases revoke a client or fault a role: the credentials and the
        # lineages they carry are install-time state of exactly those roles.
        Case(BACKUP_CASE_ID, "multi-node", lambda context: case_backup_types(product),
             timeout_seconds=BACKUP_TIMEOUT_SECONDS),
        # The volume case writes one archive per role into the store, so it runs
        # immediately after the archive contracts and while both roles are whole.
        Case(BACKUP_VOLUME_CASE_ID, "multi-node", lambda context: case_backup_volume(product),
             timeout_seconds=BACKUP_VOLUME_TIMEOUT_SECONDS),
        # Every refusal below is proven against the same live Master, so it runs
        # before the restore changes what that state is, and after the archive
        # formats it corrupts have been read.
        Case(REJECT_CASE_ID, "multi-node", lambda context: case_backup_rejected(product),
             timeout_seconds=REJECT_CASE_TIMEOUT_SECONDS),
        # The restore runs beside the backup it depends on being possible, and
        # before the lifecycle cases: it puts the cluster back the way the
        # operator built it instead of reading what a fault left behind.
        Case(RESTORE_CASE_ID, "multi-node", lambda context: case_backup_restore(product),
             timeout_seconds=RESTORE_CASE_TIMEOUT_SECONDS),
        # Before the lifecycle cases, because it reads no clock and starts no
        # container: it produces the report an overall PASS is read from and
        # asserts what a red one must name. Its eighteen- and twenty-case clauses
        # run here because this is the contour whose count the per-node Vision
        # configuration changes.
        Case(status.STATUS_CASE_ID, "multi-node", status.case_status_semantics,
             timeout_seconds=120),
        # The Panel this contour installed is the same Panel the All-in-One
        # contour asks, so the case is one body read from the Master: four
        # credentials it did not issue are refused and its own still reads. It
        # mutates nothing, so it runs beside the other reads of a healthy pair.
        Case(aio.AUTH_NEGATIVE_CASE_ID, "multi-node",
             lambda context: aio.case_panel_auth_negative(product.master),
             timeout_seconds=300),
        # The controller reaches the Master's Panel over the same public name and
        # the same run bundle whichever contour installed it, so the client's
        # trust is asked here too rather than only where the Panel was installed
        # beside its Node.
        Case(aio.PANEL_API_CLIENT_CASE_ID, "multi-node",
             lambda context: aio.case_panel_api_client_trust(product.master),
             timeout_seconds=300),
        # The redaction contract is one filter and one writer, so the Master asks
        # the same two questions the All-in-One contour asks: its credentials file
        # reaches an artifact as names only, and the bundle covers every container
        # this run owns — the Workers included — because the collector discovers
        # them from the run label rather than from the products.
        Case(aio.REDACTION_CASE_ID, "multi-node",
             lambda context: aio.case_redacted_credentials(product.master),
             timeout_seconds=300),
        Case(aio.DIAGNOSTICS_CASE_ID, "multi-node",
             lambda context: aio.case_diagnostic_artifacts(product.master),
             timeout_seconds=aio.DIAGNOSTICS_TIMEOUT_SECONDS),
        # The collector is one function on every contour, so the hostile answer
        # is asked here too: a cluster run reading its own bundle applies the
        # same output boundary as the All-in-One host.
        Case(aio.DIAGNOSTIC_FAILURE_CASE_ID, "multi-node",
             lambda context: aio.case_diagnostic_failure(product.master),
             timeout_seconds=120),
        # Beside it and before the lifecycle cases: the teardown policy a cluster
        # run ends in is decided by a configuration file and a hook, not by the
        # cluster, so the case reads it here rather than after the cases that
        # fault the Worker.
        Case(teardown.TEARDOWN_CASE_ID, "multi-node", teardown.case_teardown_policy,
             timeout_seconds=120),
        # Beside them: both decide a configuration file and a host's own port
        # baseline, so neither starts a container and neither can be blamed for the
        # state the lifecycle cases below leave behind.
        Case(vision_policy.CONFIG_CASE_ID, "multi-node", vision_policy.case_config_contract,
             timeout_seconds=120),
        Case(vision_policy.GATE_CASE_ID, "multi-node", vision_policy.case_port_gate,
             timeout_seconds=120),
        # The eight questions a run decides before it may touch a VPS, read here
        # for the reason the single-node contour reads them: none starts a
        # container, and the cluster this contour has already installed is not an
        # input to any of them. They run before the lifecycle cases, which fault
        # the Worker, so a resolver pair that cannot bind :53 is reported as the
        # host's own state rather than as damage those cases caused.
        Case(preflight_cases.SSH_TRUST_CASE_ID, "multi-node", preflight_cases.case_ssh_trust,
             timeout_seconds=120),
        Case(preflight_cases.DNS_MISMATCH_CASE_ID, "multi-node",
             preflight_cases.case_dns_address_mismatch, timeout_seconds=240),
        Case(preflight_cases.AAAA_WITHOUT_IPV6_CASE_ID, "multi-node",
             preflight_cases.case_aaaa_rejected_without_ipv6, timeout_seconds=240),
        Case(preflight_cases.AAAA_WITH_IPV6_CASE_ID, "multi-node",
             preflight_cases.case_aaaa_verified_with_ipv6, timeout_seconds=240),
        Case(preflight_cases.AAAA_BYPASS_CASE_ID, "multi-node",
             preflight_cases.case_aaaa_cannot_bypass, timeout_seconds=240),
        Case(preflight_cases.DISTINCT_TARGETS_CASE_ID, "multi-node",
             preflight_cases.case_distinct_targets, timeout_seconds=120),
        Case(preflight_cases.DISTINCT_DOMAINS_CASE_ID, "multi-node",
             preflight_cases.case_distinct_domains, timeout_seconds=120),
        Case(preflight_cases.ROOT_IDENTITY_CASE_ID, "multi-node",
             preflight_cases.case_root_identity, timeout_seconds=120),
        # A target address the suite must not be pointed at: every class the
        # sentence names is refused by the product's own validator, and the two
        # harness addresses the rest of the run uses are read back as global so
        # the refusals above are not the rule rejecting everything.
        Case(preflight_cases.PRIVATE_ADDRESS_CASE_ID, "multi-node",
             preflight_cases.case_private_address_rejected, timeout_seconds=240),
        # None of these reads the cluster: the two environment cases start their
        # own clean container from the run's own image and network, the trust case
        # reads the product's bundle builder, the skip case reads a policy, the CI
        # case runs the repository's own unit discovery, and the rest read files
        # the controller would have written. They therefore run before the
        # lifecycle cases below, which are the last to touch a healthy cluster.
        Case(environment_gate.CLEAN_CASE_ID, "multi-node",
             lambda context: environment_gate.case_clean_baseline_passes_gate(product, context),
             timeout_seconds=environment_gate.GATE_CASE_TIMEOUT_SECONDS),
        Case(environment_gate.CONTAMINATED_CASE_ID, "multi-node",
             lambda context: environment_gate.case_contaminated_host_is_refused(product, context),
             timeout_seconds=environment_gate.GATE_CASE_TIMEOUT_SECONDS),
        Case(trust_bundle.DP12_CASE_ID, "multi-node",
             lambda context: trust_bundle.case_production_bundle_excludes_staging(product, context),
             timeout_seconds=180),
        Case(staging_trust.DP11_CASE_ID, "multi-node",
             lambda context: staging_trust.case_staging_roots_are_pinned(product, context),
             timeout_seconds=240),
        Case(staging_trust.DP10_CASE_ID, "multi-node",
             lambda context: staging_trust.case_xray_outbounds_carry_anchors(product, context),
             timeout_seconds=180),
        Case(staging_trust.DP09_CASE_ID, "multi-node",
             lambda context: staging_trust.case_staging_and_public_chains_are_trusted(product, context),
             timeout_seconds=240),
        Case(skip_policy.DP14_CASE_ID, "multi-node",
             lambda context: skip_policy.case_skipped_traffic_is_never_pass(product, context),
             timeout_seconds=180),
        Case(local_ci.LOCAL_CASE_ID, "multi-node",
             lambda context: local_ci.case_ci_needs_no_credentials(product, context),
             timeout_seconds=local_ci.DISCOVERY_TIMEOUT_SECONDS + 60),
        # The operator's own controller, read whole. It dials nothing and starts
        # nothing: the transport is a model of a host, so the sequence the six
        # sentences describe is the thing under test rather than a remote's word.
        Case(operator_access.OP_CASE_ID, "multi-node",
             lambda context: operator_access.case_domain_input_is_validated_before_network(
                 product, context),
             timeout_seconds=300),
        Case(operator_access.PASSWORD_CASE_ID, "multi-node",
             lambda context: operator_access.case_password_is_hidden_and_unpersisted(
                 product, context),
             timeout_seconds=300),
        Case(operator_access.SSHID_CONFIRMED_CASE_ID, "multi-node",
             lambda context: operator_access.case_confirmed_host_key_is_pinned(
                 product, context),
             timeout_seconds=300),
        Case(operator_access.SSHID_DECLINED_CASE_ID, "multi-node",
             lambda context: operator_access.case_unconfirmed_host_key_aborts(
                 product, context),
             timeout_seconds=300),
        Case(operator_access.BOUNDED_CASE_ID, "multi-node",
             lambda context: operator_access.case_temporary_key_is_bounded(
                 product, context),
             timeout_seconds=300),
        Case(operator_access.FALLBACK_CASE_ID, "multi-node",
             lambda context: operator_access.case_failed_bootstrap_falls_back_to_timer(
                 product, context),
             timeout_seconds=300),
        # What happens to the access after the run, on both hosts: the key and the
        # timer are withdrawn, and a host that keeps them is recorded as
        # INCOMPLETE instead of passing.
        Case(operator_access.REVOKED_CASE_ID, "multi-node",
             lambda context: operator_access.case_temporary_access_is_revoked(
                 product, context),
             timeout_seconds=300),
        # The deploy hook of whichever target the transaction wrote, driven the
        # same way on both hosts: the manifest, the digest and the teardown
        # verdicts are the product's, and no cluster is involved.
        Case(hook_ownership.CASE_ID, "multi-node",
             lambda context: hook_ownership.case_hook_is_removed_only_while_the_journal_owns_it(
                 product, context),
             timeout_seconds=300),
        # The shape of whatever already sits at the managed hook path, on either
        # target: the preflight is one shell function, so both hosts read it.
        Case(hook_ownership.HOOK_01, "multi-node",
             lambda context: hook_ownership.case_preexisting_hook_is_never_adopted(
                 product, context),
             timeout_seconds=300),
        # The Worker's own sysctl file: the payload's writer is run on the worker
        # container against a path the case owns, so a foreign file, an empty
        # file and a symlink are refused rather than truncated, and only a file
        # this run created is marked for the rollback to remove.
        Case(ownership.CASE_ID, "multi-node",
             lambda context: ownership.case_worker_sysctl_is_not_adopted(product, context),
             timeout_seconds=300),
        # The Worker paths this install would remove on rollback: the payload's
        # preflight runs here, on the host an install would run it on, so a unit
        # file, a binary directory and a symlink this install did not write are
        # refused before the first managed path is touched.
        Case(ownership_targets.CASE_ID, "multi-node",
             lambda context: ownership_targets.case_worker_mutation_targets_are_not_adopted(
                 product, context),
             timeout_seconds=300),
        # The firewall the Worker payload reconfigures: the before-image and the
        # restore run on the Worker with ufw and iptables answered by shims, so
        # the same policy comes back with the transaction that changed it.
        Case(firewall_image.CASE_ID, "multi-node",
             lambda context: firewall_image.case_worker_firewall_policy_is_preserved(
                 product, context),
             timeout_seconds=300),
        # The same baseline on the Worker: the payload's own before-image, its
        # ownership record and its restore, over the same real tree.
        Case(mutation_baseline.CASE_ID, "multi-node",
             lambda context: mutation_baseline.case_worker_mutation_targets_are_restored(
                 product, context),
             timeout_seconds=300),
        # The same journal on the Worker: the install that was killed leaves the
        # record, and the reconcile restores from the before-image or refuses and
        # retains it — one implementation read by both entrypoints.
        Case(worker_journal.CASE_ID, "multi-node",
             lambda context: worker_journal.case_worker_journal_is_reconciled(
                 product, context),
             timeout_seconds=300),
        # The same package record on the Worker: the payload's own baseline and
        # delta, read by the same teardown report the Master's run hands them to.
        Case(package_residual.CASE_ID, "multi-node",
             lambda context: package_residual.case_worker_package_residuals(
                 product, context),
             timeout_seconds=300),
        # The same signal block on the Worker, driven over a scratch host root:
        # one compensation per interruption, the before-image put back and
        # verified, the journal left for the next entrypoint and a nonzero exit.
        Case(signal_compensation.CASE_ID, "multi-node",
             lambda context: signal_compensation.case_worker_signal_is_compensated_once(
                 product, context),
             timeout_seconds=300),
        # The same journal and the same boot recovery as the All-in-One: the
        # recovery is per host, so both contours read one implementation.
        Case(transaction_recovery.CASE_ID, "multi-node",
             lambda context: transaction_recovery.case_interrupted_mutation_leaves_a_validated_journal(
                 product, context),
             timeout_seconds=300),
        # The same two-sided record on the Master: a Worker restore that failed
        # and a Panel rollback that succeeded is not a rolled-back transaction.
        Case(rollback_sides.CASE_ID, "multi-node",
             lambda context: rollback_sides.case_worker_and_api_rollback_are_both_required(
                 product, context),
             timeout_seconds=300),
        # The same transaction from the other end, and on the Master the cluster
        # already owns: an unreachable address is registered and then recovered,
        # and neither the cluster's node list nor its Panel inventory may keep a
        # trace of the attempt afterwards.
        Case(negative_journal.CASE_ID, "multi-node",
             lambda context: negative_journal.case_partial_worker_install_leaves_no_committed_journal(
                 product, context),
             timeout_seconds=900),
        # Revocation is per target, so the two hosts read one controller: the
        # stuck host fails the run and the pass still records it.
        Case(revocation.REV_01, "multi-node",
             lambda context: revocation.case_revocation_succeeds(product, context),
             timeout_seconds=300),
        Case(revocation.REV_02, "multi-node",
             lambda context: revocation.case_revocation_cannot_be_verified(product, context),
             timeout_seconds=300),
        # The negative matrix itself: fifteen rows the spec prints, each with the
        # case that stops at its boundary and the contour able to produce it. The
        # witnesses are read out of the suite's own registry, so a witness deleted
        # from the code fails here instead of quietly emptying a catalog entry.
        Case(negative_matrix.MATRIX_CASE_ID, "multi-node",
             lambda context: negative_matrix.case_fifteen_rows_are_witnessed(product, context),
             timeout_seconds=120),
        Case(negative_matrix.TEN_CASE_ID, "multi-node",
             lambda context: negative_matrix.case_ten_rows_are_witnessed(product, context),
             timeout_seconds=120),
        # The edge a legacy Worker still carries is migrated on purpose: the case
        # puts one name on the camouflage port, refuses an unconfirmed re-apply
        # and adopts the product's edge with the confirmation. It reads the cover
        # site and the Panel's own inventory as its baseline, so it runs before
        # the lifecycle cases below fault a role, and it restores the map it
        # replaced before it returns.
        Case(WORKER_MIGRATION_CASE_ID, "multi-node",
             lambda context: case_worker_migration(product),
             timeout_seconds=WORKER_MIGRATION_TIMEOUT_SECONDS),
        # MN-WORKER-RESUME: re-verify Worker TLS and security on resume.
        # The ingress contract under the event that silently undoes it: the
        # Worker's policy is re-applied over an established control session, and
        # the session must survive. A new login is not the question — the
        # connection an operator already holds is.
        Case(firewall_runtime.SSH_SURVIVES_CASE_ID, "multi-node",
             lambda context: firewall_runtime.case_ssh_survives_firewall(product),
             timeout_seconds=firewall_runtime.RELOAD_TIMEOUT_SECONDS),
        # The package a host runs is a fact about that host, so it is read after
        # the Worker exists and before any case that depends on the edge behaves
        # as installed. It only reads: no container is mutated.
        Case(NGINX_PIN_CASE_ID, "multi-node",
             lambda context: case_nginx_pin(product),
             timeout_seconds=NGINX_PIN_TIMEOUT_SECONDS),
        # Runs after migration so the edge is in its adopted state, and before
        # lifecycle cases that fault the cluster. It reads the live containers
        # without modifying them.
        Case(WORKER_RESUME_CASE_ID, "multi-node",
             lambda context: case_worker_resume(product),
             timeout_seconds=WORKER_RESUME_TIMEOUT_SECONDS),
        # MN-RESUME-IDENTITY: holds one planned Worker as a replaced machine and
        # proves the surviving Worker keeps its own checkpoint key. Reads the live
        # Panel and Worker; it registers and reinstalls nothing.
        Case(RESUME_IDENTITY_CASE_ID, "multi-node",
             lambda context: case_resume_identity(product),
             timeout_seconds=RESUME_IDENTITY_TIMEOUT_SECONDS),
        # MN-COMPOSED-MIXED: full mixed topology (Panel + local Node + 1 remote Worker)
        # with country entry, failure, retry, interruption and restart.
        # Runs after resume so the cluster is healthy, and before lifecycle cases
        # that fault the cluster. It exercises real orchestration boundaries.
        Case(COMPOSED_MIXED_CASE_ID, "multi-node",
             lambda context: case_composed_mixed_topology(product),
             timeout_seconds=COMPOSED_MIXED_TIMEOUT_SECONDS),
        # The lifecycle cases run last: they revoke a client and fault the
        # Worker's own unit, so nothing that observes a healthy cluster may run
        # after them and no earlier case may be blamed for their state.
        Case(REVOCATION_CASE_ID, "multi-node",
             lambda context: aio.case_revocation(
                 product.master, REVOCATION_CASE_ID,
                 expected_sources=product.expected_egress_sources(),
             ),
             # Same body as AIO-REVOKE, so the same window on top of the two probe
             # budgets: the positive matrix is re-run when the probe reported nothing.
             timeout_seconds=aio.TUNNEL_READY_TIMEOUT_SECONDS + 2 * aio.TRAFFIC_TIMEOUT_SECONDS
             + aio.REVOCATION_TRANSFER_TIMEOUT_SECONDS),
        Case(OUTAGE_CASE_ID, "multi-node", lambda context: case_worker_outage(product),
             timeout_seconds=OUTAGE_CASE_TIMEOUT_SECONDS),
        Case(RESTART_CASE_ID, "multi-node", lambda context: case_worker_restart(product),
             timeout_seconds=RESTART_CASE_TIMEOUT_SECONDS),
        # This case re-provisions the Worker and then changes the Master's own
        # names, so it runs after every case that reads the installed cluster:
        # nothing after it may be blamed for the domains it installs.
        Case(ACME80_CASE_ID, "multi-node", lambda context: case_acme80(product),
             timeout_seconds=ACME80_TIMEOUT_SECONDS),
        # The last case that provisions anything, and the only one that
        # deliberately leaves the cluster incomplete: the Worker it provisions is
        # torn down by the very compensation this case observes. It therefore
        # runs after ACME80, which needs that Worker whole, and nothing that reads
        # a healthy cluster may follow it.
        Case(VIS_COMPENSATION_CASE_ID, "multi-node",
             lambda context: case_vision_incomplete_compensation(product),
             timeout_seconds=NODE_ADD_TIMEOUT_SECONDS + NODE_HEALTH_TIMEOUT_SECONDS),
        # The run's own record, read without a host and without a clock: a run id
        # names a directory below the artifact root or nothing, and a partial
        # phase resumes only the run that wrote the state it was handed. Both call
        # the product's own helpers, so they read neither the cluster nor the
        # names ACME80 installed.
        Case(runstate_cases.RUN_ID_CASE_ID, "multi-node",
             runstate_cases.case_run_id_root, timeout_seconds=120),
        Case(runstate_cases.RESUME_CASE_ID, "multi-node",
             runstate_cases.case_resume_gate, timeout_seconds=120),
        # Both read the shipped tree rather than a host: the ACME refusal table
        # lives in the Master's module and in two payload copies, and the trust
        # anchor is placed by the helper the pair's data-plane cases call.
        Case(acme_mode.CASE_ID, "multi-node",
             lambda context: acme_mode.case_arbitrary_directory_is_refused(product, context),
             timeout_seconds=300),
        Case(tls_anchors.CASE_ID, "multi-node",
             lambda context: tls_anchors.case_every_tls_outbound_carries_the_fixture_ca(
                 product, context),
             timeout_seconds=300),
        # The same three gates the All-in-One suite runs, read from the same
        # manifests: the pair topology is the one the pre-push gate spends the
        # larger half of its tier budget on, and both audits judge the catalog
        # rather than a container, so running them here costs no host.
        Case(gate_tiers.PREPUSH_CASE_ID, "multi-node",
             lambda context: gate_tiers.case_pre_push_gate(product, context),
             timeout_seconds=300),
        Case(gate_tiers.COVERAGE_CASE_ID, "multi-node",
             lambda context: gate_tiers.case_coverage_audit(product, context),
             timeout_seconds=300),
        Case(gate_tiers.DIVERGENCE_CASE_ID, "multi-node",
             lambda context: gate_tiers.case_divergence_guard(product, context),
             timeout_seconds=600),
        # Last: the deadline it proves is this topology's own, and the elapsed
        # clock it reads is the two hosts' install and transfer, not a single
        # container's. It starts no container and reads no cluster, so it cannot
        # be blamed for the names ACME80 installed or for the compensation above.
        Case(budget.BUDGET_CASE_ID, "multi-node", budget.case_budget, timeout_seconds=120),
    ])
    return suite
