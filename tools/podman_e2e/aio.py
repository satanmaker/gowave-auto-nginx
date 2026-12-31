"""All-in-One product acceptance cases.

Every case here runs against one real operator install in one disposable host.
The install is performed once, by the install case, and later cases reuse that
host: re-provisioning per case would hide whether repeated installs are safe,
so a single case owns the second install and measures it on purpose.

Two vantage points are kept apart on purpose. Host-side facts (units, sockets,
packages, certificate files, the loopback API) are read from the host under
test; anything a client can observe (HTTPS on 443, certificate chains, served
subscriptions) is read from a separate Control Machine container that has no
product code on it.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import threading
import time
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from . import (
    acme_fixture,
    acme_mode,
    budget,
    client_image,
    client_trust,
    diagnostics,
    dot_policy,
    environment_gate,
    firewall_runtime,
    hook_ownership,
    ingress,
    ingress_matrix,
    unreachable,
    matrix,
    target_image,
    ownership,
    firewall_image,
    gate_tiers,
    mutation_baseline,
    negative_journal,
    negative_matrix,
    ownership_targets,
    package_residual,
    panel_surface,
    preflight_cases,
    redaction_writer,
    cleanup_guard,
    controller_lifecycle,
    local_ci,
    cleanup_run_label,
    panel_env_atomic,
    pathprobe_case,
    privilege_scope,
    reachability_case,
    revocation,
    rollback_sides,
    runstate_cases,
    signal_compensation,
    skip_policy,
    staging_trust,
    status,
    teardown,
    tls_anchors,
    topology,
    transaction_recovery,
    traffic_probe,
    trust_bundle,
    node_journal,
    # ``cases()`` takes a ``vision`` boolean, so the module is imported under a
    # name the parameter cannot shadow.
    vision as vision_policy,
    hosts_block,
    server_dns,
    server_routing,
)
from .podman import wait_until
from .runner import (
    BudgetExhausted, Case, CaseBlocked, CaseIncomplete, CaseNotApplicable, CaseTimeout,
    HarnessLimit, PASS, RunAborted, CaseResult, redaction_audit, require,
)
# One version rule for both contours: the live runner interrogates the same three
# binaries over SSH, and a second copy would let the two disagree about what a
# pin means.
from tools.live_vps.deployment import panel_policy_command
from tools.live_vps.versions import output_matches_expected_version, version_token
# The redaction contract is one filter, so both contours register into the same
# registry: a secret the case registered is redacted from every artifact the run
# writes afterwards, wherever it was written.
from tools.live_vps.redaction import redact, register_secret
# The live controller's diagnostics collector is the same function both contours
# run, so the case that hands it a hostile answer is the container proof of the
# live suite's output boundary and contacts no production VPS.
from tools.live_vps.reporting import collect_diagnostics as collect_live_diagnostics
from tools.live_vps.reporting import write_result_json as write_live_result_json

INSTALL_CASE_ID = "AIO-INSTALL"

# The real install downloads releases, resolves packages, and issues three
# certificates; the ceiling is a hang guard, not an expectation.
INSTALL_TIMEOUT_SECONDS = 5400

# The Node's start is held open for this long so the window between "the service
# listens" and "the installer returned" can be probed from a foreign container.
# Long enough for the probe's own round trip, short enough not to dominate a cell.
PRESTART_STALL_SECONDS = 45
#: The window is watched for as long as the install it observes may run.
#:
#: The Node step comes late in the install — after packages, the Panel, the
#: certificates and NGINX — so a fixed cap shorter than a slow install ends the
#: watch before the unit is ever started. Measured on ubuntu-26.04 on 2026-12-04:
#: the install spent 39 minutes on a degrading APT mirror, the Node started at
#: the end, and a 900-second cap reported "the Node never listened" about a node
#: that was listening by the time the run ended. The loop still ends as soon as
#: the install thread returns, so this is a hang guard, not a wait.
PRESTART_WINDOW_SECONDS = INSTALL_TIMEOUT_SECONDS
PRESTART_DROPIN = "/etc/systemd/system/gowave-node.service.d/50-prestart-stall.conf"


def prestart_dropin(seconds: int = PRESTART_STALL_SECONDS) -> str:
    """The drop-in that holds `systemctl start gowave-node` open after the unit is up."""
    return (
        "[Service]\n"
        "# Acceptance only: the start is held open so the Node API port can be probed\n"
        "# from a foreign container while the installer is still running.\n"
        f"ExecStartPost=/bin/sleep {int(seconds)}\n"
    )


def wait_for_listener(listening: Any, thread: Any, timeout_seconds: int) -> str:
    """How the window ended: `bound`, `install-returned`, or `expired`.

    The three are not the same finding. `install-returned` says the product
    finished its install without the Node ever listening, which is a defect;
    `expired` says the watch ended while the install was still running, so
    nothing about the Node was observed. Reporting the second as the first
    invents a defect the evidence does not name.
    """
    deadline = time.monotonic() + timeout_seconds
    while thread.is_alive():
        if listening():
            return "bound"
        if time.monotonic() >= deadline:
            return "expired"
        time.sleep(3)
    return "install-returned"


def window_verdict(foreign_refused: bool, loopback_open: bool, denied_in_tables: bool) -> List[str]:
    """What the pre-start window must have shown, as the reasons it did not."""
    problems: List[str] = []
    if not foreign_refused:
        problems.append(
            "a foreign container reached the Node API port while the installer was still running")
    if not loopback_open:
        problems.append(
            "the Node API port did not answer on loopback during the window, so the probe "
            "measured a stopped service rather than the policy")
    if not denied_in_tables:
        problems.append("the host's own tables carried no deny for the Node API port during the window")
    return problems

# The artifact cases drive the shipped shell helpers from this checkout instead
# of from the container, so the verdict is about the file the release ships.
REPO_ROOT = Path(__file__).resolve().parents[2]

# Mirrors get_required_packages in modules/os.sh. The harness keeps its own copy
# so a case can never be satisfied by asking the product what it installed; a
# nonroot test fails if the two lists drift apart.
# NGINX is not here on purpose: the installer pins the official build, which
# replaces the distribution's nginx-full/nginx-common, so listing either would
# demand the archive package back. NGX-PIN reads the installed package instead.
REQUIRED_PACKAGES: Sequence[str] = (
    "certbot",
    "python3",
    "python3-systemd",
    "sqlite3",
    "gnupg",
    "curl",
    "tar",
    "gzip",
    "openssl",
    "ufw",
    "fail2ban",
    "iproute2",
    "ca-certificates",
    "openssh-client",
)

UNITS: Sequence[str] = (
    "gowave.service",
    "gowave-node.service",
    "nginx.service",
    "fail2ban.service",
)

CREDENTIALS_FILE = "/root/gowave-credentials.txt"
SERVICE_CREDENTIALS_FILE = "/var/lib/gowave-auto-nginx/credentials.env"
UPDATE_UNIT = "/etc/systemd/system/gowave-update.service"
UPDATE_PATH_UNIT = "/etc/systemd/system/gowave-update.path"
UPDATE_RUNTIME_DIR = "/run/gowave"
UNPRIVILEGED_DROPIN = "/etc/systemd/system/gowave.service.d/90-unprivileged.conf"
LETSENCRYPT_ROOT = "/etc/letsencrypt/live"
LOOPBACK_PANEL = "http://127.0.0.1:3000"
PUBLIC_PANEL = f"https://{topology.PANEL_DOMAIN}"
PANEL_DOMAIN = topology.PANEL_DOMAIN
REALITY_DOMAIN = topology.REALITY_DOMAIN
PANEL_SURFACE_SCRIPT = "/repo/tools/podman_e2e/panel_surface.py"
SUBSCRIPTION_PROBE_SCRIPT = topology.SUBSCRIPTION_PROBE_SCRIPT
# The Panel's own gate, read from the four credentials it must refuse. The case
# is the same question on both contours — a Panel serves the Panel — so the
# Multi-Node suite registers this same id against its Panel product.
AUTH_NEGATIVE_CASE_ID = "AIO-AUTH-NEG"
# The controller's own Panel client, driven over the Panel's public name. The
# bound is deliberately a value neither the client nor the parser defaults to,
# so "the client used API_TIMEOUT" is a measurement rather than a coincidence.
PANEL_API_CLIENT_CASE_ID = "APIC-01"
PANEL_API_CLIENT_TIMEOUT_SECONDS = 7
# The two halves of the redaction contract. Both ask a question about the
# harness rather than about the product, so both are answerable wherever the
# product ran: the credentials file exists on every role the installer touched,
# and the diagnostic bundle reads whichever containers the run owns.
REDACTION_CASE_ID = "RED-01"
DIAGNOSTICS_CASE_ID = "RED-02"
# The bundle's own budget is 90 s; the case's deadline is what a wedged host
# costs on top of it, so a probe that hangs is reported inside the bundle rather
# than as a case that never finished.
DIAGNOSTICS_TIMEOUT_SECONDS = 300
# The third clause of the same contract: a source that prints request text or
# fails with its own text. The live collector reads a VPS through SSH, and no
# live host can be asked on demand for a command that answers with a marker, so
# the container proof substitutes the one input and runs the production function.
DIAGNOSTIC_FAILURE_CASE_ID = "RED-03"
# Deliberately not a registered secret: the bundle must not carry this text
# because the collector never copies it, not because a writer scrubbed it after
# the fact. A case that only measured the filter would stay green while the
# collector pasted raw output into a file the filter had not run on yet.
DIAGNOSTIC_MARKER = "GW-RED03-SYNTHETIC-REQUEST-MARKER"
# One command per failure shape the collector has to classify: a transport
# exception, an exit code outside the accepted set, and a zero exit whose stdout
# is marker text the allow-list must reject. The two remaining answers are the
# positive control — values the same allow-list describes — so "no marker" is
# not satisfied by collecting nothing.
DIAGNOSTIC_HOSTILE_ANSWERS = (
    ("systemctl is-active --quiet gowave", None, ""),
    ("sport = :443", 2, DIAGNOSTIC_MARKER),
    ('"$ID"', 0, DIAGNOSTIC_MARKER),
    ("uname -r", 0, "6.8.0-gowave"),
    ("dpkg-query -W -f='${Version}' nginx", 0, "1.24.0-2ubuntu7"),
)
# Keep the acceptance allowlist independent of the product's reader.
SERVICE_FIELDS = (
    "PANEL_URL", "MANAGEMENT_API_TOKEN", "MANAGEMENT_TOKEN_UUID", "MANAGEMENT_TOKEN_EXPIRES_AT",
    "SCOPED_API_TOKEN", "SCOPED_TOKEN_UUID", "SCOPED_TOKEN_EXPIRES_AT",
)
# The runtime archive mounts test helpers separately; Podman rewrites /repo/tools/.
NOTE_READER = f"""import sys
from pathlib import Path
sys.path.insert(0, str(Path('{PANEL_SURFACE_SCRIPT}').parent))
from panel_surface import read_credentials
username, password = read_credentials(Path('{CREDENTIALS_FILE}'))
"""

# What each YAML representation is expected to carry, per the shipped generators.
# GenerateMihomo skips only kcp, so Mihomo receives one proxy per inbound.
# GenerateClash skips vless, xhttp, kcp and hysteria outright, so Clash receives
# one proxy per trojan inbound — a strict subset of the Mihomo inventory, not a
# second copy of it. The count therefore follows the node inventory: one for an
# All-in-One install, one per node for a cluster.
CLASH_PROXY_TYPES: Sequence[str] = ("trojan",)

# Every served representation the Panel exposes, and the client family that
# consumes it. The order matches the documented representation inventory.
REPRESENTATIONS: Sequence[str] = ("base64", "xray-json", "mihomo", "clash", "singbox")
# The media type each representation is served with, as `panel_surface.media_type`
# reduces it. The base64 list is text because a client imports it as text, and
# both YAML dialects are `text/yaml` because that is the type the Panel's own
# generators name; a representation served as something else would be handed to
# the wrong importer.
REPRESENTATION_MEDIA_TYPES = {
    "base64": "text/plain",
    "xray-json": "application/json",
    "mihomo": "text/yaml",
    "clash": "text/yaml",
    "singbox": "application/json",
}
# Every representation is loaded by the real engine that consumes it: the
# share-link list and the Xray JSON by `xray run -test`, the Mihomo and Clash
# YAML by `mihomo -t`, and `/singbox` by `sing-box check` with the pinned 1.14.11.
ENGINE_LOADED: Sequence[str] = ("base64", "xray-json", "mihomo", "clash", "singbox")

# The product emits this uTLS fingerprint on REALITY and TLS transports, and the
# matrix pins the same value; a subscription that lost it is not importable.
EXPECTED_FINGERPRINT = "firefox"

UA_REFUSAL_STATUS = 403

# The pinned clients that have to traverse every inbound. The inbound set itself
# comes from the protocol/client matrix: four inbounds without the optional
# Vision domain, five with it, which is what makes the matrix 8 or 10 tuples
# rather than a fixed list.
TRAFFIC_ENGINES: Sequence[str] = ("mihomo", "xray")
# Two engines over the whole inbound set, run sequentially on one client
# container; lifecycle cases that exercise the matrix reuse the budget.
TRAFFIC_TIMEOUT_SECONDS = 900
# One matrix case starts one engine and sends one payload; it must not inherit
# the deadline of the whole matrix.
DATA_PLANE_TIMEOUT_SECONDS = 300

# The three binaries the live runner interrogates on the Panel, read here inside
# the target through one command each. Separate commands matter: a single probe
# that fell back from the core to the Node binary would report the Node's version
# twice and prove nothing about the core it supervises.
INSTALLED_VERSION_SCRIPT = r"""
python3 - <<'PY'
import json
import os
import subprocess

COMPONENTS = (
    ("panel", ("/opt/gowave/gowave-server",), (("--version",), ("version",))),
    ("node", ("/opt/gowave-node/gowave-node", "/usr/local/bin/gowave-node"),
     (("--version",), ("version",))),
    ("xray_server", ("/opt/gowave-node/rw-core",), (("version",),)),
)

report = {}
for component, binaries, attempts in COMPONENTS:
    binary = next((path for path in binaries if os.path.exists(path)), "")
    entry = {"binary": binary, "argv": "", "returncode": None, "stdout": "", "stderr": ""}
    for suffix in attempts:
        if not binary:
            break
        try:
            result = subprocess.run((binary, *suffix), capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as error:
            entry["stderr"] = str(error)
            break
        entry.update({
            "argv": " ".join((binary, *suffix)),
            "returncode": result.returncode,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
        })
        if result.returncode == 0 and (result.stdout.strip() or result.stderr.strip()):
            break
    report[component] = entry
print(json.dumps(report, sort_keys=True))
PY
"""

# A restart of the product's own units is bounded by the same kind of deadline as
# any other readiness wait; the interval is coarse because every poll is an exec.
RESTART_TIMEOUT_SECONDS = 900
RESTART_INTERVAL_SECONDS = 5

# A bound upstream listener is not a working tunnel: the Panel hands users to the
# node and the node applies them asynchronously, so the first transfer of a payload
# that was just issued can still be refused. Readiness is proven by one real
# payload through every served outbound of both engines, polled under this
# deadline: a case that then asserts the whole matrix has to wait for the whole
# matrix, or it reports propagation lag as a transport failure.
TUNNEL_READY_TIMEOUT_SECONDS = 300
TUNNEL_READY_INTERVAL_SECONDS = 5
# One warm-up attempt starts an engine per profile and sends one request through
# each; it must not inherit the deadline of the whole matrix.
TUNNEL_READY_ATTEMPT_TIMEOUT_SECONDS = 180
READINESS_OUTCOMES = frozenset({"in_progress", "ready", "not_ready", "incomplete"})
READINESS_REASONS = frozenset({
    "probing",
    "confirmed",
    "pending_tuples",
    "probe_timeout",
    "probe_exit_nonzero",
    "probe_malformed",
    "missing_expected_tuples",
    "readiness_window_overrun",
    "case_budget_exhausted",
    "run_budget_exhausted",
    "case_timeout",
    "engine_setup_failed",
})
# The positive matrix a revocation case runs before it revokes anything is a
# precondition, not a verdict: the Panel re-pushes the node's users while the case
# runs, and a transfer that loses that race comes back with no endpoint record at
# all — the probe exits without facts instead of reporting a refusal. Re-running
# it under this deadline leaves every assertion that follows untouched, and an
# exhausted deadline still fails the case on its own message.
REVOCATION_TRANSFER_TIMEOUT_SECONDS = 120
REVOCATION_TRANSFER_INTERVAL_SECONDS = 5

# The host resources a repeated install must neither duplicate nor rewrite. The
# Nginx section carries a digest per file, so a regenerated-but-different config
# is as visible as an added one.
INVENTORY_SCRIPT = (
    "echo '==units'\n"
    "systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null"
    " | awk '{print $1, $2}'"
    " | grep -E '^(gowave|gowave-node|nginx|fail2ban)\\.service ' | sort || true\n"
    "echo '==unit-files'\n"
    "find /etc/systemd/system -maxdepth 2 -type f"
    " \\( -name 'gowave*' -o -name 'nginx*' -o -name 'fail2ban*' \\) 2>/dev/null | sort || true\n"
    "echo '==nginx'\n"
    "(cd /etc/nginx 2>/dev/null && find nginx.conf conf.d sites-enabled stream-enabled"
    " modules-enabled -type f 2>/dev/null | sort | xargs -r sha256sum) || true\n"
    "echo '==credentials'\n"
    f"stat -c '%U %a' {CREDENTIALS_FILE} {SERVICE_CREDENTIALS_FILE} 2>/dev/null || echo missing\n"
    "echo '==credential-digests'\n"
    f"sha256sum {CREDENTIALS_FILE} {SERVICE_CREDENTIALS_FILE} 2>/dev/null || echo missing\n"
    "echo '==environment'\n"
    "(sha256sum /opt/gowave/.env 2>/dev/null || echo missing)\n"
)

# A unit that reports active is not a service that serves again; the returned
# dependency is followed to a deadline like every other readiness signal.
RECOVERY_TIMEOUT_SECONDS = 180
RECOVERY_INTERVAL_SECONDS = 5

# Preflight's port guard, exercised on the installed host. The port to hold is
# discovered instead of hardcoded: the topology's own configuration decides which
# declared ports are free, and a fixed choice would assert the container layout
# rather than the guard. 443 is the control: the product holds it, so it must not
# be reported as a conflict.
FOREIGN_LISTENER_SCRIPT = r"""
set -uo pipefail
source /repo/modules/preflight.sh
candidate=""
for port in "${PREFLIGHT_REQUIRED_PORTS[@]}"; do
    if ss -Hltn "sport = :$port" 2>/dev/null | grep -q .; then
        continue
    fi
    if python3 - "$port" <<'PY' 2>/dev/null
import socket, sys
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", int(sys.argv[1])))
sock.close()
PY
    then
        candidate="$port"
        break
    fi
done
if [[ -z "$candidate" ]]; then
    echo "error=no-free-declared-port"
    exit 2
fi
python3 - "$candidate" <<'PY' &
import socket, sys, time
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", int(sys.argv[1])))
sock.listen(4)
time.sleep(120)
PY
holder=$!
trap 'kill "$holder" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
    if ss -Hltn "sport = :$candidate" 2>/dev/null | grep -q .; then
        break
    fi
    sleep 0.1
done
if check_port_availability "$candidate" >/dev/null 2>&1; then
    echo "foreign=accepted"
else
    echo "foreign=refused"
fi
if check_port_availability 443 >/dev/null 2>&1; then
    echo "managed=accepted"
else
    echo "managed=refused"
fi
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
for _ in $(seq 1 50); do
    if ! ss -Hltn "sport = :$candidate" 2>/dev/null | grep -q .; then
        break
    fi
    sleep 0.1
done
if check_port_availability "$candidate" >/dev/null 2>&1; then
    echo "released=accepted"
else
    echo "released=refused"
fi
printf 'port=%s\n' "$candidate"
"""

# The ACME allowlist, asked directly instead of by running an install: the four
# answers together are the contract, and one of them alone would pass while the
# fixture became an arbitrary-URL option. The CA file is a real regular file with
# a digest that cannot match, so the refusal comes from the pin and not from a
# missing path.
ACME_FAIL_CLOSED_SCRIPT = r"""
set -uo pipefail
source /repo/modules/nginx.sh
endpoint="$GOWAVE_ACME_TEST_ENDPOINT"
ca_file=/etc/hostname
digest=$(printf '%064d' 0)
if GOWAVE_ACME_TEST_MODE=0 GOWAVE_ACME_SERVER="$endpoint" \
    validate_acme_server "$endpoint" >/dev/null 2>&1; then
    echo "fixture_without_optin=accepted"
else
    echo "fixture_without_optin=refused"
fi
if GOWAVE_ACME_TEST_MODE=1 \
    validate_acme_server https://acme.example.invalid/directory >/dev/null 2>&1; then
    echo "arbitrary_in_test_mode=accepted"
else
    echo "arbitrary_in_test_mode=refused"
fi
if GOWAVE_ACME_TEST_MODE=1 GOWAVE_ACME_TEST_CA_FILE="$ca_file" \
    GOWAVE_ACME_TEST_CA_SHA256="$digest" \
    validate_acme_server "$endpoint" >/dev/null 2>&1; then
    echo "unpinned_ca=accepted"
else
    echo "unpinned_ca=refused"
fi
if GOWAVE_ACME_TEST_MODE=0 \
    validate_acme_server https://acme-v02.api.letsencrypt.org/directory >/dev/null 2>&1; then
    echo "letsencrypt_production=accepted"
else
    echo "letsencrypt_production=refused"
fi
"""

# The installer pin, asked directly instead of by running an install: the commit
# has to be one 40-hex SHA, the digest one 64-hex SHA-256, the URL the pin derives
# must name that commit rather than a branch, and the bytes on disk must match the
# digest before they are executed. The last probe calls the real install path with
# a scratch SCRIPT_DIR, because this workstation bind-mounts /repo into the
# container and the bundled installer there would otherwise answer for the pinned
# branch the live runner takes.
INSTALLER_PIN_SCRIPT = r"""
source /repo/modules/node.sh
# node.sh enables errexit; every probe below is a negative that has to be allowed
# to fail, so each one is guarded instead of aborting the script.
set +e
pin_commit=0123456789abcdef0123456789abcdef01234567
zero_digest=$(printf '%064d' 1)
if GOWAVE_NODE_INSTALLER_COMMIT=main GOWAVE_NODE_INSTALLER_SHA256="$zero_digest" \
    validate_node_installer_pin >/dev/null 2>&1; then
    echo "floating_commit=accepted"
else
    echo "floating_commit=refused"
fi
if GOWAVE_NODE_INSTALLER_COMMIT="$pin_commit" GOWAVE_NODE_INSTALLER_SHA256= \
    validate_node_installer_pin >/dev/null 2>&1; then
    echo "missing_digest=accepted"
else
    echo "missing_digest=refused"
fi
if GOWAVE_NODE_INSTALLER_COMMIT="$pin_commit" \
    GOWAVE_NODE_INSTALLER_SHA256="$pin_commit" \
    validate_node_installer_pin >/dev/null 2>&1; then
    echo "short_digest=accepted"
else
    echo "short_digest=refused"
fi
if GOWAVE_NODE_INSTALLER_COMMIT="$pin_commit" \
    GOWAVE_NODE_INSTALLER_SHA256="$zero_digest" \
    validate_node_installer_pin >/dev/null 2>&1; then
    echo "pinned_pair=accepted"
else
    echo "pinned_pair=refused"
fi
url=$(GOWAVE_NODE_INSTALLER_COMMIT="$pin_commit" pinned_node_installer_url)
if [[ "$url" == *"/$pin_commit/install.sh" ]]; then
    echo "url_names_commit=yes"
else
    echo "url_names_commit=no"
fi
installer=$(mktemp)
printf 'probe installer bytes\n' > "$installer"
matching_sha=$(sha256sum "$installer" | awk '{print $1}')
if GOWAVE_NODE_INSTALLER_SHA256="$matching_sha" \
    verify_node_installer_digest "$installer" >/dev/null 2>&1; then
    echo "matching_bytes=accepted"
else
    echo "matching_bytes=refused"
fi
if GOWAVE_NODE_INSTALLER_SHA256="$zero_digest" \
    verify_node_installer_digest "$installer" >/dev/null 2>&1; then
    echo "mismatched_bytes=accepted"
else
    echo "mismatched_bytes=refused"
fi
rm -f "$installer"
scratch=$(mktemp -d)
if [[ -f "$scratch/sources/gowave-node/install.sh" ]]; then
    echo "scratch_carries_bundle=yes"
else
    echo "scratch_carries_bundle=no"
fi
node_bin=/opt/gowave-node/gowave-node
[[ -x "$node_bin" ]] || node_bin=/usr/local/bin/gowave-node
if [[ -x "$node_bin" ]]; then
    echo "node_binary_present=yes"
else
    echo "node_binary_present=no"
fi
unit=$(systemctl show -p FragmentPath --value gowave-node.service 2>/dev/null)
[[ -n "$unit" && -f "$unit" ]] || unit=/etc/systemd/system/gowave-node.service
node_before=$(sha256sum "$node_bin" 2>/dev/null | awk '{print $1}')
unit_before=$(sha256sum "$unit" 2>/dev/null | awk '{print $1}')
saved_script_dir="$SCRIPT_DIR"
SCRIPT_DIR="$scratch"
refusal=$(GOWAVE_NODE_REQUIRE_PINNED_INSTALLER=1 \
    GOWAVE_NODE_INSTALLER_COMMIT=main GOWAVE_NODE_INSTALLER_SHA256="$zero_digest" \
    install_local_node not-a-credential 3002 2>&1 >/dev/null)
rc=$?
SCRIPT_DIR="$saved_script_dir"
node_after=$(sha256sum "$node_bin" 2>/dev/null | awk '{print $1}')
unit_after=$(sha256sum "$unit" 2>/dev/null | awk '{print $1}')
rm -rf "$scratch"
if (( rc != 0 )); then
    echo "install_refused=yes"
else
    echo "install_refused=no"
fi
if [[ "$refusal" == *"40-character hex commit SHA"* ]]; then
    echo "refusal_names_pin=yes"
else
    echo "refusal_names_pin=no"
fi
printf 'refusal_text=%s\n' \
    "$(printf '%s' "$refusal" | tr -s '[:space:]' '-' | cut -c1-160)"
if [[ "$node_before" == "$node_after" && "$unit_before" == "$unit_after" ]]; then
    echo "installer_untouched=yes"
else
    echo "installer_untouched=no"
fi
"""

NGX_CONFIG_CASE_ID = "NGX-05"
# A snippet the generated tree can never contain: NGINX reads /etc/nginx/conf.d
# on both roles, so an unknown directive there makes `nginx -t` fail while the
# configuration that is already loaded keeps serving.
NGX_CONFIG_SNIPPET = "/etc/nginx/conf.d/zz-gowave-e2e-broken.conf"
NGX_CONFIG_DIRECTIVE = "gowave_e2e_broken_probe"
# The managed Certbot deploy hook is the only unattended path that reloads
# NGINX, and its `nginx -t` gate is the same one the operator's strict reload
# uses before it touches the running panel.
NGX_CONFIG_HOOK = "/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh"
# One phase pays for a full `nginx -T` dump and, on restore, for the panel to
# replace its nodes; the ceiling is a hang guard, not an expectation.
NGX_CONFIG_PROBE_TIMEOUT_SECONDS = 180
NGX_CONFIG_RELOAD_WAIT_SECONDS = 30
# The AIO suite runs the contract on one host; a cluster runs it on both roles.
NGX_CONFIG_TIMEOUT_SECONDS = 300

NGX_CONFIG_SCRIPT = r"""python3 - MODE_PLACEHOLDER PRIMARY_DOMAIN_PLACEHOLDER <<'PY'
import hashlib
import json
import os
import subprocess
import sys
import time

MODE = sys.argv[1]
PRIMARY_DOMAIN = sys.argv[2]
SNIPPET = "SNIPPET_PLACEHOLDER"
DIRECTIVE = "DIRECTIVE_PLACEHOLDER"
HOOK = "HOOK_PLACEHOLDER"
CONFIG_DIRS = ("/etc/nginx/conf.d", "/etc/nginx/stream-enabled", "/etc/nginx/sites-enabled")
RELOAD_WAIT_SECONDS = RELOAD_WAIT_PLACEHOLDER


def run(argv, timeout=90):
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        return {
            "returncode": 127,
            "stdout": "",
            "stderr": "%s: %s" % (type(error).__name__, error),
        }
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
    }


def tail(result, limit=1500):
    text = (result["stderr"] or result["stdout"] or "").strip()
    return text[-limit:]


def configuration_test():
    result = run(("nginx", "-t"))
    return {"returncode": result["returncode"], "tail": tail(result)}


def configuration_dump():
    result = run(("nginx", "-T"))
    text = result["stdout"] or ""
    return {
        "returncode": result["returncode"],
        "bytes": len(text.encode("utf-8")),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "server_name_lines": len([
            line for line in text.splitlines() if line.strip().startswith("server_name")
        ]),
        "ssl_preread": "ssl_preread on;" in text,
        "primary_server_name": PRIMARY_DOMAIN in text,
        "tail": tail(result, 600),
    }


def child_pids(pid):
    # Direct children of the panel, read from procfs so no tool can be missing.
    try:
        with open("/proc/%s/task/%s/children" % (pid, pid), encoding="utf-8") as handle:
            return sorted(entry for entry in handle.read().split() if entry.isdigit())
    except OSError:
        return []


def service():
    active = run(("systemctl", "is-active", "nginx"))
    show = run(("systemctl", "show", "-p", "MainPID", "--value", "nginx"))
    main = (show["stdout"] or "").strip()
    pids = []
    if main.isdigit() and int(main) > 0:
        pids = child_pids(main)
        if not pids:
            children = run(("pgrep", "-P", main))
            pids = sorted(pid for pid in (children["stdout"] or "").split() if pid.isdigit())
    return {
        "active": (active["stdout"] or "").strip(),
        "main_pid": main,
        "worker_pids": pids,
        "listeners_443": len([
            line for line in (run(("ss", "-H", "-ltn", "sport = :443"))["stdout"] or "").splitlines()
            if line.strip()
        ]),
    }


def config_files():
    paths = []
    for directory in CONFIG_DIRS:
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        paths.extend(os.path.join(directory, name) for name in names if name.endswith(".conf"))
    return paths


def mutate():
    if MODE == "break":
        with open(SNIPPET, "w", encoding="utf-8") as handle:
            handle.write("%s on;\n" % DIRECTIVE)
            handle.flush()
            os.fsync(handle.fileno())
    elif MODE == "restore":
        try:
            os.unlink(SNIPPET)
        except FileNotFoundError:
            pass


def drive_hook():
    # Run the product's own reload guard and report what it did.
    present = os.path.isfile(HOOK)
    facts = {
        "present": present,
        "executable": os.access(HOOK, os.X_OK),
        "executed": MODE != "before",
        "returncode": None,
        "stdout": "",
        "stderr": "",
    }
    # The baseline phase only reports the guard: driving it there would reload the
    # panel with the untouched tree, and every node the reload creates would
    # then look like a node the break phase gained.
    if not present or MODE == "before":
        return facts
    result = run((HOOK,), timeout=120)
    facts.update({
        "returncode": result["returncode"],
        "stdout": (result["stdout"] or "").strip()[-600:],
        "stderr": (result["stderr"] or "").strip()[-600:],
    })
    return facts


def wait_for_new_workers(before_pids):
    # Poll until the panel replaced a node, or the deadline expires.
    started = time.monotonic()
    deadline = started + RELOAD_WAIT_SECONDS
    state = service()
    while set(state["worker_pids"]) <= set(before_pids) and time.monotonic() < deadline:
        time.sleep(0.5)
        state = service()
    return state, round(time.monotonic() - started, 2)


snippet_before = os.path.isfile(SNIPPET)
mutate()
before_hook = service()
hook = drive_hook()
if MODE == "break":
    # A guard that refused to reload leaves the running panel untouched; give a
    # wrong implementation a moment to show its new nodes before reading them.
    time.sleep(2.0)
    after_hook = service()
    waited = 2.0
elif MODE == "restore":
    after_hook, waited = wait_for_new_workers(before_hook["worker_pids"])
else:
    after_hook = service()
    waited = 0.0

print(json.dumps({
    "mode": MODE,
    "primary_domain": PRIMARY_DOMAIN,
    "directive": DIRECTIVE,
    "snippet": {
        "path": SNIPPET,
        "present_before": snippet_before,
        "present": os.path.isfile(SNIPPET),
    },
    "config_files": config_files(),
    "test": configuration_test(),
    "dump": configuration_dump(),
    "hook": hook,
    "before_hook": before_hook,
    "after_hook": after_hook,
    "reload_waited_seconds": waited,
}, sort_keys=True))
PY
"""


def ngx_config_script(mode: str, primary_domain: str) -> str:
    """The NGINX configuration probe for one phase of the case on one role."""
    return (
        NGX_CONFIG_SCRIPT
        .replace("MODE_PLACEHOLDER", shlex.quote(mode))
        .replace("PRIMARY_DOMAIN_PLACEHOLDER", shlex.quote(primary_domain))
        .replace("SNIPPET_PLACEHOLDER", NGX_CONFIG_SNIPPET)
        .replace("DIRECTIVE_PLACEHOLDER", NGX_CONFIG_DIRECTIVE)
        .replace("HOOK_PLACEHOLDER", NGX_CONFIG_HOOK)
        .replace("RELOAD_WAIT_PLACEHOLDER", str(int(NGX_CONFIG_RELOAD_WAIT_SECONDS)))
    )


ACME_CASE_ID = "ACME-01"
# The directory the product hands Certbot on every role it provisions; the port
# 80 vhost serves exactly this path, so a token written here is what an HTTP-01
# validator has to fetch over the network.
ACME_WEBROOT = "/var/www/gowave-acme"
ACME_RENEWAL_DIR = "/etc/letsencrypt/renewal"
ACME_ARCHIVE_DIR = "/etc/letsencrypt/archive"
ACME_LINEAGE_DIR = "/etc/letsencrypt/live"
# Certbot appends every invocation to one log per directory, so each renewal gets
# a directory of its own beneath this one: the challenge type it chose and the
# certificate it received are then that invocation's own words instead of a line
# the install or an earlier phase left behind.
ACME_RENEWAL_LOG_DIR = "/tmp/gowave-e2e-acme-logs"
# ``certbot renew`` reports through ``_renew_describe_results``, whose only
# success line is this summary. "Successfully received certificate." is printed
# by ``_report_new_cert``, which the certonly and run verbs use, so it can never
# appear in a renew transcript: looking for it made a successful renewal read as
# "no certificate received".
CERTBOT_RENEWAL_SUCCEEDED = "Congratulations, all renewals succeeded"
# One phase costs a full Certbot renewal against the local directory plus the
# panel replacing its nodes; the ceilings are hang guards, not expectations.
ACME_PROBE_TIMEOUT_SECONDS = 180
ACME_RENEWAL_TIMEOUT_SECONDS = 300
ACME_RENEWAL_WAIT_SECONDS = 30
ACME_ROUTE_TIMEOUT_SECONDS = 30
ACME_TIMEOUT_SECONDS = 600
# A lineage older than this predates the run that claims to have obtained it,
# which is what a pre-seeded certificate looks like from the outside. The window
# is wide because a slow install still has to fit inside it.
ACME_ISSUANCE_WINDOW_SECONDS = 7200

ACME_OUTAGE_CASE_ID = "ACME-02"
# Four Certbot runs plus three reloads and the client calls around them; the
# unreachable-directory attempt alone spends its own retry budget before it fails.
ACME_OUTAGE_TIMEOUT_SECONDS = 1200
# A failed attempt is waited for with no reload budget: the renewal must leave the
# running panel alone, so waiting for new nodes would only slow the failure down.
ACME_OUTAGE_RELOAD_WAIT_SECONDS = 0
# The line that puts the pinned directory behind a loopback address on the target,
# and the marker that removes it again without touching the host's own entries.
ACME_BLACKHOLE_MARKER = "gowave-e2e-acme-blackhole"
# The file the target's own resolver reads for the pinned directory's name.
ACME_HOSTS_FILE = "/etc/hosts"

ACME_RENEWAL_SCRIPT = r"""python3 - MODE_PLACEHOLDER DOMAIN_PLACEHOLDER CA_PLACEHOLDER <<'PY'
import calendar
import json
import os
import subprocess
import sys
import time

MODE = sys.argv[1]
DOMAIN = sys.argv[2]
CA_FILE = sys.argv[3]
WEBROOT = "WEBROOT_PLACEHOLDER"
LOG_ROOT = "LOG_DIR_PLACEHOLDER"
# Certbot appends to one log per directory, so each invocation gets its own: the
# challenge type and the certificate it received are then this run's own words
# instead of a line an earlier phase left behind.
LOG_DIR = os.path.join(LOG_ROOT, "%s-%d" % (MODE, time.time_ns()))
RENEWAL_DIR = "RENEWAL_DIR_PLACEHOLDER"
ARCHIVE_DIR = "ARCHIVE_DIR_PLACEHOLDER"
LINEAGE_DIR = "LINEAGE_DIR_PLACEHOLDER"
RELOAD_WAIT_SECONDS = RELOAD_WAIT_PLACEHOLDER
RENEWAL_TIMEOUT_SECONDS = RENEWAL_TIMEOUT_PLACEHOLDER
# How many times a renewal that produced a certificate without performing a
# challenge is asked again. Each attempt reuses the fixture's own randomness, so
# the chance of exhausting them is the fixture's reuse rate cubed: one in a
# million at Pebble's floor of one in a hundred.
RENEWAL_ATTEMPTS = 6


def run(argv, timeout=90, env=None):
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, env=env,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return {
            "returncode": 127,
            "stdout": "",
            "stderr": "%s: %s" % (type(error).__name__, error),
        }
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
    }


def tail(result, limit=1500):
    text = (result["stderr"] or result["stdout"] or "").strip()
    return text[-limit:]


def stamp(value):
    # OpenSSL and the TLS client print the same UTC second; an epoch is what lets
    # a certificate file on the host be compared with a certificate a client
    # received over the wire as the one certificate they are.
    try:
        return calendar.timegm(time.strptime(value, "%b %d %H:%M:%S %Y %Z"))
    except (TypeError, ValueError):
        return None


def certificate(path):
    if not os.path.isfile(path):
        return {"path": path, "present": False}
    result = run((
        "openssl", "x509", "-in", path, "-noout", "-serial", "-subject",
        "-issuer", "-dates", "-ext", "subjectAltName",
    ))
    facts = {"path": path, "present": True, "returncode": result["returncode"]}
    if result["returncode"] != 0:
        facts["error"] = tail(result)
        return facts
    san = []
    collecting = False
    for raw in (result["stdout"] or "").splitlines():
        stripped = raw.strip()
        if stripped.startswith("X509v3 Subject Alternative Name"):
            collecting = True
            continue
        if collecting:
            if not stripped:
                collecting = False
                continue
            for token in stripped.split(","):
                token = token.strip()
                if token.startswith("DNS:"):
                    san.append(token[len("DNS:"):])
                elif token.startswith("IP Address:"):
                    san.append(token[len("IP Address:"):].strip())
            continue
        key, separator, value = stripped.partition("=")
        if not separator:
            continue
        key = key.replace(" ", "").lower()
        value = value.strip()
        if key == "serial":
            facts["serial"] = value
        elif key == "subject":
            facts["subject"] = value
        elif key == "issuer":
            facts["issuer"] = value
        elif key == "notbefore":
            facts["not_before"] = value
            facts["not_before_epoch"] = stamp(value)
        elif key == "notafter":
            facts["not_after"] = value
            facts["not_after_epoch"] = stamp(value)
    if san:
        facts["san"] = san
    return facts


def certbot_list(value):
    # Certbot keeps the webroot as a list and serialises it comma-separated, so a
    # lineage with one webroot reads '/var/www/gowave-acme,' — the same path the
    # install passed with -w, plus the separator configobj appends.
    return [item.strip() for item in value.split(",") if item.strip()]


def lineage():
    path = os.path.join(RENEWAL_DIR, DOMAIN + ".conf")
    facts = {"path": path, "present": os.path.isfile(path), "values": {}}
    if not facts["present"]:
        return facts
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as error:
        facts["error"] = "%s: %s" % (type(error).__name__, error)
        return facts
    for line in lines:
        key, separator, value = line.partition("=")
        if not separator:
            continue
        key = key.strip()
        facts["values"][key] = value.strip()
        if key == "webroot_path":
            facts["values"]["webroot_paths"] = certbot_list(value)
    return facts


def sequence(name):
    digits = "".join(character for character in name if character.isdigit())
    return int(digits or 0)


def archive():
    directory = os.path.join(ARCHIVE_DIR, DOMAIN)
    try:
        names = sorted(
            (name for name in os.listdir(directory)
             if name.startswith("cert") and name.endswith(".pem")),
            key=sequence,
        )
    except OSError:
        return []
    return [certificate(os.path.join(directory, name)) for name in names]


def live():
    return certificate(os.path.join(LINEAGE_DIR, DOMAIN, "fullchain.pem"))


def child_pids(pid):
    try:
        with open("/proc/%s/task/%s/children" % (pid, pid), encoding="utf-8") as handle:
            return sorted(entry for entry in handle.read().split() if entry.isdigit())
    except OSError:
        return []


def service():
    active = run(("systemctl", "is-active", "nginx"))
    show = run(("systemctl", "show", "-p", "MainPID", "--value", "nginx"))
    main = (show["stdout"] or "").strip()
    pids = []
    if main.isdigit() and int(main) > 0:
        pids = child_pids(main)
        if not pids:
            children = run(("pgrep", "-P", main))
            pids = sorted(pid for pid in (children["stdout"] or "").split() if pid.isdigit())
    return {
        "active": (active["stdout"] or "").strip(),
        "main_pid": main,
        "worker_pids": pids,
        "listeners_443": len([
            line for line in (run(("ss", "-H", "-ltn", "sport = :443"))["stdout"] or "").splitlines()
            if line.strip()
        ]),
    }


def configuration_test():
    result = run(("nginx", "-t"))
    return {"returncode": result["returncode"], "tail": tail(result, 600)}


def wait_for_new_workers(before_pids):
    # Poll until the panel replaced a node, or the deadline expires.
    started = time.monotonic()
    deadline = started + RELOAD_WAIT_SECONDS
    state = service()
    while set(state["worker_pids"]) <= set(before_pids) and time.monotonic() < deadline:
        time.sleep(0.5)
        state = service()
    return state, round(time.monotonic() - started, 2)


def renewal_log(directory):
    try:
        with open(os.path.join(directory, "letsencrypt.log"), encoding="utf-8",
                  errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def challenged(result, log_text):
    # A CA may answer a new order with an authorization it already holds, and then
    # Certbot finalizes the order without performing any challenge: the renewal
    # succeeds and the route this phase exists to exercise was never used. Pebble
    # cannot be told not to: PEBBLE_AUTHZREUSE=0 still reuses one order in a
    # hundred, because it compares rand.Intn(100) > percent. The fixture is the
    # unreliable part here — the product is asked the same question either way — so
    # an attempt that came back with a certificate but no challenge is retried,
    # while an attempt that failed is not (a refusal must stay a refusal).
    transcript = "\n".join([result["stdout"] or "", result["stderr"] or "", log_text])
    return ("http-01 challenge for %s" % DOMAIN) in transcript


report = {
    "mode": MODE,
    "domain": DOMAIN,
    "webroot": WEBROOT,
    "challenge_dir": os.path.join(WEBROOT, ".well-known", "acme-challenge"),
    "lineage": lineage(),
    "live": live(),
    "archive": archive(),
    "service": service(),
    "test": configuration_test(),
}
if MODE == "renew":
    environment = dict(os.environ)
    if CA_FILE:
        # The same scoped anchor run_certbot uses in test mode: the fixture CA
        # signs the ACME endpoint and nothing installs it system-wide, so the
        # renewal has to be handed the anchor the install was handed.
        environment["REQUESTS_CA_BUNDLE"] = CA_FILE
        environment["SSL_CERT_FILE"] = CA_FILE
    # The deadline covers every attempt, so a retry can never turn one hang guard
    # into three: each attempt gets what is left of the phase.
    deadline = time.monotonic() + RENEWAL_TIMEOUT_SECONDS
    started = time.monotonic()
    attempts = []
    renewal, log_text = None, ""
    attempt_before = report["live"]
    attempt_archive_before = report["archive"]
    for attempt in range(1, RENEWAL_ATTEMPTS + 1):
        attempt_dir = "%s-%d" % (LOG_DIR, attempt)
        # The reading this attempt starts from. A retried attempt follows a
        # success that installed a leaf of its own, so only the reading taken
        # here can attribute what happens next to the attempt that is reported.
        attempt_before = live()
        attempt_archive_before = archive()
        renewal = run(
            ("certbot", "renew", "--cert-name", DOMAIN, "--force-renewal",
             "--non-interactive", "--no-random-sleep-on-renew", "--logs-dir", attempt_dir),
            timeout=max(1, int(deadline - time.monotonic())), env=environment,
        )
        log_text = renewal_log(attempt_dir)
        performed = challenged(renewal, log_text)
        attempts.append({
            "attempt": attempt,
            "returncode": renewal["returncode"],
            "challenged": performed,
            "serial_before": attempt_before.get("serial"),
        })
        # A failed attempt is the answer when an outage is installed, so only the
        # silent one — success with no challenge — is worth asking again.
        if renewal["returncode"] != 0 or performed:
            break
    elapsed = round(time.monotonic() - started, 2)
    after_hook, waited = wait_for_new_workers(report["service"]["worker_pids"])
    report.update({
        "renewal": {
            "returncode": renewal["returncode"],
            "stdout": (renewal["stdout"] or "").strip()[-3000:],
            "stderr": (renewal["stderr"] or "").strip()[-3000:],
            "tail": tail(renewal, 3000),
            "duration_seconds": elapsed,
            "attempts": attempts,
        },
        "certbot_log": log_text,
        # What the reported attempt started from, which is the only reading a
        # "the failure changed nothing" claim may compare against.
        "live_before_renewal": attempt_before,
        "archive_before_renewal": attempt_archive_before,
        "live_after": live(),
        "archive_after": archive(),
        "service_after": after_hook,
        "test_after": configuration_test(),
        "reload_waited_seconds": waited,
    })
print(json.dumps(report, sort_keys=True))
PY
"""


def acme_renewal_script(
    mode: str, domain: str, ca_file: str, reload_wait: int = ACME_RENEWAL_WAIT_SECONDS,
) -> str:
    """The ACME probe for one phase: read the lineage, or renew and read it again."""
    return (
        ACME_RENEWAL_SCRIPT
        .replace("MODE_PLACEHOLDER", shlex.quote(mode))
        .replace("DOMAIN_PLACEHOLDER", shlex.quote(domain))
        .replace("CA_PLACEHOLDER", shlex.quote(ca_file))
        .replace("WEBROOT_PLACEHOLDER", ACME_WEBROOT)
        .replace("LOG_DIR_PLACEHOLDER", ACME_RENEWAL_LOG_DIR)
        .replace("RENEWAL_DIR_PLACEHOLDER", ACME_RENEWAL_DIR)
        .replace("ARCHIVE_DIR_PLACEHOLDER", ACME_ARCHIVE_DIR)
        .replace("LINEAGE_DIR_PLACEHOLDER", ACME_LINEAGE_DIR)
        .replace("RELOAD_WAIT_PLACEHOLDER", str(int(reload_wait)))
        .replace("RENEWAL_TIMEOUT_PLACEHOLDER", str(int(ACME_RENEWAL_TIMEOUT_SECONDS)))
    )


# The /etc/hosts rewrite the ACME fixture uses: the probe keeps the directory
# unreachable. A container's /etc/hosts is a bind mount, so the file is rewritten
# in place — renaming a file over it would leave the mount pointing at a deleted
# inode and the next process would read the host's view instead of this one's.
# This one stays python because it runs after the install, when the product has
# already supplied python3; the pinned-core block runs before it and speaks shell
# for the same reason it exists.
HOSTS_REWRITE_HELPERS = '''def hosts_lines():
    try:
        with open(HOSTS, encoding="utf-8") as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def write_hosts(lines):
    with open(HOSTS, "w", encoding="utf-8") as handle:
        handle.write("\\n".join(lines) + "\\n")
        handle.flush()
        os.fsync(handle.fileno())


def set_host_entry(host, address, marker):
    """Install one entry, or drop this marker's own line when address is empty."""
    lines = [line for line in hosts_lines() if marker not in line]
    if address:
        lines.append("%s %s  # %s" % (address, host, marker))
    write_hosts(lines)
'''


ACME_OUTAGE_SCRIPT = r"""python3 - MODE_PLACEHOLDER WEBROOT_PLACEHOLDER PRIOR_OCTAL_PLACEHOLDER HOST_PLACEHOLDER MARKER_PLACEHOLDER HOSTS_PLACEHOLDER <<'PY'
import json
import os
import subprocess
import sys

MODE, WEBROOT, PRIOR_MODE, HOST, MARKER, HOSTS = sys.argv[1:7]


def run(argv, timeout=60):
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        return {"returncode": 127, "stdout": "", "stderr": "%s: %s" % (type(error).__name__, error)}
    return {
        "returncode": completed.returncode,
        "stdout": completed.stdout or "",
        "stderr": completed.stderr or "",
    }


def webroot_mode():
    try:
        return oct(os.stat(WEBROOT).st_mode & 0o777)[2:].rjust(4, "0")
    except OSError:
        return ""


def resolution():
    return (run(("getent", "hosts", HOST))["stdout"] or "").strip()


HOSTS_HELPERS_PLACEHOLDER


def blackhole():
    set_host_entry(HOST, "127.0.0.1", MARKER)
    return resolution()


def unblackhole():
    set_host_entry(HOST, "", MARKER)
    return resolution()


report = {
    "mode": MODE,
    "webroot": WEBROOT,
    "webroot_mode": webroot_mode(),
    "resolution": resolution(),
}
if MODE == "challenge-block":
    os.chmod(WEBROOT, 0o700)
    report["webroot_mode_after"] = webroot_mode()
elif MODE == "challenge-restore":
    os.chmod(WEBROOT, int(PRIOR_MODE, 8))
    report["webroot_mode_after"] = webroot_mode()
elif MODE == "directory-block":
    report["resolution_after"] = blackhole()
elif MODE == "directory-restore":
    report["resolution_after"] = unblackhole()
print(json.dumps(report, sort_keys=True))
PY
"""


def acme_outage_script(
    mode: str, webroot_mode: str = "", hosts_file: str = ACME_HOSTS_FILE,
) -> str:
    """Install or remove one outage: the webroot the validator reads, or the directory.

    The placeholder names must not contain one another: substitutions run in the
    order written, so a prior-mode token ending in ``MODE_PLACEHOLDER`` had its
    tail rewritten into the mode name and the restore path then parsed that marker
    as an octal mode.
    """
    return (
        ACME_OUTAGE_SCRIPT
        .replace("MODE_PLACEHOLDER", shlex.quote(mode))
        .replace("WEBROOT_PLACEHOLDER", ACME_WEBROOT)
        .replace("PRIOR_OCTAL_PLACEHOLDER", shlex.quote(webroot_mode))
        .replace("HOST_PLACEHOLDER", acme_fixture.FIXTURE_HOST)
        .replace("MARKER_PLACEHOLDER", ACME_BLACKHOLE_MARKER)
        .replace("HOSTS_PLACEHOLDER", shlex.quote(hosts_file))
        .replace("HOSTS_HELPERS_PLACEHOLDER", HOSTS_REWRITE_HELPERS)
    )


# The name and the address the pinned-core proofs block. ``api.github.com`` is the
# release API the upstream installer spends to buy a core that the pin supplies;
# The line the step prints when it placed the core, matched against the install's
# own output so the run quotes what the step verified instead of inferring it.
PINNED_CORE_STEP_PATTERN = re.compile(
    r"Installed pinned Xray core (?P<version>\S+) from (?P<url>\S+)"
    r" \(SHA-256 (?P<digest>[0-9a-f]{64})\)"
)

# The hosts block constants and functions are now in hosts_block.py; import them
# from there so both AIO and Multi-Node use the same implementation.
from .hosts_block import (
    PINNED_CORE_BLOCKED_HOST,
    PINNED_CORE_BLOCK_ADDRESS,
    PINNED_CORE_BLOCK_MARKER,
    hosts_block_script,
    hosts_block_facts,
    hostile_value_facts,
    require_host_blocked,
)


TLS_CASE_ID = "TLS-01"
# One role costs four independent handshakes from the client plus one host-side
# configuration read; the ceiling is a hang guard, not an expectation.
TLS_PROBE_TIMEOUT_SECONDS = 60
TLS_TIMEOUT_SECONDS = 300
# Six short legs over the local listener plus one key generation; the ceiling
# guards a stalled openssl, not the expected cost.
TLS_CA_TIMEOUT_SECONDS = 300
# The versions the product documents for its HTTPS vhosts. A role that inherits
# a platform default instead would accept whatever the distribution shipped,
# which is exactly the difference an independent client cannot see on its own.
TLS_POLICY_PROTOCOLS = ("TLSv1.2", "TLSv1.3")
# A certificate with less headroom than this has no time left for the renewal
# that is supposed to replace it.
TLS_MINIMUM_REMAINING_SECONDS = 86400

TLS_CA_CASE_ID = "AIO-02"
TLS_CA_PROBE_DIR = "/run/gowave-e2e-tls-ca"
TLS_CA_PROBE_SCRIPT = TLS_CA_PROBE_DIR + "/verify_public_tls_sni.sh"
TLS_CA_PROBE_BODY = TLS_CA_PROBE_DIR + "/probe-body.sh"
TLS_CA_FOREIGN_ROOT = TLS_CA_PROBE_DIR + "/foreign-root.pem"
TLS_CA_FOREIGN_KEY = TLS_CA_PROBE_DIR + "/foreign-root.key"
TLS_CA_SYMLINK = TLS_CA_PROBE_DIR + "/linked-root.pem"
TLS_CA_ATTEMPTS = 3
# The probe's own words for a bundle it will not read, so a failure leg can say
# why it failed instead of only that it did.
TLS_CA_REFUSAL = "GOWAVE_TLS_CA_FILE must be a readable regular file, not a symlink"
# OpenSSL's ways of saying "this chain does not end in a root you gave me".
TLS_CA_FAILURE_MARKERS = (
    "unable to get local issuer certificate",
    "self-signed certificate",
    "certificate verify failed",
)
# The probe is lifted out of the installer the install actually ran, so the case
# judges the shipped function rather than a copy of its logic. `/repo` is the
# same tree, mounted read-only; the slice stops where the entrypoint's next
# function starts, and the last two greps report that it did.
TLS_CA_PROBE_SETUP = r"""set -Eeuo pipefail
mkdir -p -m 0700 PROBE_DIR_PLACEHOLDER
rm -f SCRIPT_PLACEHOLDER BODY_PLACEHOLDER FOREIGN_ROOT_PLACEHOLDER FOREIGN_KEY_PLACEHOLDER
sed -n '/^verify_public_tls_sni() {$/,/^acquire_lock() {$/p' /repo/gowave-auto.sh \
    | head -n -1 > BODY_PLACEHOLDER
{
    printf '#!/usr/bin/env bash\nset -Eeuo pipefail\nsource /repo/modules/tempdir.sh\n'
    cat BODY_PLACEHOLDER
} > SCRIPT_PLACEHOLDER
rm -f BODY_PLACEHOLDER
chmod 0700 SCRIPT_PLACEHOLDER
sha256sum /repo/gowave-auto.sh | cut -d' ' -f1
grep -c '^verify_public_tls_sni() {$' SCRIPT_PLACEHOLDER || true
grep -c '^acquire_lock() {$' SCRIPT_PLACEHOLDER || true
"""

TLS_POLICY_SCRIPT = r"""python3 - DOMAIN_PLACEHOLDER <<'PY'
import glob
import json
import re
import sys

DOMAIN = sys.argv[1]
CONFIG_GLOBS = ("/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*")


# Every top-level server block, by brace depth. A server_name token is not a
# block, so a candidate whose first semicolon comes before its opening brace is
# skipped instead of swallowing the rest of the file.
def server_blocks(text):
    blocks = []
    index = 0
    while True:
        start = text.find("server", index)
        if start == -1:
            return blocks
        brace = text.find("{", start + len("server"))
        semicolon = text.find(";", start + len("server"))
        if brace == -1:
            return blocks
        if semicolon != -1 and semicolon < brace:
            index = start + len("server")
            continue
        depth = 0
        end = None
        for position in range(brace, len(text)):
            char = text[position]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = position + 1
                    break
        if end is None:
            return blocks
        blocks.append(text[start:end])
        index = end


def directives(block, name):
    return [match.strip() for match in re.findall(r"^\s*" + name + r"\s+([^;]+);", block, re.M)]


def main():
    matched = []
    paths = sorted({path for pattern in CONFIG_GLOBS for path in glob.glob(pattern)})
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        for block in server_blocks(text):
            names = [token for line in directives(block, "server_name") for token in line.split()]
            listens = directives(block, "listen")
            if DOMAIN not in names:
                continue
            # The port 80 ACME vhost carries the same server name without
            # terminating TLS, so only an `ssl` listener describes the HTTPS face.
            if not any("ssl" in listen.split() for listen in listens):
                continue
            matched.append({
                "file": path,
                "server_names": names,
                "listen": listens,
                "ssl_protocols": directives(block, "ssl_protocols"),
                "ssl_certificate": directives(block, "ssl_certificate"),
            })
    print(json.dumps({"domain": DOMAIN, "blocks": matched}, sort_keys=True))


main()
PY
"""


def tls_policy_facts(
    podman: Any, container: str, case_id: str, domain: str,
    timeout: int = TLS_PROBE_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Read the HTTPS vhost one role generated for its own name."""
    result = podman.exec_bash(
        container,
        TLS_POLICY_SCRIPT.replace("DOMAIN_PLACEHOLDER", shlex.quote(domain)),
        check=False,
        timeout=timeout,
    )
    return probe_json(case_id, f"the NGINX TLS policy probe on {container}", result)


def require_role_tls_policy(case_id: str, role: str, domain: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """The role serves its own lineage and pins its protocol list itself.

    Inheriting `ssl_protocols` from the platform is the defect this assertion
    exists for: the same product would then accept legacy protocols on one
    supported distribution and refuse them on another, and nothing in the served
    certificate would say so.
    """
    require(case_id, facts.get("domain") == domain,
            f"{role}: the policy probe answered for {facts.get('domain')!r} instead of {domain!r}")
    blocks = facts.get("blocks") or []
    require(case_id, len(blocks) == 1,
            f"{role}: {len(blocks)} HTTPS server blocks claim {domain!r} "
            f"({[block.get('file') for block in blocks]}), so the vhost that terminates TLS "
            "for this role cannot be read unambiguously")
    block = blocks[0]
    protocol_lines = block.get("ssl_protocols") or []
    require(case_id, protocol_lines,
            f"{role}: the HTTPS vhost in {block.get('file')} inherits its TLS protocol policy "
            "instead of pinning one, so the accepted versions follow the platform default")
    protocols = [token for line in protocol_lines for token in line.split()]
    require(case_id, set(protocols) == set(TLS_POLICY_PROTOCOLS),
            f"{role}: the HTTPS vhost in {block.get('file')} allows {protocols} instead of "
            f"{list(TLS_POLICY_PROTOCOLS)}")
    certificates = block.get("ssl_certificate") or []
    require(case_id, len(certificates) == 1,
            f"{role}: the HTTPS vhost in {block.get('file')} names {len(certificates)} certificates "
            f"({certificates}) instead of the one lineage issued for {domain!r}")
    lineage = f"{LETSENCRYPT_ROOT}/{domain}/"
    require(case_id, certificates[0].startswith(lineage),
            f"{role}: the HTTPS vhost serves {certificates[0]!r} instead of the lineage the "
            f"operator issued for this name ({lineage}...)")
    return {
        "file": block.get("file"),
        "listen": block.get("listen"),
        "ssl_protocols": protocols,
        "ssl_certificate": certificates[0],
    }


def _certificate_time(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def require_certificate_window(
    case_id: str, role: str, peer: Dict[str, Any], now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """The certificate the client validated is inside its own validity window."""
    not_before = _certificate_time(str(peer.get("not_before") or ""))
    not_after = _certificate_time(str(peer.get("not_after") or ""))
    require(case_id, not_before is not None and not_after is not None,
            f"{role}: the served certificate exposes no validity window "
            f"({peer.get('not_before')!r} .. {peer.get('not_after')!r})")
    require(case_id, not_before < not_after,
            f"{role}: the served certificate expires before it becomes valid "
            f"({not_before.isoformat()} .. {not_after.isoformat()})")
    moment = now or datetime.now(timezone.utc)
    require(case_id, not_before <= moment,
            f"{role}: the served certificate is not valid yet "
            f"({not_before.isoformat()} > {moment.isoformat()})")
    require(case_id, moment < not_after,
            f"{role}: the served certificate has expired "
            f"({not_after.isoformat()} <= {moment.isoformat()})")
    remaining = int((not_after - moment).total_seconds())
    require(case_id, remaining >= TLS_MINIMUM_REMAINING_SECONDS,
            f"{role}: the served certificate expires in {remaining}s, less than the "
            f"{TLS_MINIMUM_REMAINING_SECONDS}s a renewal path needs to replace it")
    return {
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "remaining_seconds": remaining,
    }


def require_client_certificate(
    case_id: str, role: str, domain: str, report: Dict[str, Any], expected_status: int,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """An independent client validates the name, the chain, and the handshake.

    The probe trusts only the run CA, so a successful call proves the served
    chain is the one the fixture directory issued; the SAN set is then compared
    exactly, because a certificate that also covers another name would let the
    client validate something this role was never issued.
    """
    probe = report.get("probe") or {}
    require(case_id, report.get("returncode") == 0,
            f"{role}: the independent client could not verify https://{domain}/ through the "
            f"fixture CA: {probe.get('error') or report.get('stderr')}")
    require(case_id, probe.get("status") == expected_status,
            f"{role}: https://{domain}/ answered {probe.get('status')!r} instead of "
            f"{expected_status}")
    peer = probe.get("peer") or {}
    san = sorted(str(name) for name in peer.get("san") or [])
    require(case_id, san == [domain],
            f"{role}: the certificate served for {domain} covers {san}, so the name an "
            "independent client validated is not the lineage this role was issued")
    version = str(peer.get("tls_version", ""))
    require(case_id, version.startswith("TLSv1.3"),
            f"{role}: the public handshake negotiated {version!r} instead of TLSv1.3")
    require(case_id, peer.get("issuer"),
            f"{role}: the served certificate reports no issuer, so its chain is not described "
            "by the handshake at all")
    window = require_certificate_window(case_id, role, peer, now=now)
    return {
        "status": probe.get("status"),
        "san": san,
        "tls_version": version,
        "cipher": peer.get("cipher"),
        "issuer": peer.get("issuer"),
        **window,
    }


def require_tls12_accepted(case_id: str, role: str, domain: str, report: Dict[str, Any]) -> Dict[str, Any]:
    """The version the generated vhost lists is really offered to a client."""
    probe = report.get("probe") or {}
    require(case_id, report.get("returncode") == 0,
            f"{role}: a client limited to TLS 1.2 could not complete the handshake on "
            f"https://{domain}/ although the generated vhost allows it: "
            f"{probe.get('error') or report.get('stderr')}")
    version = str((probe.get("peer") or {}).get("tls_version", ""))
    require(case_id, version.startswith("TLSv1.2"),
            f"{role}: a client limited to TLS 1.2 negotiated {version!r}")
    return {"tls_version": version}


def require_legacy_protocol_refused(case_id: str, role: str, domain: str, report: Dict[str, Any]) -> Dict[str, Any]:
    """A legacy protocol has to fail the handshake, not reach the vhost."""
    probe = report.get("probe") or {}
    version = str((probe.get("peer") or {}).get("tls_version", ""))
    require(case_id, report.get("returncode") != 0,
            f"{role}: https://{domain}/ completed a session pinned to TLS 1.1 "
            f"({version!r}), so the generated vhost accepts a protocol the product does "
            "not document")
    require(case_id, not version,
            f"{role}: the TLS 1.1 probe failed after negotiating {version!r}, so the refusal is "
            "not the protocol policy's")
    return {
        "refused": True,
        "error": str(probe.get("error") or report.get("stderr") or "").strip()[:300],
    }


def require_untrusted_chain_refused(case_id: str, role: str, domain: str, report: Dict[str, Any]) -> Dict[str, Any]:
    """Without the fixture anchor the same call has to fail as a chain error.

    This is what keeps the positive handshake honest: a certificate that also
    verified against the client's system store would pass either way, and the
    fixture CA would then be a global trust change nobody asked for.
    """
    probe = report.get("probe") or {}
    require(case_id, report.get("returncode") != 0,
            f"{role}: https://{domain}/ verified without the fixture CA, so either the served "
            "chain is not the fixture directory's or the fixture CA reached the client's system "
            "trust store")
    error = str(probe.get("error") or report.get("stderr") or "").strip()
    try:
        client_trust.verify_chain_failure(error)
    except client_trust.ClientTrustError as failure:
        require(case_id, False,
                f"{role}: the unanchored client failed without a certificate-chain error: {failure}")
    return {"refused": True, "error": error[:300]}


def tls_surface_contract(
    product: AioProduct, case_id: str, role: str, domain: str, expected_status: int,
    container: str = "", path: str = "/",
) -> Dict[str, Any]:
    """Prove one role's HTTPS certificate and protocol policy from outside it.

    ``container`` names the host the vhost was generated on; it defaults to the
    install's own host. The client-side probes always run from the Control
    Machine role, which resolves the name through the fixture zone, so the
    handshake is what a real client would get rather than what the host believes
    about itself.
    """
    host = product.require_installed()
    target = container or host.target_name
    policy = require_role_tls_policy(
        case_id, role, domain, tls_policy_facts(product.podman, target, case_id, domain),
    )
    url = f"https://{domain}{path}"
    verified = require_client_certificate(
        case_id, role, domain,
        host.client_http(url, expect_status=expected_status, expect_san=[domain], timeout=30),
        expected_status,
    )
    tls12 = require_tls12_accepted(
        case_id, role, domain, host.client_http(url, timeout=30, max_tls="TLSv1.2"),
    )
    # No pin succeeds here for a documented reason: the vhost lists its versions.
    legacy = require_legacy_protocol_refused(
        case_id, role, domain, host.client_http(url, timeout=30, max_tls="TLSv1.1"),
    )
    untrusted = require_untrusted_chain_refused(
        case_id, role, domain, host.client_http(url, timeout=30, anchor=False),
    )
    return {
        "role": role,
        "domain": domain,
        "policy": policy,
        "verified": verified,
        "tls12_pinned": tls12,
        "legacy_refused": legacy,
        "untrusted_refused": untrusted,
    }


def probe_json(case_id: str, label: str, result: Any) -> Dict[str, Any]:
    """A probe that exited non-zero or printed no JSON fails the case."""
    detail = (result.stderr or result.stdout or "").strip()[-2000:]
    require(case_id, result.returncode == 0, f"{label} exited {result.returncode}: {detail}")
    try:
        return json.loads(result.stdout or "")
    except json.JSONDecodeError:
        require(case_id, False, f"{label} did not print JSON: {(result.stdout or '')[:400]}")
        return {}


def hosts_block_facts(
    podman: Any, container: str, case_id: str, mode: str = "install",
    role: str = "", host: str = PINNED_CORE_BLOCKED_HOST,
    address: str = PINNED_CORE_BLOCK_ADDRESS, timeout: int = 120,
) -> Dict[str, Any]:
    """Apply or remove the block in one container and report what the name answers.

    The report comes from inside the container, so it describes the resolution and
    the request that this host makes rather than the ones the harness can make.
    """
    result = podman.exec_bash(
        container, hosts_block_script(mode, host, address), check=False, timeout=timeout,
    )
    return hosts_block.probe_facts(
        case_id, f"the {role or container} hosts entry for {host} ({mode})", result,
    )


from .hosts_block import pinned_core_digests


RENEWAL_LOG_PROBE_SCRIPT = """\
import ast, glob, json, os, re
from datetime import datetime

TS_RE = re.compile(r"^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2},\\d{3}):")
ARGS_RE = re.compile(r"Arguments:\\s*(\\[.*\\])")
DELAY_RE = re.compile(r"(random delay|Non-interactive renewal:.*delay|Sleeping for \\d)", re.IGNORECASE)

def parse_ts(line):
    m = TS_RE.match(line)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S,%f")
    except ValueError:
        return None

paths = sorted(
    glob.glob("/var/log/letsencrypt/letsencrypt.log*"),
    key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0.0,
)
invocations = []
random_delay_messages = []
sample_lines = []

def flush_block(block):
    args = block["args"]
    if args is None or "--dry-run" not in args:
        return
    lineage = ""
    if "--cert-name" in args:
        idx = args.index("--cert-name")
        if idx + 1 < len(args):
            lineage = args[idx + 1]
    server = ""
    if "--server" in args:
        idx = args.index("--server")
        if idx + 1 < len(args):
            server = args[idx + 1]
    elapsed = None
    if block["first_ts"] is not None and block["last_ts"] is not None:
        elapsed = round(max(0.0, (block["last_ts"] - block["first_ts"]).total_seconds()), 3)
    invocations.append({
        "lineage": lineage,
        "server": server,
        "no_random_sleep_flag": "--no-random-sleep-on-renew" in args,
        "non_interactive": "--non-interactive" in args,
        "elapsed_seconds": elapsed,
        "succeeded": block["succeeded"],
        "started_at": block["first_ts"].isoformat() if block["first_ts"] else None,
        "finished_at": block["last_ts"].isoformat() if block["last_ts"] else None,
    })

for path in paths:
    if not os.path.isfile(path):
        continue
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        continue
    current = {"first_ts": None, "last_ts": None, "args": None, "succeeded": False}
    for line in lines:
        ts = parse_ts(line)
        if ":certbot version:" in line and current["args"] is not None:
            flush_block(current)
            current = {"first_ts": None, "last_ts": None, "args": None, "succeeded": False}
        if ts is not None:
            if current["first_ts"] is None:
                current["first_ts"] = ts
            current["last_ts"] = ts
        if DELAY_RE.search(line):
            random_delay_messages.append(line[:200])
        if len(sample_lines) < 20 and any(tok in line for tok in ("Arguments", "certbot version", "Simulating renewal", "Congratulations")):
            sample_lines.append(os.path.basename(path) + ": " + line[:180])
        m = ARGS_RE.search(line)
        if m:
            if current["args"] is not None:
                flush_block(current)
                current = {"first_ts": ts, "last_ts": ts, "args": None, "succeeded": False}
            try:
                parsed = ast.literal_eval(m.group(1))
                if isinstance(parsed, list):
                    current["args"] = [str(x) for x in parsed]
            except Exception:
                pass
        if "Congratulations, all simulated renewals succeeded" in line:
            current["succeeded"] = True
    flush_block(current)

print(json.dumps({
    "log_files": [os.path.basename(p) for p in paths],
    "invocations": invocations,
    "random_delay_messages": random_delay_messages[:20],
    "sample_lines": sample_lines,
}))
"""


def parse_renewal_dry_run_evidence(
    stdout_text: str,
    certbot_probe: Dict[str, Any],
    expected_lineages: Sequence[str],
) -> Dict[str, Any]:
    """Summarize bounded installation-time renewal dry-run evidence.

    Combines the installer's renewal-stage stdout excerpt with structured
    per-invocation metadata read from Certbot's rotated logs. Neither raw
    certificates nor credentials are included.
    """
    lines = stdout_text.splitlines()
    excerpt: List[str] = []
    stdout_verified: List[str] = []
    in_section = False
    for line in lines:
        if line.startswith("Verifying renewal of the ") and "lineage with a dry run" in line:
            in_section = True
            excerpt.append(line[:200])
            continue
        if in_section:
            if (
                line.startswith("Processing /etc/letsencrypt/renewal/")
                or line.startswith("Simulating renewal")
                or line.startswith("Congratulations, all simulated renewals succeeded")
                or "/fullchain.pem (success)" in line
            ):
                excerpt.append(line[:200])
                m = re.search(r"/etc/letsencrypt/live/([^/\s]+)/fullchain\.pem \(success\)", line)
                if m:
                    stdout_verified.append(m.group(1))
            elif line.startswith(("Downloading GoWave", "Installed pinned", "Step ", "[")):
                in_section = False

    invocations = list(certbot_probe.get("invocations") or [])
    random_delay_messages = list(certbot_probe.get("random_delay_messages") or [])
    elapsed_values = [
        float(inv["elapsed_seconds"])
        for inv in invocations
        if inv.get("elapsed_seconds") is not None
    ]
    total_elapsed = round(sum(elapsed_values), 3) if elapsed_values else None
    invoked_lineages = [str(inv.get("lineage", "")) for inv in invocations if inv.get("lineage")]
    all_have_flag = bool(invocations) and all(bool(inv.get("no_random_sleep_flag")) for inv in invocations)
    missing_stdout = [name for name in expected_lineages if name not in stdout_verified]
    missing_certbot = [name for name in expected_lineages if name not in invoked_lineages]
    return {
        "measured": True,
        "expected_lineages": list(expected_lineages),
        "stdout_verified_lineages": stdout_verified,
        "certbot_dry_run_invocations": invocations,
        "total_elapsed_seconds": total_elapsed,
        "all_have_no_random_sleep_flag": all_have_flag,
        "random_delay_messages": random_delay_messages,
        "missing_stdout_lineages": missing_stdout,
        "missing_certbot_lineages": missing_certbot,
        "log_excerpt": excerpt[:40],
    }


def collect_renewal_dry_run_evidence(
    podman: Any,
    container: str,
    case_id: str,
    stdout_text: str,
    expected_lineages: Sequence[str],
) -> Dict[str, Any]:
    """Read and validate installation-time renewal dry-run evidence on a live host."""
    if not hasattr(podman, "_run"):
        return {
            "measured": False,
            "reason": "the podman double does not run real Certbot",
        }
    proc = podman.exec(container, ["python3", "-c", RENEWAL_LOG_PROBE_SCRIPT], check=False, timeout=60)
    require(
        case_id,
        proc.returncode == 0 and bool((proc.stdout or "").strip()),
        f"could not read Certbot renewal dry-run logs (exit {proc.returncode}): {(proc.stderr or '')[:300]}",
    )
    try:
        probe = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{case_id}: malformed Certbot renewal log probe output: {exc}") from exc
    facts = parse_renewal_dry_run_evidence(stdout_text, probe, expected_lineages)
    require(
        case_id,
        not facts["missing_stdout_lineages"],
        f"installation renewal dry-run stdout missed expected lineages {facts['missing_stdout_lineages']}: "
        f"verified={facts['stdout_verified_lineages']}",
    )
    require(
        case_id,
        not facts["missing_certbot_lineages"],
        f"Certbot renewal dry-run logs missed expected lineages {facts['missing_certbot_lineages']}: "
        f"invocations={facts['certbot_dry_run_invocations']} "
        f"files={probe.get('log_files')} sample={probe.get('sample_lines')}",
    )
    require(
        case_id,
        facts["all_have_no_random_sleep_flag"],
        f"not every installation renewal dry run passed --no-random-sleep-on-renew: "
        f"{facts['certbot_dry_run_invocations']}",
    )
    require(
        case_id,
        not facts["random_delay_messages"],
        f"Certbot emitted random-delay messages during installation renewal dry run: "
        f"{facts['random_delay_messages']}",
    )
    return facts


class AioProduct:
    """One disposable AIO host, installed once by the real operator."""

    # The matrix topology this install's case ids are named after. A product that
    # installs more than one host overrides it, so the same data-plane body names
    # its cases after its own topology instead of borrowing the AIO ids.
    case_topology = "aio"

    def __init__(
        self, podman: Any, distribution: str = "ubuntu-24.04",
        vision: Optional[bool] = None,
        install_case_id: str = INSTALL_CASE_ID,
        panel_version: Optional[str] = None,
        protocol_pack: Optional[int] = None,
    ) -> None:
        self.podman = podman
        self.context = podman.context
        self.distribution = distribution
        # A topology that installs more than one host names its own install case;
        # the block messages must then point at that case, not at the AIO one.
        self.install_case_id = install_case_id
        self.panel_version: Optional[str] = (panel_version or "").strip() or None
        # The protocol pack is the product configuration: it decides which
        # inbounds the operator provisions and therefore which matrix tuples
        # the suite owes. The legacy ``vision`` flag selects the full
        # compatibility sets (packs 3 and 4) it ran against.
        if protocol_pack is None:
            protocol_pack = 4 if vision else 3
        else:
            protocol_pack = matrix.normalize_pack(protocol_pack)
            if vision is not None and bool(vision) != matrix.pack_includes_vision(protocol_pack):
                raise ValueError(
                    f"vision={vision!r} contradicts protocol pack {protocol_pack}"
                )
        self.protocol_pack = protocol_pack
        self.vision = matrix.pack_includes_vision(protocol_pack)
        self.matrix = matrix.load()
        self.declared_data_plane: List[str] = []
        self.data_plane_results: Dict[str, str] = {}
        self.host: Optional[topology.AioTopology] = None
        self.outcome: Optional[topology.InstallOutcome] = None
        self._subscriptions: Optional[Dict[str, Any]] = None
        self._subscription_error = ""
        self.subscription_inbounds_override: Optional[List[Dict[str, Any]]] = None
        # Read once by the install case and compared again by every data-plane
        # tuple: the core a client ran must be the core the node deployed.
        self._installed_versions: Optional[Dict[str, Any]] = None
        self.server_core_version = ""

    @property
    def repo(self) -> Path:
        """The product tree the host-side cases source their shell helpers from."""
        return getattr(self.context, 'product_root', None) or REPO_ROOT

    def expected_panel_version(self) -> str:
        """The single expected Panel version for installation, verification, and reporting."""
        if self.panel_version:
            return self.panel_version
        return str(matrix.product(self.matrix).get("panel_version", ""))

    @property
    def inbound_count(self) -> int:
        """How many inbounds this install carries, per the selected protocol pack."""
        return len(matrix.inbounds(self.matrix, self.protocol_pack))

    def subscription_inbounds(self) -> List[Dict[str, Any]]:
        """The inbounds a client of this Panel should be served.

        One install publishes its own node, so the answer is its own matrix
        inbounds. A Panel that also runs a Node publishes the inbounds of every
        node in the client's squad, and says so by setting the override.
        """
        if self.subscription_inbounds_override is not None:
            return list(self.subscription_inbounds_override)
        return matrix.inbounds(self.matrix, self.protocol_pack)

    @property
    def subscription_inbound_count(self) -> int:
        """How many inbounds the served subscription must describe."""
        return len(self.subscription_inbounds())

    def declare_data_plane(self, case_ids: Sequence[str]) -> None:
        """Record the data-plane cases the suite declared, for the matrix count case."""
        self.declared_data_plane = list(case_ids)

    def record_data_plane(self, case_id: str, status: str) -> None:
        """Record one matrix case's own verdict; a case that never reports is missing."""
        self.data_plane_results[case_id] = status

    # ------------------------------------------------------------------ install
    def install(self, host: Optional[topology.AioTopology] = None) -> Dict[str, Any]:
        """Create the disposable host and run the operator install exactly once.

        ``host`` lets a topology that owns more than one node — the Multi-Node
        Panel and its Node — hand in the host it already prepared, so the
        install command and every probe after it run against the same instance.
        """
        if self.host is not None:
            raise AssertionError(
                f"{self.install_case_id}: the host is installed once per run and reused by later cases"
            )
        if host is None:
            host = topology.AioTopology(
                self.podman,
                distribution=self.distribution,
                vision_domain=topology.VISION_DOMAIN if self.vision else None,
                panel_version=self.panel_version,
                protocol_pack=self.protocol_pack,
            )
            host.create()
        self.host = host
        # The block goes on before the install: with the release API answered by
        # nothing, a core the step failed to place cannot be covered by the
        # installer's own download, which is the only thing this case can see.
        core_block = require_host_blocked(
            self.install_case_id, "the installed host",
            hosts_block_facts(self.podman, host.target_name, self.install_case_id),
        )
        # The windows this case measures is the installer's own start of the Node:
        # the unit is held open after it is up, and a foreign container probes the
        # API port while the installer has not returned yet.
        window = self.measure_prestart_window(host)
        self.outcome = window.pop("outcome")
        self.prestart_window = window
        require(
            self.install_case_id,
            self.outcome.ok,
            f"the operator full install failed with exit {self.outcome.returncode}:\n"
            f"{self.outcome.tail(6000)}",
        )
        record = host.evidence(self.outcome)
        record["core_host_block"] = core_block
        record["prestart_window"] = {
            key: value for key, value in window.items() if key != "outcome"
        }
        # The install is not complete until the binaries it deployed are asked
        # what they are: a host that answers health checks while running a version
        # nobody configured is the failure this case exists to report.
        versions = self.require_configured_versions()
        record.update(versions)
        self.context.environment["panel_version_expected"] = versions["panel_version_expected"]
        self.context.environment["panel_version_actual"] = versions["panel_version"]
        # The step's own account of what it placed, quoted beside the core the
        # container reports: one is what the installer verified, the other is
        # what the file is now.
        record.update(self.pinned_core_step())
        expected_lineages = [topology.PANEL_DOMAIN, topology.REALITY_DOMAIN]
        if getattr(host, "vision_domain", None):
            expected_lineages.append(host.vision_domain)
        record["renewal_dry_run"] = collect_renewal_dry_run_evidence(
            self.podman, host.target_name, self.install_case_id,
            self.outcome.stdout or "", expected_lineages,
        )
        return record

    def measure_prestart_window(self, host: Any) -> Dict[str, Any]:
        """Install with the Node's start held open, and probe the API port meanwhile.

        The upstream installer starts `gowave-node` and keeps working, so a
        drop-in with `ExecStartPost=/bin/sleep N` holds that `systemctl start`
        open and leaves the window between "the service listens" and "the
        installer returned" observable from outside. The drop-in is removed as
        soon as the probe has run, so the install finishes on its own.

        A podman double that cannot run a container records the window as not
        measured instead of failing the install: the measurement is an
        acceptance step, not a condition of the install.
        """
        outcome: Dict[str, Any] = {}

        def run_install() -> None:
            try:
                outcome["install"] = host.install()
            except Exception as error:
                outcome["error"] = error

        facts: Dict[str, Any] = {"dropin_written": False}
        # A double that cannot remove a container cannot run the probe either; the
        # real wrapper carries `_run`, a test double does not.
        if not hasattr(self.podman, "_run"):
            facts["reason"] = "the podman double cannot start the foreign probe container"
            facts["outcome"] = host.install()
            return facts
        write = self.podman.exec_bash(
            host.target_name,
            "install -d -m 0755 /etc/systemd/system/gowave-node.service.d && "
            f"printf '%s' {shlex.quote(prestart_dropin())} > {PRESTART_DROPIN} && "
            "systemctl daemon-reload",
            check=False,
        )
        facts["dropin_written"] = write.returncode == 0
        thread = threading.Thread(target=run_install, name="aio-install", daemon=True)
        thread.start()
        if facts["dropin_written"]:
            facts.update(self._probe_while_stalled(host, thread))
            self.podman.exec_bash(
                host.target_name, f"rm -f {PRESTART_DROPIN} && systemctl daemon-reload",
                check=False,
            )
        thread.join(INSTALL_TIMEOUT_SECONDS)
        require(self.install_case_id, not thread.is_alive(),
                "the install did not return after the stall was removed")
        if "error" in outcome:
            raise outcome["error"]
        facts["outcome"] = outcome["install"]
        return facts

    def _probe_while_stalled(self, host: Any, thread: Any) -> Dict[str, Any]:
        """Wait for the Node to listen, then probe it from a foreign container."""
        facts: Dict[str, Any] = {"listener_bound": False}

        def listening() -> bool:
            result = self.podman.exec_bash(
                host.target_name, "ss -ltnH 2>/dev/null | grep -c ':3002 ' || true", check=False,
            )
            return (result.stdout or "").strip() not in ("", "0")

        facts["window"] = wait_for_listener(listening, thread, PRESTART_WINDOW_SECONDS)
        facts["listener_bound"] = facts["window"] == "bound"
        if not facts["listener_bound"]:
            facts["reason"] = {
                "install-returned": "the install returned without the Node ever listening",
                "expired": f"the watch ended after {PRESTART_WINDOW_SECONDS} s while the install "
                           "was still running",
            }.get(facts["window"], f"the window ended as {facts['window']!r}")
            return facts
        probe = f"{host.target_name}-prestart-probe"
        self.podman.run(
            name=probe, image_alias=self.distribution, network=host.network,
            privileged=False, read_only_repo=False, command=["sleep", "180"],
        )
        try:
            address = host.plan.target_ip
            foreign = self.podman.exec(
                probe, ["bash", "-c",
                        f"timeout 3 bash -c 'echo > /dev/tcp/{address}/3002' 2>/dev/null"],
                check=False, timeout=60,
            )
            loopback = self.podman.exec_bash(
                host.target_name,
                "timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/3002' 2>/dev/null", check=False,
            )
            # Every instrument the host itself carries: UFW may have written the
            # rule through iptables-nft or iptables-legacy, and `nft list ruleset`
            # sees only the first. The count is of lines naming the port in any of
            # them, which is what "the host's own tables carry the deny" means.
            tables = self.podman.exec_bash(
                host.target_name,
                "{ ufw status 2>/dev/null; nft list ruleset 2>/dev/null; "
                "iptables-save 2>/dev/null; iptables -S 2>/dev/null; } | grep -c '3002' || true",
                check=False,
            )
        finally:
            # The run's ownership labels would collect it too; removing it here
            # keeps the network free for the cases that follow this install.
            self.podman._run(["rm", "-f", probe], check=False)
        denied_rows = (tables.stdout or "").strip()
        facts.update({
            "foreign_connection": "refused" if foreign.returncode != 0 else "connected",
            "loopback_connection": "open" if loopback.returncode == 0 else "closed",
            "deny_rows": int(denied_rows) if denied_rows.isdigit() else 0,
        })
        problems = window_verdict(
            foreign.returncode != 0, loopback.returncode == 0,
            facts["deny_rows"] > 0,
        )
        require(self.install_case_id, not problems, "; ".join(problems))
        return facts

    def pinned_core_step(self) -> Dict[str, Any]:
        """The pinned-core step's success line, read from the install's output.

        The step names the version and the archive digest it verified, so the run
        can quote the verification instead of inferring it from a file that is
        there afterwards. Exactly one line is expected: a second would mean the
        step ran twice on one install.
        """
        stdout = self.outcome.stdout if self.outcome is not None else ""
        matched = [
            (line.strip(), PINNED_CORE_STEP_PATTERN.search(line))
            for line in stdout.splitlines()
            if PINNED_CORE_STEP_PATTERN.search(line)
        ]
        require(
            self.install_case_id,
            len(matched) == 1,
            f"the install printed {len(matched)} pinned-core success lines instead of one "
            f"for the core it placed",
        )
        line, match = matched[0]
        expected = matrix.product(self.matrix).get("xray_version", "")
        require(
            self.install_case_id,
            match.group("version") == expected,
            f"the pinned-core step installed {match.group('version')!r} while this "
            f"deployment configured {expected!r}",
        )
        require(
            self.install_case_id,
            match.group("digest") in pinned_core_digests(),
            f"the pinned-core step verified {match.group('digest')} which is not an archive "
            "digest this checkout pins",
        )
        return {
            "pinned_core_step_line": line,
            "pinned_core_step_version": match.group("version"),
            "pinned_core_step_artifact": match.group("url"),
            "pinned_core_step_sha256": match.group("digest"),
        }

    def reinstall(self, case_id: str) -> Dict[str, Any]:
        """Run the operator's install command a second time against the same host.

        The first install's outcome is kept as the host's provenance: a repeated
        install that fails is a finding of the idempotency case, not a reason to
        forget that the host was installed correctly the first time.
        """
        host = self.require_installed()
        outcome = host.reinstall()
        require(
            case_id,
            outcome.ok,
            f"the repeated install failed with exit {outcome.returncode}:\n{outcome.tail(6000)}",
        )
        return {
            "reinstall_returncode": outcome.returncode,
            "reinstall_duration_seconds": round(outcome.duration, 1),
            "reinstall_command": outcome.command,
        }

    def require_installed(self) -> topology.AioTopology:
        """The successfully installed host, for cases that must not provision anything themselves."""
        if self.host is None or self.outcome is None:
            raise CaseBlocked(
                f"{self.install_case_id}: this case needs the install, and no install has run in this suite"
            )
        if not self.outcome.ok:
            # A half-installed host answers some probes and not others; running
            # them anyway would report the install failure six times over.
            raise CaseBlocked(
                f"{self.install_case_id}: the install failed with exit {self.outcome.returncode}, "
                "so this case had nothing to verify"
            )
        return self.host

    def dashboard_path(self) -> str:
        """The prefix the installed Panel serves its dashboard under, or ``/``.

        A new installation records ``PANEL_BASE_PATH`` in its own environment;
        a legacy one has no such key. Every probe that means "the Panel's web
        surface" has to open this path, because the Panel answers 404 on the
        root once a prefix is set.
        """
        cached = getattr(self, "_dashboard_path", None)
        if cached is not None:
            return cached
        # The install transcript names the address the operator is told to open,
        # so it is authoritative; only a host with no transcript at all falls back
        # to the Panel's own environment file.
        if self.outcome is not None and self.outcome.stdout:
            match = re.search(
                r"(?:Panel Web UI:|Open in your browser:|Откройте в браузере:)\s+https://[^/\s]+/([A-Za-z0-9]+)/",
                self.outcome.stdout or "",
            )
            self._dashboard_path = f"/{match.group(1)}/" if match else "/"
            return self._dashboard_path
        segment = ""
        try:
            host = self.require_installed()
            result = self.podman.exec_bash(
                host.target_name,
                "grep -s '^PANEL_BASE_PATH=' /opt/gowave/.env | cut -d= -f2- || true",
                check=False, timeout=60,
            )
            segment = (result.stdout or "").strip().strip("/")
        except Exception:
            segment = ""
        self._dashboard_path = f"/{segment}/" if segment else "/"
        return self._dashboard_path

    def dashboard_url(self) -> str:
        return PUBLIC_PANEL + self.dashboard_path()

    def adopt(self, host: "topology.AioTopology", source_run_id: str = "") -> None:
        """Attach a kept run's installed host instead of installing one.

        The outcome is the provenance of the earlier run, not a claim that this
        process observed an install: it records zero duration and names the run it
        came from, so an artifact cannot mistake adoption for a second install.
        """
        if self.host is not None:
            raise AssertionError(
                f"{self.install_case_id}: the host is installed once per run and reused by later cases"
            )
        self.host = host
        self.outcome = topology.InstallOutcome(
            returncode=0,
            stdout="",
            stderr="",
            duration=0.0,
            command=f"adopted from run {source_run_id}" if source_run_id else "adopted kept host",
        )

    # ---------------------------------------------------------------- versions
    def installed_versions(self) -> Dict[str, Any]:
        """What the three installed binaries say they are, read once per run.

        The live runner asks the Panel's Panel, its Node binary and the
        Node-managed core; the same three are asked here, inside the target, so
        the container contour compares the same components rather than trusting
        the installer's own account of what it deployed.
        """
        if self._installed_versions is not None:
            return self._installed_versions
        host = self.require_installed()
        proc = self.podman.exec_bash(
            host.target_name, INSTALLED_VERSION_SCRIPT, check=False, timeout=180,
        )
        require(
            self.install_case_id,
            proc.returncode == 0,
            f"the installed-version probe exited {proc.returncode}: "
            f"{(proc.stderr or proc.stdout or '').strip()[-2000:]}",
        )
        report: Optional[Dict[str, Any]] = None
        try:
            candidate = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            candidate = None
        if isinstance(candidate, dict):
            report = candidate
        require(
            self.install_case_id,
            report is not None,
            f"the installed-version probe printed no JSON object: {(proc.stdout or '')[:400]}",
        )
        self._installed_versions = report
        return report

    def require_configured_versions(self) -> Dict[str, str]:
        """VER-01/VER-03: the installed binaries report the versions this deployment configured.

        Three independent comparisons, because the live sentence is explicit that
        a Node version is not evidence of the core it supervises: each component
        is interrogated through its own binary, and a probe that answered for two
        of them from one path is refused rather than counted twice.
        """
        report = self.installed_versions()
        pins = matrix.product(self.matrix)
        expectations = {
            "panel": self.expected_panel_version(),
            "node": pins.get("node_version", ""),
            "xray_server": pins.get("xray_version", ""),
        }
        evidence: Dict[str, str] = {}
        for component, expected in expectations.items():
            facts = report.get(component) or {}
            output = f"{facts.get('stdout') or ''}\n{facts.get('stderr') or ''}"
            require(
                self.install_case_id,
                bool(facts.get("binary")),
                f"the {component} binary is installed at no documented path, so its version "
                "cannot be recorded",
            )
            require(
                self.install_case_id,
                facts.get("returncode") == 0 and bool(version_token(output)),
                f"`{facts.get('argv') or component}` printed no version: {output.strip()[:300]!r}",
            )
            require(
                self.install_case_id,
                output_matches_expected_version(output, expected),
                f"the installed {component} reports {output.strip()[:200]!r} while this "
                f"deployment configured {expected!r}",
            )
            evidence[f"{component}_version"] = version_token(output)
            evidence[f"{component}_version_expected"] = expected
            evidence[f"{component}_version_binary"] = str(facts.get("binary") or "")
        binaries = {
            component: evidence[f"{component}_version_binary"] for component in expectations
        }
        require(
            self.install_case_id,
            len(set(binaries.values())) == len(binaries),
            f"two components were interrogated through one binary: {binaries}",
        )
        self.server_core_version = evidence["xray_server_version"]
        return evidence

    def engine_version(self, case_id: str, client: str) -> Dict[str, str]:
        """DP-03: the engine that carries a payload, as the client itself reports it.

        The client image pins its artifacts by digest at build time; this reads
        the version the installed binary prints at run time, so a tuple records
        which core carried it rather than assuming the image still holds what the
        matrix asked for.
        """
        engine = next(
            (item for item in client_image.engine_list(self.matrix) if item["id"] == client),
            None,
        )
        require(case_id, engine is not None, f"the matrix declares no client {client!r}")
        host = self.require_installed()
        proc = self.podman.exec(
            host.engine_client(), [engine["binary"], engine["argument"]], check=False, timeout=60,
        )
        reported = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        require(
            case_id,
            proc.returncode == 0 and engine["contains"] in reported,
            f"the {client} binary reports {reported[:200]!r} instead of the pinned "
            f"{engine['contains']!r}",
        )
        return {
            "engine_version": version_token(reported),
            "engine_version_expected": engine["contains"],
            "engine_binary": engine["binary"],
        }

    # ------------------------------------------------------------------ probes
    def host_script(self, script: str, timeout: int = 120) -> Any:
        host = self.require_installed()
        return self.podman.exec_bash(host.target_name, script, check=False, timeout=timeout)

    # ----------------------------------------------------------- subscriptions
    def collect_subscriptions(self, case_id: str) -> Dict[str, Any]:
        """Fetch every representation once; the payloads stay on the host, 0600.

        The admin API is loopback-only, so the host is the only place that can
        read a client's shortUuid and the bytes it is issued. The public edge is
        read from the same host for the transport headers: ``/api/sub/`` is
        proxied by the shipped vhost, and that vhost is what a client talks to,
        so its ``Cache-Control`` is observable only over HTTPS on the panel
        domain. What comes back is a status, a media type, a header, and a byte
        count per representation — never the payload itself.
        """
        if self._subscriptions is not None:
            return self._subscriptions
        if self._subscription_error:
            raise CaseBlocked(f"SUB-SERVED: {self._subscription_error}")
        host = self.require_installed()
        # The run CA is mounted into every role before the install starts, so the
        # edge fetch verifies against the certificates the fixture directory
        # issued and against nothing else.
        ca_file = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
        arguments = [
            f"--payload-dir {topology.PAYLOAD_MOUNT}",
            f"--edge-base https://{host.panel_domain}",
            f"--ca {ca_file}",
        ]
        result = self.host_script(
            f"python3 {PANEL_SURFACE_SCRIPT} --scope subscriptions " + " ".join(arguments)
        )
        detail = (result.stderr or result.stdout or "").strip()[-2000:]
        if result.returncode != 0:
            self._subscription_error = f"the subscription probe exited {result.returncode}: {detail}"
            require(case_id, False, self._subscription_error)
        try:
            facts = json.loads(result.stdout or "")
        except json.JSONDecodeError:
            self._subscription_error = f"the subscription probe did not print JSON: {(result.stdout or '')[:400]}"
            require(case_id, False, self._subscription_error)
            return {}
        self._subscriptions = facts.get("subscriptions") or {}
        return self._subscriptions

    def subscription_payloads(self, case_id: str) -> Dict[str, Any]:
        """The payloads another case fetched, or a block that names the owning case."""
        return self.collect_subscriptions(case_id)

    def engine_facts(self, case_id: str, scope: str) -> Dict[str, Any]:
        """Run the engine-side probe and return the facts it reports."""
        host = self.require_installed()
        return self._probe_json(case_id, "the client probe", host.subscription_facts(scope))

    def traffic_facts(self, case_id: str, scope: str, payload_dir: Optional[str] = None) -> Dict[str, Any]:
        """Run the engine-side traffic probe and return what the endpoint recorded."""
        host = self.require_installed()
        return self._probe_json(case_id, "the traffic probe", host.traffic_facts(
            scope, payload_dir=payload_dir,
        ))

    def transfer_facts(
        self, case_id: str, inbound_id: str, client: str, node: str = "",
        expect_refusal: bool = False, body_bytes: int = 0,
    ) -> Dict[str, Any]:
        """Run exactly one matrix tuple: one client through one inbound.

        The matrix, not the case body, decides the transport and security layer,
        so a matrix edit that renames or re-transports an inbound changes what the
        case exercises instead of leaving the case asserting the old shape.

        ``node`` names the host the tuple belongs to. A cluster serves the same
        transport/security pairs on both nodes, so the probe is narrowed by the
        node's own dial name; otherwise it would run the first match and call it
        this one.

        ``expect_refusal`` keeps a refused connection in the result instead of
        failing the probe, which is how a case measures a node that was stopped.
        """
        host = self.require_installed()
        inbound = matrix.inbound(self.matrix, inbound_id)
        return self._probe_json(case_id, "the transfer probe", host.transfer_facts(
            client, str(inbound["transport"]), str(inbound["security"]),
            host=matrix_expectations(self, inbound, node)["server"],
            expect_refusal=expect_refusal, body_bytes=body_bytes,
        ))

    def prohibited_facts(self, case_id: str) -> Dict[str, Any]:
        """Run the policy probe: one permitted control, one destination the product denies."""
        host = self.require_installed()
        return self._probe_json(case_id, "the policy probe", host.prohibited_facts())

    def bracket_request(
        self, request: Any, inbound: Dict[str, Any], node: str = "",
        window: int = ingress.CAPTURE_WINDOW_SECONDS,
        *, intended: str = "", identity_port: int = ingress.IDENTITY_PORT,
        probe_script: str = ingress.PROBE_SCRIPT, identity_engine: str = "",
    ) -> ingress.Measurement:
        """Run one request inside a capture on every host that could have taken it.

        The capture is started from inside each host, so the account of which host
        received the client's packets is the host's own rather than the vantage
        point the request was sent from. ``request`` is called once, between the
        captures being ready and being stopped.

        The keyword arguments exist so a case can ask for the same bracket with one
        fact deliberately unavailable, and see it come back as INCOMPLETE rather
        than as a pass on whatever the other hosts still managed to count.
        """
        host = self.require_installed()
        return ingress.measure(
            request,
            backend=host.ingress_backend(),
            hosts=host.ingress_hosts(),
            engine=host.ingress_engine(),
            port=ingress.listener_port(inbound),
            intended=intended or host.ingress_role(node),
            window=window,
            identity_port=identity_port,
            probe_script=probe_script,
            identity_engine=identity_engine,
            protocol=ingress.listener_protocol(inbound),
        )

    def _probe_json(self, case_id: str, label: str, result: Any) -> Dict[str, Any]:
        """A probe that exited non-zero or printed no JSON fails the case."""
        return probe_json(case_id, label, result)

    def wait_tunnel_ready(self, case_id: str, payload_dir: Optional[str] = None) -> Dict[str, Any]:
        """Wait until every served outbound really carries a payload to the endpoint.

        A listener that is bound and a Panel that answers say nothing about the
        data plane: the Panel pushes users to the node and the node applies them
        asynchronously, so both a freshly issued client and a restarted node can
        have a tunnel that refuses the first transfer. A payload per outbound,
        confirmed by the endpoint's own log, is what tells the matrix that follows
        it is measuring the product rather than its propagation lag — one warm
        transport would let the deadline expire on a case that still asserts the
        rest.
        """
        host = self.require_installed()
        observed: Dict[str, Any] = {}

        def carried() -> bool:
            result = host.traffic_facts(
                "warmup",
                timeout=TUNNEL_READY_ATTEMPT_TIMEOUT_SECONDS,
                payload_dir=payload_dir,
            )
            if result.returncode != 0:
                observed.clear()
                observed["returncode"] = result.returncode
                observed["detail"] = (result.stderr or result.stdout or "").strip()[-400:]
                return False
            try:
                facts = json.loads(result.stdout or "")
            except json.JSONDecodeError:
                observed.clear()
                observed["detail"] = f"the readiness probe did not print JSON: {(result.stdout or '')[:200]}"
                return False
            observed.clear()
            observed.update(facts)
            return bool(facts.get("delivered"))

        ready = wait_until(
            carried, TUNNEL_READY_TIMEOUT_SECONDS, f"{case_id} data plane",
            interval_seconds=TUNNEL_READY_INTERVAL_SECONDS,
        )
        require(case_id, ready,
                f"not every served outbound carried a payload to the endpoint within "
                f"{TUNNEL_READY_TIMEOUT_SECONDS}s: {observed}")
        return observed

    def expected_readiness_tuples(self) -> List[str]:
        """Every client/transport/security tuple the readiness probe must confirm."""
        return sorted(
            f"{engine}:{inbound['transport']}/{inbound['security']}"
            for engine in TRAFFIC_ENGINES
            for inbound in self.subscription_inbounds()
        )

    def wait_tunnel_ready_bounded(
        self,
        case_id: str,
        payload_dir: Optional[str] = None,
        *,
        window_seconds: Optional[float] = None,
        attempt_timeout_seconds: Optional[float] = None,
        interval_seconds: Optional[float] = None,
        clock: Optional[Any] = None,
        sleep: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Bounded, reportable readiness wait for cases that classify probe failures separately.

        Unlike ``wait_tunnel_ready`` (which keeps the existing contract for other
        callers), this path enforces one monotonic deadline capped by the
        remaining run and case budgets, clamps every probe timeout and pause,
        validates receiver-confirmed delivery for every expected tuple, and
        persists a bounded allowlisted summary before dispatch, after each probe,
        and before returning or raising.
        """
        clock_fn = clock or time.monotonic
        sleep_fn = sleep or time.sleep
        resolved_window = (
            float(TUNNEL_READY_TIMEOUT_SECONDS) if window_seconds is None else float(window_seconds)
        )
        resolved_attempt_timeout = (
            float(TUNNEL_READY_ATTEMPT_TIMEOUT_SECONDS)
            if attempt_timeout_seconds is None
            else float(attempt_timeout_seconds)
        )
        resolved_interval = (
            float(TUNNEL_READY_INTERVAL_SECONDS)
            if interval_seconds is None
            else float(interval_seconds)
        )
        host = self.require_installed()
        expected_tuples = self.expected_readiness_tuples()
        phase_start = clock_fn()
        attempts = 0
        last_valid_pending: Optional[List[str]] = None
        last_attempt_usable = False
        last_error_reason: Optional[str] = None
        effective_window = max(0.0, resolved_window)
        evidence_name = f"{case_id}-readiness.json"

        def persist(outcome: str, reason: str) -> Dict[str, Any]:
            summary = _readiness_summary(
                case_id,
                outcome=outcome,
                reason=reason,
                elapsed_seconds=clock_fn() - phase_start,
                window_seconds=effective_window,
                attempts=attempts,
                expected_tuple_count=len(expected_tuples),
                pending_tuples=last_valid_pending,
            )
            path = self.context.evidence_text(
                evidence_name, json.dumps(summary, indent=2, sort_keys=True) + "\n",
            )
            relative = str(path.relative_to(self.context.artifact_dir))
            return {**summary, "evidence_file": relative}

        def pending_label() -> str:
            if last_valid_pending is None:
                return "unknown"
            return ", ".join(last_valid_pending) or "none"

        try:
            prepare_engine = getattr(host, "engine_client", None)
            if callable(prepare_engine):
                try:
                    prepare_engine()
                except (CaseTimeout, BudgetExhausted, RunAborted):
                    raise
                except HarnessLimit:
                    summary = persist("incomplete", "probe_timeout")
                    raise CaseIncomplete(
                        f"{case_id} readiness could not prepare the engine fixture within its "
                        f"command ceiling (evidence: {summary['evidence_file']})"
                    ) from None
                except Exception:
                    summary = persist("incomplete", "engine_setup_failed")
                    raise CaseIncomplete(
                        f"{case_id} readiness could not prepare the engine fixture "
                        f"(evidence: {summary['evidence_file']})"
                    ) from None

            poll_start = clock_fn()
            run_left = float(self.context.remaining())
            case_left_raw = (
                self.context.case_remaining()
                if hasattr(self.context, "case_remaining")
                else None
            )
            case_left = float(case_left_raw) if case_left_raw is not None else None

            cap_source = "window"
            remaining_budget = resolved_window
            if case_left is not None and case_left < remaining_budget:
                remaining_budget = case_left
                cap_source = "case_budget"
            if run_left < remaining_budget:
                remaining_budget = run_left
                cap_source = "run_budget"

            effective_window = max(0.0, remaining_budget)
            deadline = poll_start + effective_window

            while clock_fn() < deadline:
                remaining = deadline - clock_fn()
                if remaining <= 0:
                    break
                attempt_timeout = min(resolved_attempt_timeout, remaining)
                attempts += 1
                persist("in_progress", "probing")
                try:
                    result = host.traffic_facts(
                        "warmup",
                        timeout=attempt_timeout,
                        payload_dir=payload_dir,
                    )
                except (CaseTimeout, BudgetExhausted, RunAborted):
                    raise
                except HarnessLimit:
                    last_attempt_usable = False
                    last_error_reason = "probe_timeout"
                    persist("in_progress", "probe_timeout")
                else:
                    if clock_fn() > deadline:
                        last_attempt_usable = False
                        last_error_reason = _budget_exhausted_reason(cap_source)
                        persist("incomplete", last_error_reason)
                        break
                    status, pending, reason = _validate_readiness_observation(
                        result, expected_tuples,
                    )
                    if status == "ready":
                        last_valid_pending = []
                        last_attempt_usable = True
                        last_error_reason = None
                        return persist("ready", "confirmed")
                    if status == "not_ready":
                        last_valid_pending = pending
                        last_attempt_usable = True
                        last_error_reason = None
                        persist("in_progress", "pending_tuples")
                    else:
                        last_attempt_usable = False
                        last_error_reason = reason
                        persist("in_progress", reason)

                remaining = deadline - clock_fn()
                if remaining <= 0:
                    break
                pause = min(resolved_interval, remaining)
                if pause > 0:
                    sleep_fn(pause)

            if last_attempt_usable and cap_source == "window" and last_valid_pending is not None:
                summary = persist("not_ready", "pending_tuples")
                require(
                    case_id,
                    False,
                    f"data plane did not become ready within {summary['elapsed_seconds']}s "
                    f"({summary['attempts']} attempt(s); pending: {pending_label()}; "
                    f"evidence: {summary['evidence_file']})",
                )

            final_reason = last_error_reason or _budget_exhausted_reason(cap_source)
            summary = persist("incomplete", final_reason)
            raise CaseIncomplete(
                f"{case_id} readiness inconclusive ({final_reason}) after "
                f"{summary['elapsed_seconds']}s ({summary['attempts']} attempt(s); "
                f"last valid pending: {pending_label()}; evidence: {summary['evidence_file']})"
            )
        except CaseTimeout:
            summary = persist("incomplete", "case_timeout")
            raise CaseIncomplete(
                f"{case_id} readiness interrupted by case timeout after "
                f"{summary['elapsed_seconds']}s ({summary['attempts']} attempt(s); "
                f"last valid pending: {pending_label()}; evidence: {summary['evidence_file']})"
            ) from None
        except BudgetExhausted:
            summary = persist("incomplete", "run_budget_exhausted")
            raise CaseIncomplete(
                f"{case_id} readiness interrupted by exhausted run budget after "
                f"{summary['elapsed_seconds']}s ({summary['attempts']} attempt(s); "
                f"last valid pending: {pending_label()}; evidence: {summary['evidence_file']})"
            ) from None


def _budget_exhausted_reason(cap_source: str) -> str:
    if cap_source == "run_budget":
        return "run_budget_exhausted"
    if cap_source == "case_budget":
        return "case_budget_exhausted"
    return "readiness_window_overrun"


def _readiness_summary(
    case_id: str,
    *,
    outcome: str,
    reason: str,
    elapsed_seconds: float,
    window_seconds: float,
    attempts: int,
    expected_tuple_count: int,
    pending_tuples: Optional[Sequence[str]],
) -> Dict[str, Any]:
    if outcome not in READINESS_OUTCOMES:
        raise ValueError(f"unsupported readiness outcome: {outcome!r}")
    if reason not in READINESS_REASONS:
        raise ValueError(f"unsupported readiness reason: {reason!r}")
    return {
        "case_id": case_id,
        "outcome": outcome,
        "reason": reason,
        "elapsed_seconds": round(max(0.0, float(elapsed_seconds)), 3),
        "window_seconds": round(max(0.0, float(window_seconds)), 3),
        "attempts": int(attempts),
        "expected_tuple_count": int(expected_tuple_count),
        "pending_tuples": (
            "unknown" if pending_tuples is None else sorted(str(item) for item in pending_tuples)
        ),
    }


def _validate_readiness_observation(
    result: Any,
    expected_tuples: Sequence[str],
) -> tuple[str, Optional[List[str]], str]:
    """Validate one warmup probe result against the expected client/transport/security tuples."""
    if getattr(result, "returncode", None) != 0:
        return "invalid", None, "probe_exit_nonzero"
    try:
        facts = json.loads(getattr(result, "stdout", None) or "")
    except (json.JSONDecodeError, TypeError):
        return "invalid", None, "probe_malformed"
    if not isinstance(facts, dict):
        return "invalid", None, "probe_malformed"

    delivered = facts.get("delivered")
    raw_tuples = facts.get("tuples")
    if not isinstance(delivered, bool) or not isinstance(raw_tuples, list) or not raw_tuples:
        return "invalid", None, "probe_malformed"

    raw_pending = facts.get("pending")
    if raw_pending is not None:
        if not isinstance(raw_pending, list) or not all(isinstance(item, str) for item in raw_pending):
            return "invalid", None, "probe_malformed"

    observed: Dict[str, List[tuple[bool, bool]]] = {}
    for entry in raw_tuples:
        if not isinstance(entry, dict):
            return "invalid", None, "probe_malformed"
        engine = entry.get("engine")
        network = entry.get("network")
        security = entry.get("security")
        entry_delivered = entry.get("delivered")
        entry_recorded = entry.get("recorded")
        if (
            not isinstance(engine, str) or not engine
            or not isinstance(network, str) or not network
            or not isinstance(security, str) or not security
            or not isinstance(entry_delivered, bool)
            or not isinstance(entry_recorded, bool)
        ):
            return "invalid", None, "probe_malformed"
        key = f"{engine}:{network}/{security}"
        observed.setdefault(key, []).append((entry_delivered, entry_recorded))

    expected_set = list(expected_tuples)
    if any(key not in observed for key in expected_set):
        return "invalid", None, "missing_expected_tuples"

    pending = sorted(
        key for key in expected_set
        if not all(item_delivered and item_recorded for item_delivered, item_recorded in observed[key])
    )
    if delivered:
        if pending or raw_pending:
            return "invalid", None, "probe_malformed"
        return "ready", [], "confirmed"
    if not pending:
        return "invalid", None, "probe_malformed"
    return "not_ready", pending, "pending_tuples"


def _login_preamble() -> str:
    """Shell that authenticates against the loopback Panel without leaking secrets.

    The credentials file is read by python into a 0600 temporary body posted with
    ``-d @file``, and the bearer token it comes back with is written into a curl
    config file used with ``-K``; neither value ever appears on a command line.
    The token lives at ``response.accessToken`` (the Panel wraps every payload in
    ``response``), so both shapes are accepted rather than assuming one.
    """
    return (
        "umask 077\n"
        'body=$(mktemp)\nresp=$(mktemp)\ncfg=$(mktemp)\n'
        "trap 'rm -f \"$body\" \"$resp\" \"$cfg\"' EXIT\n"
        'python3 - > "$body" <<\'PY\' || exit 1\n'
        f"{NOTE_READER}"
        "import json\n"
        "print(json.dumps({'username': username, 'password': password}))\n"
        "PY\n"
        f'login=$(curl -q --noproxy "*" -sS -o "$resp" -w \'%{{http_code}}\' -X POST {LOOPBACK_PANEL}/api/auth/login '
        '-H \'Content-Type: application/json\' -d @"$body")\n'
        'token=$(python3 - "$resp" <<\'PY\'\n'
        "import json, sys\n"
        "data = json.load(open(sys.argv[1], encoding='utf-8'))\n"
        "nested = data.get('response')\n"
        "nested = nested if isinstance(nested, dict) else {}\n"
        "print(data.get('accessToken') or nested.get('accessToken') or data.get('token') or '')\n"
        "PY\n"
        ')\n'
        'printf \'header = "Authorization: Bearer %s"\\n\' "$token" > "$cfg"\n'
    )


def _parse_key_values(output: str) -> Dict[str, str]:
    """Parse ``key=value`` tokens from a probe's stdout.

    Probes print several pairs per line, so the split is on whitespace rather
    than on lines; every value is a single token (a number, a mode, an owner),
    so nothing is lost.
    """
    values: Dict[str, str] = {}
    for token in (output or "").split():
        key, separator, value = token.partition("=")
        if separator and key:
            values[key] = value
    return values


def panel_probe_script() -> str:
    """Log in over loopback, call ``/api/nodes`` with the token, report both codes."""
    return (
        _login_preamble()
        + 'api=$(curl -q --noproxy "*" -sS -K "$cfg" -o "$resp" -w \'%{http_code}\' '
        f'{LOOPBACK_PANEL}/api/nodes)\n'
        + 'printf \'login=%s api=%s token_length=%s\\n\' "$login" "$api" "${#token}"\n'
    )


def restart_readiness_script() -> str:
    """The Panel answers and the stream router's upstream listeners are bound.

    The Panel answering is not the product being up: port 443 hands the REALITY
    SNI to Xray on :8443 and the panel SNI to 127.0.0.1:7443. A tunnel dialled
    before Xray has bound its listener is refused by the client engine instead of
    travelling, so both listeners are part of the readiness deadline. The Xray
    inbound carries no ``listen`` field, so its port is matched on any address.
    """
    return (
        panel_probe_script()
        + "upstreams=$(ss -H -ltn 2>/dev/null | awk '{print $4}' "
          "| grep -cE ':(7443|8443)$' || true)\n"
        + 'printf \'upstreams=%s\\n\' "${upstreams:-0}"\n'
    )


def identity_probe_script() -> str:
    """Read the default user through the API so shortUuid cannot come from a file."""
    return (
        "set -euo pipefail\n"
        + _login_preamble()
        + f'curl -q --noproxy "*" -sS -K "$cfg" -o "$resp" {LOOPBACK_PANEL}/api/users/by-username/default-user\n'
        + "python3 - \"$resp\" <<'PY'\n"
        "import json, sys\n"
        "data = json.load(open(sys.argv[1], encoding='utf-8'))\n"
        "user = data.get('response', data) if isinstance(data, dict) else {}\n"
        "if isinstance(user, list) and user:\n"
        "    user = user[0]\n"
        "user = user if isinstance(user, dict) else {}\n"
        "short = user.get('shortUuid') or ''\n"
        "print(f'short_uuid_length={len(short)}')\n"
        "print(f'username_present={bool(user.get(\"username\"))}')\n"
        "PY\n"
    )


# ---------------------------------------------------------------------- cases
def required_subscription_hosts(product: AioProduct) -> Set[str]:
    """The names the served subscription must dial, from the topology's own nodes."""
    domains = product.require_installed().subscription_domains()
    return set(domains.get("required_hosts") or set())


def _require_mihomo_reaches_nodes(
    case_id: str, mihomo: Dict[str, Any], product: AioProduct,
    endpoints: Optional[List[Dict[str, Any]]] = None,
) -> Set[str]:
    """Every node of the run has to be a server in the served YAML.

    The endpoints are read from the probe's allow-listed fields, and the missing
    names are what the case reports. ``endpoints`` lets a probe replay the same
    assertion over the facts a dropped guard would produce: the allow-list is
    what keeps ``server`` in the output, so an endpoint set without it must
    fail here — otherwise this assertion is green for any subscription at all.
    """
    entries = mihomo.get("proxy_endpoints") if endpoints is None else endpoints
    servers = {str(entry.get("server") or "") for entry in entries or []}
    missing = sorted(required_subscription_hosts(product) - servers)
    require(case_id, not missing,
            f"the Mihomo YAML addresses {sorted(servers)} but never "
            f"{', '.join(missing)}, so the client it configures cannot reach that node")
    return servers


def mihomo_reach_probe(
    case_id: str, mihomo: Dict[str, Any], product: AioProduct,
) -> Dict[str, Any]:
    """Apply the reach assertion to the endpoints a dropped allow-list produces."""
    stripped = [
        {key: value for key, value in entry.items() if key != "server"}
        for entry in mihomo.get("proxy_endpoints") or []
    ]
    try:
        _require_mihomo_reaches_nodes(case_id, mihomo, product, endpoints=stripped)
    except AssertionError as error:
        return {
            "mutation": "the proxy allow-list drops `server`",
            "outcome": str(error)[:400],
        }
    raise AssertionError(
        f"{case_id}: the reach assertion accepted endpoints without `server`, so it does "
        "not prove the subscription addresses this run's nodes"
    )


def subscription_protocol_counts(product: AioProduct) -> Dict[str, int]:
    """How many share links each protocol owes, counted from the served inbounds."""
    counts: Dict[str, int] = {}
    for inbound in product.subscription_inbounds():
        protocol = str(inbound.get("subscription_protocol"))
        counts[protocol] = counts.get(protocol, 0) + 1
    return counts


def matrix_expectations(
    product: AioProduct, inbound: Dict[str, Any], node: str = "",
) -> Dict[str, str]:
    """The name, SNI and egress address one matrix tuple has to be served under.

    A tuple names an inbound by transport and security layer, and a cluster
    carries the same layers on both nodes, so the node decides every fact the
    case asserts: the name a share link dials (which also selects the outbound),
    the SNI the inbound presents, and the address the payload has to leave from.
    REALITY dials the node's TLS name and presents its own SNI; the Vision
    inbound is the one that carries the node's Vision name on both sides.
    """
    host = product.require_installed()
    names = host.node_names(node)
    if str(inbound.get("id")) == matrix.VISION_INBOUND:
        return {"server": names["vision"], "sni": names["vision"],
                "source_ip": host.node_data_ip(node)}
    if str(inbound.get("security")) == "reality":
        return {"server": names["dial"], "sni": names["reality"],
                "source_ip": host.node_data_ip(node)}
    return {"server": names["dial"], "sni": names["dial"], "source_ip": host.node_data_ip(node)}


def case_packages(product: AioProduct) -> Dict[str, Any]:
    """AIO-PACKAGES: the operator resolved its documented prerequisites itself."""
    packages = " ".join(REQUIRED_PACKAGES)
    script = (
        f'for pkg in {packages}; do '
        'if dpkg-query -W -f=\'${Status}\' "$pkg" 2>/dev/null | grep -q "install ok installed"; then '
        'printf "installed=%s\\n" "$pkg"; else printf "missing=%s\\n" "$pkg"; fi; done'
    )
    result = product.host_script(script)
    require("AIO-PACKAGES", result.returncode == 0, f"package probe failed: {result.stderr.strip()}")
    installed, missing = [], []
    for line in (result.stdout or "").splitlines():
        key, _, value = line.partition("=")
        if key == "installed":
            installed.append(value.strip())
        elif key == "missing":
            missing.append(value.strip())
    require("AIO-PACKAGES", not missing, f"the operator left prerequisites uninstalled: {', '.join(missing)}")

    probe = r"""set -u
policy=/etc/apt/apt.conf.d/zz-gowave-auto-nginx
dump_before=$(apt-config dump 2>/dev/null)
packages_before=$(dpkg-query -W -f='${binary:Package}=${Version}\n' 2>/dev/null | sha256sum | cut -d' ' -f1)
effective=0
if printf '%s\n' "$dump_before" | grep -q 'APT::Periodic::Enable "1"' &&
   printf '%s\n' "$dump_before" | grep -q 'APT::Periodic::Update-Package-Lists "1"' &&
   printf '%s\n' "$dump_before" | grep -q 'APT::Periodic::Unattended-Upgrade "1"'; then
    effective=1
fi
timers=1
for unit in apt-daily.timer apt-daily-upgrade.timer; do
    systemctl is-enabled --quiet "$unit" || timers=0
    systemctl is-active --quiet "$unit" || timers=0
done
if ! systemctl cat apt-daily.timer 2>/dev/null | grep -q 'OnCalendar=\*-\*-\* 02:30:00' ||
   ! systemctl cat apt-daily-upgrade.timer 2>/dev/null | grep -q 'OnCalendar=\*-\*-\* 02:50:00'; then
    timers=0
fi
if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then :; else timers=0; fi
no_reboot=1
if ! printf '%s\n' "$dump_before" | grep -q 'Unattended-Upgrade::Automatic-Reboot "false"'; then no_reboot=0; fi
origins=0
if printf '%s\n' "$dump_before" | grep -q 'Debian-Security' &&
   printf '%s\n' "$dump_before" | grep -q 'origin=Debian'; then origins=1; fi
# A foreign origin is one the operator configured before this run; preserve it
# in a real file and see the same value in the effective dump.
foreign=/etc/apt/apt.conf.d/51-gowave-e2e-foreign-origin.conf
printf 'Unattended-Upgrade::Origins-Pattern { "origin=ExampleVendor"; };\n' > "$foreign"
apt_dump_foreign=$(apt-config dump 2>/dev/null | grep -c 'origin=ExampleVendor' || true)
rm -f "$foreign"
if [[ "$apt_dump_foreign" -ge 1 ]]; then origins=1; else origins=0; fi

# A symlink planted at the managed policy path is refused before apt touches
# anything; the link target and the package database stay as they were.
backup=$(mktemp -d)
cp -a "$policy" "$backup/policy"
sentinel="$backup/elsewhere.conf"
printf 'operator sentinel\n' > "$sentinel"
sentinel_digest=$(sha256sum "$sentinel" | cut -d' ' -f1)
rm -f "$policy"
ln -s "$sentinel" "$policy"
set +e
python3 /repo/assets/security/managed.py --configure-apt >"$backup/out" 2>"$backup/err"
wrong_rc=$?
set -e
wrong_refused=0
wrong_unchanged=0
if [[ "$wrong_rc" -ne 0 ]] && grep -q 'Unowned project configuration path' "$backup/out" "$backup/err"; then wrong_refused=1; fi
sentinel_intact=0
if [[ "$(sha256sum "$sentinel" | cut -d' ' -f1)" == "$sentinel_digest" ]]; then sentinel_intact=1; fi
rm -f "$policy"
cp -a "$backup/policy" "$policy"
rm -rf "$backup"
if [[ "$sentinel_intact" -eq 1 ]] &&
   [[ "$(apt-config dump 2>/dev/null)" == "$dump_before" ]] &&
   [[ "$(dpkg-query -W -f='${binary:Package}=${Version}\n' 2>/dev/null | sha256sum | cut -d' ' -f1)" == "$packages_before" ]]; then
    wrong_unchanged=1
fi
printf 'apt_policy_effective=%s\n' "$effective"
printf 'apt_update_timers=%s\n' "$timers"
printf 'apt_no_automatic_reboot=%s\n' "$no_reboot"
printf 'apt_foreign_origins_preserved=%s\n' "$origins"
printf 'apt_wrong_link_refused=%s\n' "$wrong_refused"
printf 'apt_wrong_link_left_no_change=%s\n' "$wrong_unchanged"

# Fail2ban is read from the running daemon and its effective configuration,
# and the SSH policy is not rewritten by the product.
fail2ban_active=0
if systemctl is-active --quiet fail2ban.service &&
   systemctl is-enabled --quiet fail2ban.service &&
   fail2ban-client status sshd >/dev/null 2>&1; then fail2ban_active=1; fi
jail=/etc/fail2ban/jail.d/90-gowave-auto-nginx.local
fail2ban_backend=0
if grep -q '^backend = systemd' "$jail" &&
   fail2ban-client status sshd >/dev/null 2>&1; then fail2ban_backend=1; fi
ssh_untouched=1
if grep -q 'GoWave' /etc/ssh/sshd_config 2>/dev/null ||
   ls /etc/ssh/sshd_config.d/*gowave* >/dev/null 2>&1; then ssh_untouched=0; fi
backup2=$(mktemp -d)
cp -a "$jail" "$backup2/jail"
sentinel2="$backup2/elsewhere.conf"
printf 'operator jail sentinel\n' > "$sentinel2"
sentinel2_digest=$(sha256sum "$sentinel2" | cut -d' ' -f1)
rm -f "$jail"
ln -s "$sentinel2" "$jail"
set +e
python3 /repo/assets/security/managed.py --configure-fail2ban >"$backup2/out" 2>"$backup2/err"
jail_wrong_rc=$?
set -e
jail_wrong_refused=0
jail_wrong_unchanged=0
if [[ "$jail_wrong_rc" -ne 0 ]] && grep -q 'Unowned project configuration path' "$backup2/out" "$backup2/err"; then jail_wrong_refused=1; fi
jail_sentinel_intact=0
if [[ "$(sha256sum "$sentinel2" | cut -d' ' -f1)" == "$sentinel2_digest" ]]; then jail_sentinel_intact=1; fi
rm -f "$jail"
cp -a "$backup2/jail" "$jail"
rm -rf "$backup2"
if [[ "$jail_sentinel_intact" -eq 1 ]] && systemctl is-active --quiet fail2ban.service; then jail_wrong_unchanged=1; fi
printf 'fail2ban_active=%s\n' "$fail2ban_active"
printf 'fail2ban_systemd_backend=%s\n' "$fail2ban_backend"
printf 'fail2ban_ssh_policy_untouched=%s\n' "$ssh_untouched"
printf 'fail2ban_wrong_link_refused=%s\n' "$jail_wrong_refused"
printf 'fail2ban_wrong_link_left_no_change=%s\n' "$jail_wrong_unchanged"
exit 0
"""
    apt_result = product.host_script(probe)
    require("AIO-PACKAGES", apt_result.returncode == 0,
            f"the APT policy probe failed: {(apt_result.stderr or apt_result.stdout or '')[-500:]}")
    apt_facts: Dict[str, bool] = {}
    for line in (apt_result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            apt_facts[key.strip()] = value.strip() == "1"
    require("AIO-PACKAGES", apt_facts.get("apt_policy_effective") is True,
            "the installed APT periodic policy is not effective")
    require("AIO-PACKAGES", apt_facts.get("apt_update_timers") is True,
            "the two APT update timers are not enabled with their installed schedule")
    require("AIO-PACKAGES", apt_facts.get("apt_no_automatic_reboot") is True,
            "unattended upgrades may reboot the host without the operator")
    require("AIO-PACKAGES", apt_facts.get("apt_foreign_origins_preserved") is True,
            "an existing origin was not preserved in the effective APT policy")
    require("AIO-PACKAGES", apt_facts.get("apt_wrong_link_refused") is True,
            "a symlink at the managed APT policy path was not refused")
    require("AIO-PACKAGES", apt_facts.get("apt_wrong_link_left_no_change") is True,
            "the refused APT configuration changed the host")
    require("AIO-PACKAGES", apt_facts.get("fail2ban_active") is True,
            "the Fail2ban sshd jail is not active and enabled")
    require("AIO-PACKAGES", apt_facts.get("fail2ban_systemd_backend") is True,
            "the Fail2ban jail does not use the systemd backend")
    require("AIO-PACKAGES", apt_facts.get("fail2ban_ssh_policy_untouched") is True,
            "the product rewrote the SSH policy")
    require("AIO-PACKAGES", apt_facts.get("fail2ban_wrong_link_refused") is True,
            "a symlink at the managed Fail2ban jail path was not refused")
    require("AIO-PACKAGES", apt_facts.get("fail2ban_wrong_link_left_no_change") is True,
            "the refused Fail2ban configuration changed the host")
    return {
        "installed_packages": sorted(installed),
        "missing_packages": missing,
        "apt_policy_effective": apt_facts.get("apt_policy_effective", False),
        "apt_update_timers": apt_facts.get("apt_update_timers", False),
        "apt_no_automatic_reboot": apt_facts.get("apt_no_automatic_reboot", False),
        "apt_foreign_origins_preserved": apt_facts.get("apt_foreign_origins_preserved", False),
        "apt_wrong_link_refused": apt_facts.get("apt_wrong_link_refused", False),
        "apt_wrong_link_left_no_change": apt_facts.get("apt_wrong_link_left_no_change", False),
        "fail2ban_active": apt_facts.get("fail2ban_active", False),
        "fail2ban_systemd_backend": apt_facts.get("fail2ban_systemd_backend", False),
        "fail2ban_ssh_policy_untouched": apt_facts.get("fail2ban_ssh_policy_untouched", False),
        "fail2ban_wrong_link_refused": apt_facts.get("fail2ban_wrong_link_refused", False),
        "fail2ban_wrong_link_left_no_change": apt_facts.get("fail2ban_wrong_link_left_no_change", False),
    }


def case_services(product: AioProduct) -> Dict[str, Any]:
    """AIO-04: the declared units are active and the expected sockets are open."""
    units = " ".join(UNITS)
    script = (
        f"systemctl is-active {units} || true\n"
        "echo ---\n"
        "ss -H -ltn || true"
    )
    result = product.host_script(script)
    require("AIO-04", result.returncode == 0, f"service probe failed: {result.stderr.strip()}")
    active_part, _, sockets_part = (result.stdout or "").partition("---")
    states = dict(zip(UNITS, active_part.split()))
    not_active = sorted(name for name in UNITS if states.get(name) != "active")
    require("AIO-04", not not_active, f"units are not active: {', '.join(f'{n}={states.get(n)}' for n in not_active)}")

    listeners = [line.split() for line in sockets_part.strip().splitlines() if line.strip()]
    addresses = [fields[3] for fields in listeners if len(fields) >= 4]
    require("AIO-04", any(addr.startswith("127.0.0.1:3000") for addr in addresses),
            f"Panel is not listening on 127.0.0.1:3000: {addresses}")
    require("AIO-04", any(addr.endswith(":3002") for addr in addresses),
            f"the local Node is not listening on 3002: {addresses}")
    require("AIO-04", any(addr.endswith(":443") and not addr.startswith("127.0.0.1") for addr in addresses),
            f"NGINX is not listening publicly on 443: {addresses}")

    # The in-panel update helper is provisioned by the installer itself: a
    # private runtime directory for the Panel, both units, an armed path unit,
    # and no upstream sandbox drop-in until the first in-panel update runs.
    helper_script = (
        f"stat -c '%U %a' {UPDATE_RUNTIME_DIR} 2>/dev/null || echo 'runtime-dir missing'\n"
        "echo ---\n"
        f"test -f {UPDATE_UNIT} && echo present || echo missing\n"
        f"test -f {UPDATE_PATH_UNIT} && echo present || echo missing\n"
        "echo ---\n"
        "systemctl is-enabled gowave-update.path 2>/dev/null || true\n"
        "systemctl is-active gowave-update.path 2>/dev/null || true\n"
        "echo ---\n"
        f"test -e {UNPRIVILEGED_DROPIN} && echo present || echo absent"
    )
    helper = product.host_script(helper_script)
    require("AIO-04", helper.returncode == 0, f"update helper probe failed: {helper.stderr.strip()}")
    helper_parts = (helper.stdout or "").split("---")
    require("AIO-04", len(helper_parts) == 4, f"update helper probe was truncated: {helper.stdout!r}")
    runtime_stat, unit_stat, state_stat, dropin_stat = (part.strip() for part in helper_parts)

    runtime_owner, _, runtime_mode = runtime_stat.partition(" ")
    require("AIO-04", runtime_owner == "gowave",
            f"{UPDATE_RUNTIME_DIR} is not owned by the service account: {runtime_stat!r}")
    require("AIO-04", runtime_mode == "700",
            f"{UPDATE_RUNTIME_DIR} mode is {runtime_mode!r}, expected 700")
    unit_states = unit_stat.splitlines()
    require("AIO-04", unit_states.count("present") == 2,
            f"update helper units are missing: {unit_states}")
    path_states = state_stat.splitlines()
    require("AIO-04", path_states[:1] == ["enabled"],
            f"gowave-update.path is not enabled: {path_states}")
    require("AIO-04", path_states[1:2] == ["active"],
            f"gowave-update.path is not active: {path_states}")
    require("AIO-04", dropin_stat == "absent",
            f"the installation created {UNPRIVILEGED_DROPIN}")

    return {
        "units": states,
        "listeners": sorted(addresses),
        # What the install saw while the Node was starting, beside the final
        # state above: the port is denied before the listener exists, not after.
        "prestart_policy": getattr(product, "prestart_window", {}),
        "update_helper": {
            "runtime_owner": runtime_owner,
            "runtime_mode": runtime_mode,
            "units": unit_states,
            "path_enabled": path_states[:1],
            "path_active": path_states[1:2],
            "unprivileged_dropin": dropin_stat,
        },
    }


def case_panel_policy(product: AioProduct) -> Dict[str, Any]:
    result = product.host_script(panel_policy_command("/repo"), timeout=30)
    require("AIO-06", result.returncode == 0, f"Panel policy probe failed: {result.stderr.strip()}")
    panel_policy = dict(line.split("=", 1) for line in result.stdout.splitlines())
    require("AIO-06", panel_policy.get("HealthHTTP") == "200" and bool(panel_policy.get("InvocationID")),
            "Panel policy probe did not identify a healthy invocation")
    return {"panel_policy": panel_policy}


def case_panel_ready(product: AioProduct) -> Dict[str, Any]:
    """AIO-01: the Panel answers an authenticated call, and HTTPS serves it over 443."""
    loopback = product.host_script(panel_probe_script())
    require("AIO-01", loopback.returncode == 0, f"loopback API probe failed: {loopback.stderr.strip()}")
    values = _parse_key_values(loopback.stdout or "")
    require("AIO-01", values.get("login") == "200", f"login returned {values.get('login')!r}")
    require("AIO-01", values.get("api") == "200", f"authenticated /api/nodes returned {values.get('api')!r}")
    require("AIO-01", int(values.get("token_length") or 0) > 0, "login returned an empty access token")

    host = product.require_installed()
    probe = host.client_http(
        product.dashboard_url(),
        expect_status=200,
        expect_san=[host.panel_domain],
        timeout=30,
    )
    require("AIO-01", probe["returncode"] == 0, f"HTTPS panel probe failed from the client: {probe['probe'].get('error')}")
    peer = probe["probe"].get("peer") or {}
    require("AIO-01", str(peer.get("tls_version", "")).startswith("TLSv1.3"),
            f"public HTTPS did not negotiate TLS 1.3: {peer.get('tls_version')!r}")
    return {
        "loopback_login": values.get("login"),
        "loopback_api": values.get("api"),
        "public_status": probe["probe"].get("status"),
        "public_tls": peer.get("tls_version"),
        "public_san": peer.get("san"),
    }


def case_credentials(product: AioProduct) -> Dict[str, Any]:
    """AIO-03: check both documents and exercise each token against the local Panel."""
    facts = credential_documents(product, "AIO-03")
    return {
        "owner": "root" if facts["owner"] == 0 else "unknown",
        "mode": facts["mode"],
        "has_admin_username": facts["has_admin_username"],
        "has_admin_password": facts["has_admin_password"],
        "has_scoped_api_token": "SCOPED_API_TOKEN" in facts["fields"],
        "has_management_api_token": "MANAGEMENT_API_TOKEN" in facts["fields"],
        "has_short_uuid_key": "SHORT_UUID" in facts["fields"],
    }


def case_tls_and_identity(product: AioProduct) -> Dict[str, Any]:
    """AIO-05: both lineages are valid for their SANs, and shortUuid comes from the API."""
    host = product.require_installed()
    domains = [host.panel_domain, host.reality_domain]
    checks = []
    for domain in domains:
        live = f"{LETSENCRYPT_ROOT}/{domain}"
        # -checkhost is SAN-aware; verify against the run CA proves the chain is
        # the fixture directory's, not a self-signed or staged replacement.
        script = (
            f"openssl x509 -in {live}/cert.pem -noout -checkhost {domain}; "
            f"openssl x509 -in {live}/cert.pem -noout -checkend 86400; "
            f"openssl verify -CAfile {topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME} "
            f"-untrusted {live}/fullchain.pem {live}/cert.pem"
        )
        result = product.host_script(script)
        checks.append({"domain": domain, "returncode": result.returncode,
                       "stdout": (result.stdout or "").strip(), "stderr": (result.stderr or "").strip()})
        require("AIO-05", result.returncode == 0,
                f"certificate lineage for {domain} failed verification: {(result.stdout + result.stderr).strip()}")

    identity = product.host_script(identity_probe_script())
    require("AIO-05", identity.returncode == 0, f"identity probe failed: {identity.stderr.strip()}")
    values = _parse_key_values(identity.stdout or "")
    require("AIO-05", int(values.get("short_uuid_length") or 0) > 0,
            "the default user has no shortUuid from the Panel API")
    # grep returns 1 only when both documents were readable and neither matched.
    key_probe = product.host_script(
        f"grep -s '^SHORT_UUID=' {CREDENTIALS_FILE} {SERVICE_CREDENTIALS_FILE} >/dev/null"
    )
    require("AIO-05", key_probe.returncode == 1,
            "a credential document is unreadable or carries a SHORT_UUID key")
    return {
        "lineages": checks,
        "short_uuid_length": values.get("short_uuid_length"),
        "short_uuid_source": "api",
        "credentials_short_uuid_key": False,
    }


def case_tls_ca_bundle(product: AioProduct) -> Dict[str, Any]:
    """AIO-02: the install's TLS/SNI probe trusts the per-run bundle and nothing else.

    The assertion is about the decision the *installer* made, so the probe under
    test is the product's own function, sliced at run time out of the
    `gowave-auto.sh` the install dispatched (`/repo` is the same tree, mounted
    read-only) rather than re-implemented here. Five legs then ask what decides
    that decision: the fixture root succeeds, a foreign root does not, an absent
    path and a symlink are refused before any handshake, the same probe with the
    bundle removed from its environment rejects the served lineage (so the
    per-run root was supplied per run and not installed where the host trusts it
    globally), and the probe leaves nothing behind.
    """
    host = product.require_installed()
    domain = host.panel_domain
    ca_file = f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}"
    setup = (
        TLS_CA_PROBE_SETUP
        .replace("PROBE_DIR_PLACEHOLDER", TLS_CA_PROBE_DIR)
        .replace("BODY_PLACEHOLDER", TLS_CA_PROBE_BODY)
        .replace("SCRIPT_PLACEHOLDER", TLS_CA_PROBE_SCRIPT)
        .replace("FOREIGN_ROOT_PLACEHOLDER", TLS_CA_FOREIGN_ROOT)
        .replace("FOREIGN_KEY_PLACEHOLDER", TLS_CA_FOREIGN_KEY)
    )
    prepared = product.host_script(setup)
    detail = (prepared.stderr or prepared.stdout or "").strip()[-2000:]
    require(TLS_CA_CASE_ID, prepared.returncode == 0,
            f"the probe could not be sliced out of the installer: {detail}")
    lines = (prepared.stdout or "").split()
    digest = lines[0] if lines else ""
    functions = lines[1] if len(lines) > 1 else ""
    stray = lines[2] if len(lines) > 2 else ""
    require(TLS_CA_CASE_ID, len(digest) == 64, f"the installer's digest was not read: {lines}")
    require(TLS_CA_CASE_ID, functions == "1",
            f"the slice carries {functions} definitions of verify_public_tls_sni, not one")
    # The slice ends at the next function: a stray `acquire_lock` body would mean
    # the markers moved and the probe under test is not the installer's.
    require(TLS_CA_CASE_ID, stray in ("", "0"), f"the slice ran past its end ({stray})")
    try:
        foreign = product.host_script(
            "openssl req -x509 -newkey rsa:2048 -nodes -days 2 "
            "-subj /CN=gowave-e2e-foreign-root "
            f"-keyout {TLS_CA_FOREIGN_KEY} -out {TLS_CA_FOREIGN_ROOT} 2>/dev/null && "
            f"sha256sum {TLS_CA_FOREIGN_ROOT}"
        )
        require(TLS_CA_CASE_ID, foreign.returncode == 0,
                "a foreign root could not be created: "
                f"{(foreign.stderr or foreign.stdout or '').strip()[-500:]}")

        anchor = _tls_ca_leg(product, domain, ca_file)
        require(TLS_CA_CASE_ID, anchor["status"] == 0,
                "the install's probe rejected the per-run bundle: "
                f"{anchor['output'][-600:]}")

        untrusted = _tls_ca_leg(product, domain, TLS_CA_FOREIGN_ROOT)
        require(TLS_CA_CASE_ID, untrusted["status"] != 0,
                "the install's probe accepted a certificate no foreign root issued")
        require(TLS_CA_CASE_ID,
                any(marker in untrusted["output"] for marker in TLS_CA_FAILURE_MARKERS),
                "the foreign root failed for a reason other than the chain: "
                f"{untrusted['output'][-600:]}")

        missing = _tls_ca_leg(product, domain, TLS_CA_PROBE_DIR + "/absent.pem")
        require(TLS_CA_CASE_ID, missing["status"] != 0,
                "a bundle path that does not exist was accepted")
        require(TLS_CA_CASE_ID, TLS_CA_REFUSAL in missing["output"],
                f"an absent bundle was not refused as such: {missing['output'][-600:]}")

        linked = product.host_script(f"ln -sfn {ca_file} {TLS_CA_SYMLINK}")
        require(TLS_CA_CASE_ID, linked.returncode == 0,
                f"the symlink leg could not be set up: {(linked.stderr or '').strip()[-300:]}")
        symlink = _tls_ca_leg(product, domain, TLS_CA_SYMLINK)
        require(TLS_CA_CASE_ID, symlink["status"] != 0,
                "a bundle that is a symlink was accepted")
        require(TLS_CA_CASE_ID, TLS_CA_REFUSAL in symlink["output"],
                f"a symlinked bundle was not refused as such: {symlink['output'][-600:]}")

        store = _tls_ca_leg(product, domain, None)
        require(TLS_CA_CASE_ID, store["status"] != 0,
                "the install's probe verified the lineage without the per-run bundle, "
                "so the fixture root reached the global trust store instead of being "
                "supplied per run")
        require(TLS_CA_CASE_ID,
                any(marker in store["output"] for marker in TLS_CA_FAILURE_MARKERS),
                "the default trust path failed for a reason other than the chain: "
                f"{store['output'][-600:]}")

        leftovers = product.host_script(
            "ls -1d /tmp/gowave-tls-sni.* 2>/dev/null | wc -l"
        )
        scratch = (leftovers.stdout or "").strip()
        require(TLS_CA_CASE_ID, leftovers.returncode == 0 and scratch == "0",
                f"the probe left {scratch} scratch directories behind")
    finally:
        product.host_script(f"rm -rf {TLS_CA_PROBE_DIR}")
    removed = product.host_script(f"test ! -e {TLS_CA_PROBE_DIR} && echo removed")
    require(TLS_CA_CASE_ID, (removed.stdout or "").strip() == "removed",
            "the foreign root and the sliced probe were left on the host")
    return {
        "installer_sha256": digest,
        "install_ca_file": ca_file,
        "run_ca_status": anchor["status"],
        "foreign_ca_status": untrusted["status"],
        "foreign_ca_is_a_chain_error": any(
            marker in untrusted["output"] for marker in TLS_CA_FAILURE_MARKERS),
        "absent_ca_status": missing["status"],
        "symlink_ca_status": symlink["status"],
        "default_trust_status": store["status"],
        "default_trust_anchors_lineage": store["status"] == 0,
        "scratch_leftovers": scratch,
        "probe_removed": True,
    }


def _tls_ca_leg(product: AioProduct, domain: str,
                ca_file: Optional[str]) -> Dict[str, Any]:
    """Run the product's probe once with one bundle, as the install does.

    ``ca_file=None`` is the install's fallback. The variable has to be removed
    rather than left out: the target is created with the install environment,
    so ``GOWAVE_TLS_CA_FILE`` is part of the container's own configuration and
    every ``podman exec`` inherits it. Omitting it here would silently re-run
    the anchored leg and call the result a store check.
    """
    inner = (
        f"source {TLS_CA_PROBE_SCRIPT} && "
        f"verify_public_tls_sni {shlex.quote(domain)} 127.0.0.1:443 {TLS_CA_ATTEMPTS}"
    )
    command = f"bash -c {shlex.quote(inner)}"
    if ca_file is None:
        script = f"env -u GOWAVE_TLS_CA_FILE {command}"
    else:
        script = f"GOWAVE_TLS_CA_FILE={shlex.quote(ca_file)} {command}"
    result = product.host_script(script)
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    return {"status": result.returncode, "output": output}


def case_tls_surface(product: AioProduct) -> Dict[str, Any]:
    """TLS-01: an independent client validates the certificate the host serves.

    AIO-05 reads the lineage on disk; this case asks the client, which is the
    only vantage point that can tell what the public handshake actually presents. The
    certificate has to cover exactly the name it is served for, sit inside its
    validity window, chain to the run CA, and negotiate TLS 1.3 — while a client
    pinned to TLS 1.1 is refused and the same call without the run CA fails as a
    chain error.
    """
    return tls_surface_contract(
        product, TLS_CASE_ID, "the All-in-One host", PANEL_DOMAIN, 200,
        path=product.dashboard_path(),
    )


def _panel_facts(product: AioProduct, case_id: str, scope: str) -> Dict[str, Any]:
    """Run the host-side probe and return its facts; comparisons stay here."""
    return panel_probe(product, case_id, scope)


def panel_probe(product: AioProduct, case_id: str, scope: str, extra: str = "") -> Dict[str, Any]:
    """Run any panel_surface scope on the host, with optional trailing arguments."""
    arguments = f"--scope {scope}"
    if extra:
        arguments += f" {extra}"
    result = product.host_script(f"python3 {PANEL_SURFACE_SCRIPT} {arguments}")
    require(
        case_id,
        result.returncode == 0,
        f"the Panel probe exited {result.returncode}: "
        f"{(result.stderr or result.stdout or '').strip()[-2000:]}",
    )
    try:
        return json.loads(result.stdout or "")
    except json.JSONDecodeError:
        require(case_id, False, f"the Panel probe did not print JSON: {(result.stdout or '')[:400]}")
        return {}


# The add-node refusal case runs the operator's flow on a host that runs no
# Panel. The wizard asks nothing on stdin: a prompt would hang instead of
# refusing, so the empty input is part of the probe rather than a driver detail.
# The sentence is read in English because the probe pins the language.
ADD_NODE_NO_PANEL_REFUSAL = "Nodes are added only from the Panel server"


def clean_host_add_node_refusal(product: Any, case_id: str, label: str) -> Dict[str, Any]:
    """Run the real add-node wizard on a disposable clean host with no Panel.

    Nothing is overridden: ``detect_local_panel`` reads the real systemd state
    of the clean host, and the mutation boundary is observed with ``strace``
    rather than by replacing ``cmd_node``. The refusal must print the real
    sentence, exit nonzero, execute neither ``ssh`` nor ``gowave-node-auto.sh``,
    and leave no GoWave path or unit behind.
    """
    import base64
    import subprocess
    import tempfile
    from pathlib import Path
    from tools.podman_e2e import environment_gate

    with tempfile.TemporaryDirectory(prefix="gowave-add-node-refusal-") as directory:
        archive = Path(directory) / "product.tar.gz"
        subprocess.run(
            ["tar", "-C", str(REPO_ROOT), "-czf", str(archive),
             "gowave-auto.sh", "modules", "assets"],
            check=True, timeout=120,
        )
        with environment_gate._gate_host(product, case_id, label) as gate:
            prepared = gate.ssh.run(
                "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 strace",
                timeout=600,
            )
            require(case_id, prepared.returncode == 0,
                    f"the clean host could not install python3/strace: "
                    f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
            copied = gate.ssh.copy_to_remote(archive, "/tmp/product.tar.gz", timeout=120)
            require(case_id, copied.returncode == 0,
                    f"the product tree could not be copied: "
                    f"{(copied.stderr or copied.stdout or '')[-400:]}")
            extracted = gate.ssh.run(
                "set -Eeuo pipefail; rm -rf /tmp/gowave-product; "
                "mkdir -p /tmp/gowave-product; "
                "tar -C /tmp/gowave-product -xzf /tmp/product.tar.gz; "
                "rm -f /tmp/product.tar.gz",
                timeout=120,
            )
            require(case_id, extracted.returncode == 0,
                    f"the product tree could not be extracted: "
                    f"{(extracted.stderr or extracted.stdout or '')[-400:]}")
            driver = r"""set -u
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd /tmp/gowave-product
GOWAVE_WIZARD_LANG=en strace -f -e trace=execve -o "$work/wizard.trace" \
    bash -c 'source /tmp/gowave-product/gowave-auto.sh; trap - ERR; set +e; wizard_add_node_to_panel < /dev/null; rc=$?; printf "GOWAVE_WIZARD_EXIT=%d\n" "$rc"; exit $rc' \
    > "$work/out" 2> "$work/err"
rc=$?
cat "$work/out" "$work/err" > "$work/combined"
printf 'wizard_returncode=%s\n' "$rc"
printf 'refusal_reported=%s\n' "$(grep -qF 'Nodes are added only from the Panel server' "$work/combined" && echo 1 || echo 0)"
printf 'mutation_boundary_reached=%s\n' "$(grep -qE 'execve\("[^"]*(/ssh"|gowave-node-auto\.sh)' "$work/wizard.trace" && echo 1 || echo 0)"
printf 'clean_host_untouched=%s\n' "$([[ ! -e /opt/gowave && ! -e /etc/gowave && ! -e /var/lib/gowave-auto-nginx && ! -e /etc/systemd/system/gowave-node.service ]] && echo 1 || echo 0)"
printf 'output_tail=%s\n' "$(tail -c 2000 "$work/combined" | base64 -w0)"
exit 0
"""
            result = gate.ssh.run("bash -s", input_data=driver, timeout=300)
    require(case_id, result.returncode == 0,
            f"the refusal probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-400:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    output_tail = ""
    if values.get("output_tail"):
        try:
            output_tail = base64.b64decode(values["output_tail"]).decode("utf-8", "replace")
        except Exception:
            output_tail = ""
    return {
        "refusal_reported": values.get("refusal_reported") == "1",
        "wizard_returncode": int(values.get("wizard_returncode") or 0),
        "mutation_boundary_reached": values.get("mutation_boundary_reached") == "1",
        "clean_host_untouched": values.get("clean_host_untouched") == "1",
        "output_tail": output_tail,
    }


def case_panel_auth(product: AioProduct) -> Dict[str, Any]:
    """AIO-AUTH: the documented admin login opens the real, consistent read surface.

    The inventory is read entirely through the API, so a case cannot be satisfied
    by a file the operator wrote next to it: the node's active inbounds, the
    profile that declares them, the squad that grants them, and the hosts that
    publish them must all describe the same set.
    """
    facts = _panel_facts(product, "AIO-AUTH", "surface")
    login = facts.get("login") or {}
    require("AIO-AUTH", login.get("status") == 200, f"admin login returned {login.get('status')!r}")
    require("AIO-AUTH", login.get("token_present"), "admin login returned no access token")

    surface = facts.get("surface") or {}
    # The read surface is only "authenticated" if the same call is refused
    # without the token.
    anonymous = surface.get("unauthenticated_nodes_status")
    require("AIO-AUTH", anonymous in (401, 403),
            f"an anonymous /api/nodes call returned {anonymous!r} instead of being refused")

    nodes = surface.get("nodes") or {}
    require("AIO-AUTH", nodes.get("status") == 200, f"/api/nodes returned {nodes.get('status')!r}")
    require("AIO-AUTH", nodes.get("count") == 1,
            f"the Panel reports {nodes.get('count')!r} nodes instead of the one local node")
    require("AIO-AUTH", nodes.get("inbound_count") == product.inbound_count,
            f"the local node exposes {nodes.get('inbound_count')!r} active inbounds, "
            f"expected {product.inbound_count}")
    require("AIO-AUTH", bool(nodes.get("inbound_digest")),
            "the local node reported no active inbound identifiers")

    profiles = surface.get("profiles") or {}
    require("AIO-AUTH", profiles.get("status") == 200,
            f"/api/config-profiles returned {profiles.get('status')!r}")
    require("AIO-AUTH", profiles.get("count") == 1,
            f"the Panel reports {profiles.get('count')!r} config profiles instead of one")
    require("AIO-AUTH", profiles.get("inbound_count") == product.inbound_count,
            f"the config profile declares {profiles.get('inbound_count')!r} inbounds, "
            f"expected {product.inbound_count}")
    require("AIO-AUTH", profiles.get("inbound_digest") == nodes.get("inbound_digest"),
            "the config profile and the node disagree on which inbounds are active")

    squads = surface.get("squads") or {}
    require("AIO-AUTH", squads.get("status") == 200,
            f"/api/internal-squads returned {squads.get('status')!r}")
    require("AIO-AUTH", squads.get("mvp_present"),
            "the Panel has no 'Default MVP Squad' to grant the profile's inbounds")
    require("AIO-AUTH", squads.get("mvp_inbound_digest") == profiles.get("inbound_digest"),
            "the default squad does not carry exactly the profile's inbounds")

    hosts = surface.get("hosts") or {}
    require("AIO-AUTH", hosts.get("status") == 200, f"/api/hosts returned {hosts.get('status')!r}")
    require("AIO-AUTH", hosts.get("count") == product.inbound_count,
            f"the Panel publishes {hosts.get('count')!r} hosts, expected one per inbound "
            f"({product.inbound_count})")
    require("AIO-AUTH", hosts.get("inbound_digest") == profiles.get("inbound_digest"),
            "the published hosts do not cover exactly the profile's inbounds")

    tokens = surface.get("tokens") or {}
    require("AIO-AUTH", tokens.get("status") == 200 and tokens.get("count") == 2,
            "the Panel did not report exactly two service tokens")
    default_user = surface.get("default_user") or {}
    require("AIO-AUTH", default_user.get("status") == 200,
            f"/api/users/by-username/default-user returned {default_user.get('status')!r}")
    require("AIO-AUTH", int(default_user.get("short_uuid_length") or 0) > 0,
            "the default user has no shortUuid in the API")

    return {
        "login_status": login.get("status"),
        "token_length": login.get("token_length"),
        "unauthenticated_nodes_status": anonymous,
        "node_count": nodes.get("count"),
        "node_connected_count": nodes.get("connected_count"),
        "node_inbound_count": nodes.get("inbound_count"),
        "inbound_digest": nodes.get("inbound_digest"),
        "inbound_types": ",".join(nodes.get("inbound_types") or []),
        "inbound_ports": ",".join(nodes.get("inbound_ports") or []),
        "profile_count": profiles.get("count"),
        "profile_inbound_tags": ",".join(profiles.get("inbound_tags") or []),
        "squad_count": squads.get("count"),
        "squad_inbound_count": squads.get("mvp_inbound_count"),
        "host_count": hosts.get("count"),
        "host_fingerprints": ",".join(hosts.get("fingerprints") or []),
        "host_security_layers": ",".join(hosts.get("security_layers") or []),
        "default_user_short_uuid_length": default_user.get("short_uuid_length"),
    }


def case_panel_auth_negative(product: AioProduct) -> Dict[str, Any]:
    """AIO-AUTH-NEG: the Panel refuses what it did not issue, and keeps serving.

    The four credentials are one sentence each in the middleware: a token the
    Panel did not sign, one that was signed and has expired, one that declares
    no signature at all, and one whose signature and expiry are both good but
    whose `uuid` names no administrator. A case that only sent garbage would
    pass on the first clause alone, so every variant is a copy of the real token
    that fails exactly one — and the real token reads the same route before and
    after, which is what makes "refused" different from "refuses everything".
    """
    facts = panel_probe(product, AUTH_NEGATIVE_CASE_ID, "auth-negative")
    negative = facts.get("auth_negative") or {}
    require(AUTH_NEGATIVE_CASE_ID, negative.get("claims_present"),
            "the token the Panel issued carries no readable claims, so the variants "
            "could not be faithful copies of it")
    require(AUTH_NEGATIVE_CASE_ID, negative.get("role") == "ADMIN",
            f"the issued token names the role {negative.get('role')!r} instead of ADMIN")
    require(AUTH_NEGATIVE_CASE_ID, negative.get("signing_key_present"),
            "APP_SECRET is absent or shorter than the Panel's own 32-character floor, so the "
            "expired variant would not carry the Panel's signature")
    require(AUTH_NEGATIVE_CASE_ID, negative.get("control_before") == 200,
            f"the issued token read /api/nodes as {negative.get('control_before')!r} "
            "before the refusals, so a refusal below would prove nothing")
    refusals = negative.get("refusals") or {}
    for name in ("expired", "forged", "unsigned", "unknown-admin"):
        entry = refusals.get(name) or {}
        require(AUTH_NEGATIVE_CASE_ID, entry.get("status") == 401,
                f"the {name} token read /api/nodes as {entry.get('status')!r} instead of "
                f"being refused with 401")
        require(AUTH_NEGATIVE_CASE_ID, entry.get("error") == "Unauthorized",
                f"the {name} token was refused with {entry.get('error')!r} instead of "
                "the Panel's own Unauthorized body")
    require(AUTH_NEGATIVE_CASE_ID, negative.get("control_after") == 200,
            f"the issued token read /api/nodes as {negative.get('control_after')!r} after the "
            "refusals, so the Panel stopped serving the credential it issued")
    return {
        "control_before": negative.get("control_before"),
        "control_after": negative.get("control_after"),
        "signing_key_present": negative.get("signing_key_present"),
        "refusals": {
            name: {
                "status": (refusals.get(name) or {}).get("status"),
                "error": (refusals.get(name) or {}).get("error"),
                "verdict": "PASS",
            }
            for name in ("expired", "forged", "unsigned", "unknown-admin")
        },
    }


def case_panel_api_client_trust(product: AioProduct) -> Dict[str, Any]:
    """APIC-01: the controller's Panel client trusts the run bundle and nothing else.

    Four clauses, one probe. The bundle logs in over the Panel's public name —
    and a context with no anchor at all is refused, so the success came from
    that file rather than from a store the image happened to carry. The same
    bundle naming an address the certificate does not carry is refused, which is
    hostname verification being on rather than being configured on. The bound is
    set to a value neither the client nor the parser defaults to, so a literal
    that happened to agree today would be caught rather than confirmed. And the
    two sources are read for a bypass: an ``allowInsecure`` or a
    ``check_hostname = False`` added to either makes the first three clauses
    describe a client nobody ships.
    """
    host = product.require_installed()
    ca_file = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
    script = (
        f"API_TIMEOUT={PANEL_API_CLIENT_TIMEOUT_SECONDS} python3 {PANEL_SURFACE_SCRIPT} "
        f"--scope api-client --edge-base https://{host.panel_domain} --ca {ca_file}"
    )
    facts = product._probe_json(
        PANEL_API_CLIENT_CASE_ID, "the Panel API client probe", product.host_script(script),
    ).get("api_client") or {}

    require(PANEL_API_CLIENT_CASE_ID, facts.get("verify_mode") == "CERT_REQUIRED",
            f"the context built from the run bundle verifies in {facts.get('verify_mode')!r} "
            "instead of CERT_REQUIRED")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("hostname_verification") is True,
            "the context built from the run bundle does not check the hostname")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("bundle_login") == "accepted",
            f"the client could not log in through the run bundle: it reported "
            f"{facts.get('bundle_login')!r}")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("nodes", 0) >= 0,
            f"the authenticated client read {facts.get('nodes')!r} nodes instead of a list")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("empty_store_login") != "accepted",
            "the client logged in through a context with no trust anchor, so the bundle is not "
            "what made the first login work")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("hostname_mismatch_login") != "accepted",
            "the client accepted a certificate that names a different host, so hostname "
            "verification is configured off")
    require(PANEL_API_CLIENT_CASE_ID,
            facts.get("timeout_used") == PANEL_API_CLIENT_TIMEOUT_SECONDS,
            f"the client used a {facts.get('timeout_used')!r} second bound while API_TIMEOUT was "
            f"{PANEL_API_CLIENT_TIMEOUT_SECONDS}")
    require(PANEL_API_CLIENT_CASE_ID,
            facts.get("timeout_configured") == PANEL_API_CLIENT_TIMEOUT_SECONDS,
            f"API_TIMEOUT parsed as {facts.get('timeout_configured')!r} instead of "
            f"{PANEL_API_CLIENT_TIMEOUT_SECONDS}, so the bound above was not the configured one")
    require(PANEL_API_CLIENT_CASE_ID,
            facts.get("production_default_timeout") == PANEL_API_CLIENT_TIMEOUT_SECONDS,
            "a caller that omits the optional timeout did not inherit API_TIMEOUT: it got "
            f"{facts.get('production_default_timeout')!r}")
    require(PANEL_API_CLIENT_CASE_ID, facts.get("production_default_context") is True,
            "a caller that omits the optional context did not get the default one")
    require(PANEL_API_CLIENT_CASE_ID, not facts.get("bypass_tokens"),
            "a trust bypass reached the shipped sources: " + ", ".join(facts.get("bypass_tokens") or []))
    return {
        "bundle_login": facts.get("bundle_login"),
        "empty_store_login": facts.get("empty_store_login"),
        "hostname_mismatch_login": facts.get("hostname_mismatch_login"),
        "hostname_verification": facts.get("hostname_verification"),
        "nodes": facts.get("nodes"),
        "production_default_timeout": facts.get("production_default_timeout"),
        "production_default_context": facts.get("production_default_context"),
        "request_timeout_configured": facts.get("timeout_configured"),
        "request_timeout_used": facts.get("timeout_used"),
        "system_store_login": facts.get("system_store_login"),
        "verify_mode": facts.get("verify_mode"),
        "bypass_tokens": len(facts.get("bypass_tokens") or []),
    }


def credential_documents(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Validate on the host. Only RED-01 needs the actual documents in memory."""
    script = f"""python3 - <<'PY'
{NOTE_READER}
import json, stat
from modules.panel_access import verify_pair
from modules.panel_credentials import local_origin, read_document, read_service, service_text, note_text

note, info = read_document(Path('{CREDENTIALS_FILE}'))
path = Path('{SERVICE_CREDENTIALS_FILE}')
origin = local_origin(path.parent / 'state.json', '{LOOPBACK_PANEL}')
values, service_info = read_service(origin, path)
service, _ = read_document(path)
url = note.splitlines()[1].partition(': ')[2]
if service != service_text(values, origin) or not any(
        note == note_text(lang, url, username, password) for lang in ('ru', 'en')):
    raise SystemExit('unexpected credential document content')
if not all(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o600
           for s in (info, service_info)):
    raise SystemExit('unsafe credential file')
if set(values) != set({SERVICE_FIELDS!r}) or not all(values.values()):
    raise SystemExit('unexpected service fields')
tokens = [values['MANAGEMENT_API_TOKEN'], values['SCOPED_API_TOKEN']]
if not username or not password or password in service or len(set(tokens)) != 2 or any(t in note for t in tokens):
    raise SystemExit('invalid credential separation')
verify_pair(values)
facts = dict(owner=info.st_uid, mode=format(stat.S_IMODE(info.st_mode), 'o'), fields=list(values),
             has_admin_username=bool(username), has_admin_password=bool(password))
if {case_id == REDACTION_CASE_ID!r}:
    facts.update(body=note.replace(url, '[REDACTED]').replace(username, '[REDACTED]') + '\\n' +
                 ''.join(key + '=' + (value if value in tokens else '[REDACTED]') + '\\n' for key, value in values.items()),
                 secrets=[password, *tokens],
                 labels=[line.partition(': ')[0] for line in note.splitlines()[1:4]])
print(json.dumps(facts))
PY"""
    result = product.host_script(script)
    require(case_id, result.returncode == 0,
            "credential document validation or live service token check failed")
    return json.loads(result.stdout)


def case_service_access(product: AioProduct) -> Dict[str, Any]:
    script = r'''set -Eeuo pipefail
cd /repo
python3 -B - <<'PY'
import json, os, socket, subprocess, tempfile, threading
from pathlib import Path
from modules.panel_credentials import NOTE, SERVICE, read_document

before = read_document(SERVICE)
seen = []
stop = threading.Event()
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x800)) as capture:
    capture.bind(('lo', 0))
    capture.settimeout(0.1)
    def monitor():
        while not stop.is_set():
            try:
                packet = capture.recv(128)
            except TimeoutError:
                continue
            if len(packet) < 40 or packet[9] != 6:
                continue
            offset = (packet[0] & 15) * 4
            if packet[offset+2:offset+4] != (3000).to_bytes(2, 'big') or len(packet) <= offset+12:
                continue
            start = offset + (packet[offset+12] >> 4) * 4
            for route in (b'GET /api/nodes ', b'POST /api/auth/'):
                if packet.startswith(route, start):
                    seen.append(route)
    thread = threading.Thread(target=monitor)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(dir='/root') as work:
            held = Path(work) / 'note'
            NOTE.rename(held)
            try:
                for command in (['bash', 'gowave-auto.sh', 'recover', '--panel-access'],
                                ['bash', '-c', 'source modules/wizard.sh; wizard_panel_inventory_names'],
                                ['python3', '-m', 'modules.resume_reconcile', '--probe']):
                    answer = subprocess.run(command, capture_output=True, timeout=18, check=True)
                assert json.loads(answer.stdout)['nodes'] and not os.path.lexists(NOTE)
            finally:
                held.rename(NOTE)
    finally:
        stop.set()
        thread.join()
assert seen.count(b'GET /api/nodes ') >= 3 and b'POST /api/auth/' not in seen
after = read_document(SERVICE)
assert after[0] == before[0] and os.path.samestat(after[1], before[1]) and after[1].st_ctime_ns == before[1].st_ctime_ns
PY
unshare -n python3 -B - <<'PY'
import socket, subprocess, tempfile, time
from pathlib import Path
subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
with tempfile.TemporaryDirectory(dir='/root') as work, socket.socket() as dest:
    dest.bind(('127.0.0.1', 0))
    dest.listen()
    dest.settimeout(0.5)
    config = Path(work) / 'nginx.conf'
    config.write_text('events {} http { access_log off; server { listen 127.0.0.1:3000; return 307 http://127.0.0.1:%s/; } }' % dest.getsockname()[1])
    nginx = subprocess.Popen(['nginx', '-p', work, '-c', str(config), '-g', 'daemon off; pid nginx.pid;'])
    try:
        for attempt in range(50):
            try:
                socket.create_connection(('127.0.0.1', 3000), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit(1)
        result = subprocess.run(['bash', 'gowave-auto.sh', 'recover', '--panel-access'], capture_output=True, timeout=18)
        assert result.returncode and nginx.poll() is None
        try:
            dest.accept()
        except TimeoutError:
            pass
        else:
            raise SystemExit(1)
    finally:
        nginx.terminate()
        nginx.wait(timeout=5)
PY'''
    result = product.host_script(script, timeout=100)
    require('AIO-SERVICE-ACCESS', result.returncode == 0, 'local service access or redirect isolation failed')
    return {'note_absent': True, 'admin_requests': 0, 'redirect_connections': 0, 'service_unchanged': True}


def case_redacted_credentials(product: AioProduct) -> Dict[str, Any]:
    """RED-01: read back the real writer's output for both credential documents."""
    facts = credential_documents(product, REDACTION_CASE_ID)
    body = facts["body"]
    fields = facts["labels"] + facts["fields"]
    for secret in facts["secrets"]:
        register_secret(secret)
    preview = redact(body)
    require(REDACTION_CASE_ID, all(secret not in preview for secret in facts["secrets"]),
            "credential dump is unsafe to send to the evidence writer")
    # The dashboard prefix is not a secret: the installer prints the login URL in
    # its completion banner on purpose, so registering it would make every
    # captured artifact change under redaction and prove nothing about secrets.
    path = product.context.evidence_text(
        f"diagnostics/{REDACTION_CASE_ID}/credentials.txt", body
    )
    written = path.read_text(encoding="utf-8")
    require(REDACTION_CASE_ID, written.count("[REDACTED]") >= 3,
            "the evidence writer did not mask the password and both service tokens")
    for secret in facts["secrets"]:
        require(REDACTION_CASE_ID, secret in body and secret not in written,
                "a credential was absent from the source or survived the evidence writer")
    require(REDACTION_CASE_ID, all(name in written for name in fields),
            "the redacted copy does not name every field it withheld")

    audit = redaction_audit(product.context.artifact_dir)
    require(REDACTION_CASE_ID, not audit.get("offences"),
            "artifacts that change when redacted: " + ", ".join(audit.get("offences") or []))
    return {
        "credential_fields": ",".join(fields),
        "file_mode": facts["mode"],
        "file_owner": str(facts["owner"]),
        "file_type": "regular file",
        "redacted_markers": written.count("[REDACTED]"),
        "audited_files": audit.get("files"),
        "audit_offences": len(audit.get("offences") or []),
    }


# What the bundle must carry for RED-02 to be true, per area: (area, label, needles).
# Every needle is text the tool on the host printed — the kernel line, the
# distribution's own identifiers, the installed package version, a unit's state,
# journalctl's output, a listener, the vhost test, ufw's verdict, iptables' chain
# policy, and the served certificate's fields — so a bundle cannot satisfy this
# table by being written by the harness itself. A tuple means any one of its
# needles is enough: the journal and the firewall are read through the words the
# tools use when they have nothing to report, because a container without a
# journal is a fact the bundle must state rather than hide.
DIAGNOSTIC_REQUIRED_FIELDS = (
    ("operator", "kernel", ("kernel=",)),
    ("operator", "distribution", ("distribution=",)),
    ("operator", "distribution version", ("distribution_version=",)),
    ("operator", "package version", ("nginx_version=",)),
    ("service", "unit state", ("nginx=active",)),
    ("service", "unit enablement", ("nginx_enabled=enabled",)),
    ("systemd", "system state", ("system_state=running", "system_state=degraded")),
    ("network", "tls listener", ("tcp_443=yes",)),
    ("network", "firewall verdict", ("ufw=active", "ufw=inactive")),
    ("network", "firewall policy", ("input_policy=accept", "input_policy=drop", "input_policy=reject")),
    ("tls", "certificate subject", ("subject_hash=",)),
    ("tls", "certificate validity", ("expires_epoch=",)),
    ("endpoint", "vhost test verdict", ("nginx_config=yes",)),
)


def case_diagnostic_artifacts(product: AioProduct) -> Dict[str, Any]:
    """RED-02: the bundle a failure would leave behind carries the safe fields.

    A wedged host is read through this bundle and nothing else, so the case asks
    the real collector for it on a healthy one: the same eight areas, the same
    per-container probes, the same redaction, modes, truncation accounting and
    index. Then it reads every file back and asks for the fields the requirement
    names — the host's own OS, kernel and package versions, unit state, journal,
    listeners, the vhost test, the firewall, and certificate metadata with no key
    material.

    Two clauses of the requirement are report-side and are not claimed here: API
    object summaries and traffic results are carried by the evidence of the cases
    that observed them, and per-case timings by ``result.json``, which the runner
    writes after the last case. The bundle's own timing metric — the index's
    duration — is read back below, and the report-side half is proven by the
    runner's own tests rather than by a file that does not exist yet.
    """
    host = product.require_installed()
    placeholder = CaseResult(DIAGNOSTICS_CASE_ID, product.context.topology, PASS)
    written = diagnostics.collect(product.context, product.podman, placeholder,
                                  container_names=(host.target_name,))
    bundle: Dict[str, str] = {}
    for relative in written:
        bundle[relative] = (product.context.artifact_dir / relative).read_text(encoding="utf-8")
    expected = len(diagnostics.AREAS) + 1
    require(DIAGNOSTICS_CASE_ID, len(bundle) == expected,
            f"the collector wrote {len(bundle)} file(s), expected one per area plus an index "
            f"({expected})")

    prefix = f"evidence/diagnostics/{DIAGNOSTICS_CASE_ID}/"
    for area, label, needles in DIAGNOSTIC_REQUIRED_FIELDS:
        text = bundle.get(f"{prefix}{area}.txt", "")
        require(DIAGNOSTICS_CASE_ID, any(
            (line.startswith(needle) and line[len(needle):] not in ("", "unknown"))
            if needle.endswith("=") else line == needle
            for line in text.splitlines() for needle in needles
        ),
                f"the {area} file does not carry the {label} "
                f"({' or '.join(repr(needle) for needle in needles)} is absent)")
    for relative, text in bundle.items():
        require(DIAGNOSTICS_CASE_ID, "PRIVATE KEY" not in text,
                f"{relative} carries private key material")
        if relative.endswith("index.txt"):
            continue
        require(DIAGNOSTICS_CASE_ID, "[bundle complete:" in text,
                f"{relative} does not say whether it is complete")
    for relative in bundle:
        mode = (product.context.artifact_dir / relative).stat().st_mode & 0o777
        require(DIAGNOSTICS_CASE_ID, mode == 0o600,
                f"{relative} is mode {oct(mode)}, not 0o600")

    index = bundle.get(f"{prefix}index.txt", "")
    require(DIAGNOSTICS_CASE_ID, "duration:" in index, "the index carries no timing metric")
    require(DIAGNOSTICS_CASE_ID, "incomplete: 0" in index,
            "the index does not account for every probe it ran")
    seconds = ""
    for line in index.splitlines():
        if line.startswith("duration:"):
            seconds = line.split(":", 1)[1].strip()
    return {
        "files": len(bundle),
        "areas": ",".join(area.name for area in diagnostics.AREAS),
        "required_fields": len(DIAGNOSTIC_REQUIRED_FIELDS),
        "bundle_seconds": seconds,
        "file_mode": "0600",
        "private_key_files": 0,
    }


class HostileSSH:
    """The live collector's SSH boundary, answering with markers instead of a VPS.

    ``run`` mirrors the client ``collect_diagnostics`` consumes: one entry per
    command that misbehaves, and every other command exits 1 the way a tool that
    finds nothing does. A ``None`` code is the transport failure — an exception
    whose text is marker-bearing — because no fixture host can be asked to raise
    on purpose.
    """

    def __init__(self, answers=None, marker: str = ""):
        self.answers = DIAGNOSTIC_HOSTILE_ANSWERS if answers is None else answers
        self.marker = marker
        self.asked: List[str] = []

    def run(self, command: str):
        from types import SimpleNamespace

        self.asked.append(command)
        for needle, code, output in self.answers:
            if needle not in command:
                continue
            if code is None:
                raise RuntimeError(f"ssh exited 255: {self.marker} refused")
            return SimpleNamespace(returncode=code, stdout=output, stderr=self.marker)
        return SimpleNamespace(returncode=1, stdout="", stderr="")


def case_diagnostic_failure(product: AioProduct) -> Dict[str, Any]:
    """RED-03: a hostile diagnostic source reaches the bundle as a category.

    The requirement's third clause is about a source that carries synthetic
    request text or a command that fails with its own text. The production
    collector is driven here with exactly that input: one command raises, one
    exits outside the accepted set, one succeeds with marker stdout, and the rest
    answer as an absent tool answers. The case then reads the written facts back
    and the result document the controller writes from them.

    The positive control is the pair of values the same allow-list describes: a
    collector that kept nothing would carry no marker and prove nothing.
    """
    directory = product.context.artifact_dir / "evidence" / DIAGNOSTIC_FAILURE_CASE_ID
    panel = HostileSSH(marker=DIAGNOSTIC_MARKER)
    collect_live_diagnostics(directory, panel_ssh=panel)

    panel_facts_path = directory / "diagnostics" / "panel" / "facts.json"
    node_facts_path = directory / "diagnostics" / "node" / "facts.json"
    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts_path.is_file() and node_facts_path.is_file(),
            f"the collector wrote no facts file ({panel_facts_path.name} or "
            f"{node_facts_path.name} is missing), so a lost audit window reads as clean")
    panel_facts = json.loads(panel_facts_path.read_text(encoding="utf-8"))
    node_facts = json.loads(node_facts_path.read_text(encoding="utf-8"))

    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts.get("kernel") == "6.8.0-gowave",
            f"the collector dropped the kernel the allow-list describes: "
            f"{panel_facts.get('kernel')!r}")
    require(DIAGNOSTIC_FAILURE_CASE_ID,
            panel_facts.get("package_nginx") == "1.24.0-2ubuntu7",
            f"the collector dropped the package version the allow-list describes: "
            f"{panel_facts.get('package_nginx')!r}")
    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts.get("gowave_active") == "unavailable",
            f"a command that raised was classified {panel_facts.get('gowave_active')!r} "
            f"instead of unavailable")
    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts.get("tcp_443") == "unavailable",
            f"a command that exited 2 was classified {panel_facts.get('tcp_443')!r} "
            f"instead of unavailable")
    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts.get("os_id") == "unavailable",
            f"marker text from a zero exit was accepted as {panel_facts.get('os_id')!r}")
    require(DIAGNOSTIC_FAILURE_CASE_ID, panel_facts.get("nginx_config") == "no",
            f"a command that exited 1 was classified {panel_facts.get('nginx_config')!r} "
            f"instead of no")
    require(DIAGNOSTIC_FAILURE_CASE_ID,
            bool(node_facts) and set(node_facts.values()) == {"unavailable"},
            f"a role with no SSH client was not reported as unavailable: {node_facts!r}")
    facts_mode = panel_facts_path.stat().st_mode & 0o777
    require(DIAGNOSTIC_FAILURE_CASE_ID, facts_mode == 0o600,
            f"the facts file is mode {oct(facts_mode)}, not 0o600")

    envelope = write_live_result_json(directory, {
        "test_run_id": "RED-03", "overall": "UNKNOWN",
        "panel": {"diagnostics": panel_facts},
        "node": {"diagnostics": node_facts},
    })
    written = sorted(path for path in directory.rglob("*") if path.is_file())
    marker_occurrences = sum(path.read_text(encoding="utf-8").count(DIAGNOSTIC_MARKER)
                             for path in written)
    require(DIAGNOSTIC_FAILURE_CASE_ID, marker_occurrences == 0,
            f"{marker_occurrences} occurrence(s) of the synthetic marker reached "
            f"{[str(path.relative_to(directory)) for path in written]}")

    evidence: Dict[str, Any] = {}
    evidence["files"] = len(written)
    evidence["facts_published"] = len(panel_facts) + len(node_facts)
    evidence["marker_occurrences"] = marker_occurrences
    evidence["unavailable_facts"] = sum(
        1 for value in panel_facts.values() if value == "unavailable")
    evidence["kept_values"] = sum(
        1 for name in ("kernel", "package_nginx") if panel_facts.get(name) not in ("", "unavailable", None))
    evidence["node_unavailable"] = sum(
        1 for value in node_facts.values() if value == "unavailable")
    evidence["file_mode"] = oct(panel_facts_path.stat().st_mode & 0o777)
    evidence["result_document"] = envelope.name
    return evidence


def case_client_lifecycle(product: AioProduct) -> Dict[str, Any]:
    """AIO-CLIENT: a client is created, read back, and deleted through the real API.

    The username is unique per invocation, and the deletion is part of the case
    rather than cleanup: leaving the client behind would make the next run's
    inventory assertions depend on the previous run.
    """
    facts = _panel_facts(product, "AIO-CLIENT", "lifecycle").get("lifecycle") or {}
    require("AIO-CLIENT", facts.get("squad_requested"),
            "no 'Default MVP Squad' exists, so the client could not be provisioned as documented")
    require("AIO-CLIENT", facts.get("create_status") == 201,
            f"POST /api/users returned {facts.get('create_status')!r} instead of 201")
    require("AIO-CLIENT", facts.get("created_id_present"), "the created client has no id")
    require("AIO-CLIENT", int(facts.get("created_short_uuid_length") or 0) > 0,
            "the created client has no shortUuid")
    require("AIO-CLIENT", facts.get("readback_status") == 200,
            f"reading the client back by username returned {facts.get('readback_status')!r}")
    require("AIO-CLIENT", facts.get("readback_username_matches"),
            "the client read back by username is not the one that was created")
    require("AIO-CLIENT", facts.get("readback_short_uuid_matches"),
            "the client read back by username has a different shortUuid")
    require("AIO-CLIENT", facts.get("readback_squad_count") == 1,
            f"the client was created with one squad but reports "
            f"{facts.get('readback_squad_count')!r}")
    require("AIO-CLIENT", facts.get("get_by_id_status") == 200,
            f"reading the client by id returned {facts.get('get_by_id_status')!r}")
    require("AIO-CLIENT", facts.get("delete_status") == 204,
            f"DELETE /api/users/{{id}} returned {facts.get('delete_status')!r} instead of 204")
    require("AIO-CLIENT", facts.get("after_delete_status") == 404,
            f"the deleted client is still served by username "
            f"(status {facts.get('after_delete_status')!r})")
    return facts


def transfer_matrix_carried(facts: Dict[str, Any], expected: int) -> bool:
    """Whether the matrix finished: every transport delivered and the endpoint recorded it.

    Two unfinished observations are worth a second run — a matrix that reported
    fewer transfers than the subscription owes, and a request id the endpoint's
    log never recorded. Both are what a Panel that re-pushes the node's users
    mid-case leaves behind, and neither is a verdict this case can rest on.
    """
    return (
        int(facts.get("transfer_count") or 0) == expected
        and int(facts.get("missing_request_ids") or 0) == 0
    )


def transfer_matrix_until_carried(
    attempt, expected: int, deadline_seconds: float, interval_seconds: float,
    clock=time.monotonic, sleep=time.sleep,
) -> Dict[str, Any]:
    """Run the positive matrix until every transport carries its payload, or the deadline passes.

    ``attempt`` returns the probe's facts, or raises the ``AssertionError`` that
    ``probe_json`` builds when the probe exited without them. Nothing else can
    assert while the matrix is being taken — the tunnel readiness check has
    already passed by then — so the only failure this loop retries is the probe's
    own, and a spent deadline re-raises it with its message intact. The attempt
    count travels with the facts, so a matrix that needed a second try says so in
    the case's evidence instead of looking like one that carried first time.
    """
    deadline = clock() + deadline_seconds
    attempts = 0
    last_error: Optional[AssertionError] = None
    facts: Dict[str, Any] = {}
    # The first attempt is taken whatever the clock says, and every further one has
    # to start before the deadline: the loop is bounded by time, and the wait after
    # an attempt never carries it past the deadline it is waiting for.
    while attempts == 0 or clock() < deadline:
        attempts += 1
        try:
            facts = attempt()
        except AssertionError as exc:
            last_error, facts = exc, {}
        else:
            last_error = None
            if transfer_matrix_carried(facts, expected):
                break
        sleep(interval_seconds)
    if last_error is not None and not facts:
        raise last_error
    return {**facts, "positive_attempts": attempts}


def case_revocation(
    product: AioProduct, case_id: str = "AIO-REVOKE",
    expected_sources: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """AIO-REVOKE/MN-REVOKE: revoked access stops transferring, and the Panel says so.

    The client is created through the real API, its subscription is captured while
    it still works, and a payload travels through every transport with it — after
    one transfer has shown that the Panel's asynchronous user push has reached the
    node. The documented revoke action then rotates the credentials and the
    subscription path, and the payload the client already holds is replayed by
    freshly started engines.

    The verdict does not rest on an error message: a closed port would produce the
    same silence. It rests on the controlled endpoint's own log holding none of
    those requests, after the Panel has already reported the rotation.

    The client is deleted whether the case passes or not, so a failed run cannot
    leave inventory that changes the next run's assertions.

    A cluster runs the same body: the client's subscription carries both nodes'
    inbounds, so the transfer count comes from what the Panel served rather than
    from the one install's own inbound list, and the egress addresses have to be
    exactly the nodes that subscription names — an egress set that lost a node
    would otherwise pass while the revocation was only proven on the other one.
    """
    host = product.require_installed()
    sources = list(expected_sources or [host.plan.data_target_ip])
    # The Panel probe runs on the target, where the payload volume is mounted at
    # PAYLOAD_MOUNT; the engines run in the client, where the same volume is
    # mounted read-only at SECRETS_MOUNT.
    payload_dir = f"{topology.SECRETS_MOUNT}/{panel_surface.REVOKE_DIRECTORY}"
    issue = panel_probe(
        product, case_id, "revoke", f"--step issue --payload-dir {topology.PAYLOAD_MOUNT}",
    ).get("revocation") or {}
    require(case_id, issue.get("squad_requested"),
            "no 'Default MVP Squad' exists, so the revocation client could not be granted an inbound")
    require(case_id, issue.get("create_status") == 201,
            f"POST /api/users returned {issue.get('create_status')!r} instead of 201")
    require(case_id, issue.get("patch_status") == 200,
            f"PATCH /api/users/{{id}} returned {issue.get('patch_status')!r} instead of 200")
    require(case_id, issue.get("patch_visible"),
            "the traffic limit written by PATCH /api/users/{id} is not visible on read back")
    representations = issue.get("representations") or {}
    unserved = sorted(name for name, facts in representations.items() if (facts or {}).get("status") != 200)
    require(case_id, not unserved, f"the created client was not served: {', '.join(unserved)}")
    require(case_id, bool(issue.get("credential_digest")),
            "the captured subscription carries no credential to compare against after revoking")

    try:
        tunnel = product.wait_tunnel_ready(case_id, payload_dir=payload_dir)
        expected = product.subscription_inbound_count * len(TRAFFIC_ENGINES)
        positive = transfer_matrix_until_carried(
            lambda: product.traffic_facts(case_id, "traffic", payload_dir=payload_dir),
            expected,
            deadline_seconds=REVOCATION_TRANSFER_TIMEOUT_SECONDS,
            interval_seconds=REVOCATION_TRANSFER_INTERVAL_SECONDS,
        )
        require(case_id, int(positive.get("transfer_count") or 0) == expected,
                f"the issued client transferred through {positive.get('transfer_count')!r} "
                f"transports, expected {expected}")
        require(case_id, int(positive.get("missing_request_ids") or 0) == 0,
                f"the endpoint never saw {positive.get('missing_request_ids')!r} of the issued "
                "client's requests")
        unverified = [item["tag"] for item in positive.get("transfers") or []
                      if not (item.get("request_id_match") and item.get("body_match"))]
        require(case_id, not unverified,
                f"the endpoint did not echo the payload for: {', '.join(unverified)}")
        require(case_id, sorted(positive.get("source_ips") or []) == sorted(sources),
                f"the issued client's payload left from {positive.get('source_ips')!r} "
                f"instead of the node egress addresses {sorted(sources)}")

        applied = panel_probe(
            product, case_id, "revoke", f"--step apply --payload-dir {topology.PAYLOAD_MOUNT}",
        ).get("revocation") or {}
        require(case_id, applied.get("revoke_status") == 200,
                f"POST /api/users/{{id}}/actions/revoke returned {applied.get('revoke_status')!r}")
        require(case_id, applied.get("revoked_at_present"),
                "the revoke action reported no subRevokedAt, so the Panel recorded no revocation")
        require(case_id, applied.get("short_uuid_rotated"),
                "the revoke action did not rotate the subscription path")
        require(case_id, applied.get("old_subscription_status") == 404,
                f"the revoked subscription path still answers with "
                f"{applied.get('old_subscription_status')!r} instead of 404")
        require(case_id, applied.get("new_subscription_status") == 200,
                f"the rotated subscription path answers {applied.get('new_subscription_status')!r}")
        require(case_id, applied.get("credential_digest_changed"),
                "the subscription served after revoking carries the same credentials as before")

        negative = product.traffic_facts(case_id, "revoked", payload_dir=payload_dir)
        require(case_id, int(negative.get("delivered") or 0) == 0,
                f"{negative.get('delivered')!r} transports still delivered a payload with revoked access")
        require(case_id, int(negative.get("refused") or 0) == int(negative.get("attempt_count") or -1),
                f"{negative.get('refused')!r} of {negative.get('attempt_count')!r} attempts were refused")
        require(case_id, int(negative.get("attempt_count") or 0) == expected,
                f"the revoked access exercised {negative.get('attempt_count')!r} transports, "
                f"expected {expected}")
        require(case_id, int(negative.get("recorded_request_ids") or 0) == 0,
                "the endpoint recorded a request sent with revoked access")
    finally:
        cleanup = panel_probe(
            product, case_id, "revoke", f"--step cleanup --payload-dir {topology.PAYLOAD_MOUNT}",
        ).get("revocation") or {}
        require(case_id, cleanup.get("delete_status") == 204,
                f"deleting the revocation client returned {cleanup.get('delete_status')!r} "
                "instead of 204")
        require(case_id, cleanup.get("after_delete_status") == 404,
                f"the revocation client is still served after deletion "
                f"(status {cleanup.get('after_delete_status')!r})")

    return {
        "created_id_present": issue.get("created_id_present"),
        "created_short_uuid_length": issue.get("created_short_uuid_length"),
        "representations": ",".join(sorted(representations)),
        "patch_status": issue.get("patch_status"),
        "readiness_network": tunnel.get("network"),
        "positive_transfer_count": positive.get("transfer_count"),
        "positive_attempts": positive.get("positive_attempts"),
        "positive_source_ips": ",".join(positive.get("source_ips") or []),
        "expected_source_ips": ",".join(sorted(sources)),
        "revoke_status": applied.get("revoke_status"),
        "revoked_at_present": applied.get("revoked_at_present"),
        "old_subscription_status": applied.get("old_subscription_status"),
        "new_subscription_status": applied.get("new_subscription_status"),
        "credential_digest_changed": applied.get("credential_digest_changed"),
        "revoked_attempt_count": negative.get("attempt_count"),
        "revoked_refused": negative.get("refused"),
        "revoked_delivered": negative.get("delivered"),
        "revoked_rounds": negative.get("rounds"),
        "revoked_networks": ",".join(negative.get("networks") or []),
        "recorded_request_ids": negative.get("recorded_request_ids"),
        "delete_status": cleanup.get("delete_status"),
    }


def inventory_sections(output: str) -> Dict[str, List[str]]:
    """Split the marked inventory output into one sorted list per resource area."""
    sections: Dict[str, List[str]] = {}
    current = ""
    for line in (output or "").splitlines():
        if line.startswith("=="):
            current = line[2:].strip()
            sections[current] = []
        elif line.strip() and current:
            sections[current].append(line.strip())
    return sections


def system_inventory(product: AioProduct, case_id: str) -> Dict[str, List[str]]:
    """The host resources a repeated install must neither duplicate nor rewrite."""
    result = product.host_script(INVENTORY_SCRIPT)
    require(case_id, result.returncode == 0,
            f"the host inventory probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-800:]}")
    return inventory_sections(result.stdout or "")


def case_restart(product: AioProduct) -> Dict[str, Any]:
    """AIO-RESTART: the product's own units restart and the service recovers.

    Restarting the product's units is what an operator does after a configuration
    change or a package update, so the case stops them the way the product starts
    them and then waits, under one deadline, for the Panel and the tunnel's
    loopback upstream to come back. The data plane is exercised afterwards because
    a control plane that recovers while the tunnel stayed down would otherwise
    look healthy; every served outbound has to carry a payload first, because a
    node that has its listener back applies its users asynchronously and a
    transport that is still warming up would otherwise be read as broken.
    """
    host = product.require_installed()
    product.subscription_payloads("AIO-RESTART")

    started = time.monotonic()
    restart = product.host_script(f"systemctl restart {' '.join(UNITS)}", timeout=300)
    require("AIO-RESTART", restart.returncode == 0,
            f"systemctl restart of the product's units exited {restart.returncode}: "
            f"{(restart.stderr or restart.stdout or '').strip()[-800:]}")

    observed: Dict[str, str] = {}

    def answers() -> bool:
        probe = product.host_script(restart_readiness_script())
        observed["probe_returncode"] = str(probe.returncode)
        if probe.returncode != 0:
            return False
        values = _parse_key_values(probe.stdout or "")
        observed.update(values)
        return (
            values.get("login") == "200"
            and values.get("api") == "200"
            and values.get("upstreams") == "2"
        )

    recovered = wait_until(
        answers, RESTART_TIMEOUT_SECONDS, "the product after restarting its units",
        interval_seconds=RESTART_INTERVAL_SECONDS,
    )
    downtime = round(time.monotonic() - started, 1)
    require("AIO-RESTART", recovered,
            f"the product did not recover within {RESTART_TIMEOUT_SECONDS}s of restarting its "
            f"units: {observed}")

    active = product.host_script(f"systemctl is-active {' '.join(UNITS)} || true")
    states = dict(zip(UNITS, (active.stdout or "").split()))
    inactive = sorted(name for name in UNITS if states.get(name) != "active")
    require("AIO-RESTART", not inactive,
            "units are not active after the restart: "
            + ", ".join(f"{name}={states.get(name)}" for name in inactive))

    tunnel = product.wait_tunnel_ready("AIO-RESTART")

    facts = product.traffic_facts("AIO-RESTART", "traffic")
    expected = product.inbound_count * len(TRAFFIC_ENGINES)
    require("AIO-RESTART", int(facts.get("transfer_count") or 0) == expected,
            f"after the restart {facts.get('transfer_count')!r} transports carried a payload, "
            f"expected {expected}")
    require("AIO-RESTART", int(facts.get("missing_request_ids") or 0) == 0,
            f"the endpoint never saw {facts.get('missing_request_ids')!r} requests after the restart")
    unverified = [item["tag"] for item in facts.get("transfers") or []
                  if not (item.get("request_id_match") and item.get("body_match"))]
    require("AIO-RESTART", not unverified,
            f"the endpoint did not echo the payload after the restart for: {', '.join(unverified)}")
    require("AIO-RESTART", facts.get("source_ips") == [host.plan.data_target_ip],
            f"the recovered payload left from {facts.get('source_ips')!r} instead of the "
            f"installed host {host.plan.data_target_ip}")

    return {
        "restart_units": ",".join(UNITS),
        "recovery_seconds": downtime,
        "loopback_login": observed.get("login"),
        "loopback_api": observed.get("api"),
        "readiness_network": tunnel.get("network"),
        "unit_states": ",".join(f"{name}={states.get(name)}" for name in UNITS),
        "transfer_count": facts.get("transfer_count"),
        "source_ips": ",".join(facts.get("source_ips") or []),
    }


def case_idempotent(
    product: AioProduct,
    *,
    readiness_clock: Optional[Any] = None,
    readiness_sleep: Optional[Any] = None,
) -> Dict[str, Any]:
    """AIO-IDEMPOTENT: the same install again adds nothing and breaks nothing.

    Two independent surfaces have to agree. The Panel inventory is read through
    the API before and after, so a duplicated node, profile, squad, host or token
    is a changed count rather than an opinion; the host inventory is read as file
    lists and digests, so a second NGINX config or a rewritten one is equally
    visible. The subscription the Panel already served must still carry the same
    credentials, and the clients that imported it must still transfer.
    """
    host = product.require_installed()
    product.subscription_payloads("AIO-IDEMPOTENT")

    before = _panel_facts(product, "AIO-IDEMPOTENT", "surface")
    require("AIO-IDEMPOTENT", (before.get("login") or {}).get("status") == 200,
            "the admin credentials did not work before the repeated install")
    baseline = before.get("surface") or {}
    baseline_host = system_inventory(product, "AIO-IDEMPOTENT")
    baseline_subscription = panel_probe(
        product, "AIO-IDEMPOTENT", "subscriptions", f"--payload-dir {topology.PAYLOAD_MOUNT}",
    ).get("subscriptions") or {}
    require("AIO-IDEMPOTENT", bool(baseline_subscription.get("credential_digest")),
            "the Panel served no subscription credentials to compare after the repeated install")

    repeat = product.reinstall("AIO-IDEMPOTENT")

    after = _panel_facts(product, "AIO-IDEMPOTENT", "surface")
    require("AIO-IDEMPOTENT", (after.get("login") or {}).get("status") == 200,
            "the credentials file no longer authenticates the admin after the repeated install")
    current = after.get("surface") or {}

    changed = []
    for area, field in (
        ("nodes", "count"), ("profiles", "count"), ("squads", "count"),
        ("hosts", "count"), ("tokens", "count"),
        ("nodes", "inbound_digest"), ("profiles", "inbound_digest"),
        ("squads", "mvp_inbound_digest"), ("hosts", "inbound_digest"),
        ("tokens", "name_digest"),
    ):
        was = (baseline.get(area) or {}).get(field)
        now = (current.get(area) or {}).get(field)
        if was != now:
            changed.append(f"{area}.{field}: {was!r} -> {now!r}")
    require("AIO-IDEMPOTENT", not changed,
            "the repeated install changed the Panel inventory: " + "; ".join(changed))

    current_host = system_inventory(product, "AIO-IDEMPOTENT")
    rewritten = [area for area in ("units", "unit-files", "nginx", "environment")
                 if baseline_host.get(area) != current_host.get(area)]
    require("AIO-IDEMPOTENT", not rewritten,
            "the repeated install changed host resources: " + ", ".join(rewritten))
    for inventory, surface in ((baseline_host, baseline), (current_host, current)):
        require("AIO-IDEMPOTENT", inventory.get("credentials") == ["root 600", "root 600"],
                "both credential files must be owned by root with mode 600")
        tokens = surface.get("tokens") or {}
        require("AIO-IDEMPOTENT", tokens.get("status") == 200 and tokens.get("count") == 2,
                "the Panel did not report exactly two service tokens")
    digests = baseline_host.get("credential-digests") or []
    require("AIO-IDEMPOTENT", len(digests) == 2 and "missing" not in digests
            and digests == current_host.get("credential-digests"),
            "the repeated install changed the administrator note or service credentials")
    credential_documents(product, "AIO-IDEMPOTENT")

    after_subscription = panel_probe(
        product, "AIO-IDEMPOTENT", "subscriptions", f"--payload-dir {topology.PAYLOAD_MOUNT}",
    ).get("subscriptions") or {}
    require("AIO-IDEMPOTENT",
            baseline_subscription.get("credential_digest") == after_subscription.get("credential_digest"),
            "the repeated install rotated the credentials the served subscription carries, so "
            "every client that already imported it would stop working")
    baseline_reps = {
        name: (entry or {}).get("sha256")
        for name, entry in (baseline_subscription.get("representations") or {}).items()
    }
    after_reps = {
        name: (entry or {}).get("sha256")
        for name, entry in (after_subscription.get("representations") or {}).items()
    }
    require("AIO-IDEMPOTENT", baseline_reps and baseline_reps == after_reps,
            "the repeated install changed the bytes of the served subscription representations: "
            f"{baseline_reps!r} vs {after_reps!r}")
    require("AIO-IDEMPOTENT",
            baseline.get("default_user") == current.get("default_user")
            and baseline.get("users") == current.get("users"),
            "the repeated install changed user identities or squad memberships: "
            f"{baseline.get('default_user')!r}/{baseline.get('users')!r} vs "
            f"{current.get('default_user')!r}/{current.get('users')!r}")

    # The second install restarts the node, and the Panel answers before it has
    # an endpoint again: a transfer attempted in that window comes back 503 with
    # no endpoint report, which is the propagation lag every other data-plane case
    # waits out. Measuring it here read as a product verdict (GitHub run
    # 46114497205), so the case waits under a bounded, reportable readiness window
    # before running the independent final transfer assertions.
    server_dns.wait_local_user_resync_window(host, "AIO-IDEMPOTENT")
    readiness = product.wait_tunnel_ready_bounded(
        "AIO-IDEMPOTENT", clock=readiness_clock, sleep=readiness_sleep,
    )
    facts = product.traffic_facts("AIO-IDEMPOTENT", "traffic")
    expected = product.inbound_count * len(TRAFFIC_ENGINES)
    require("AIO-IDEMPOTENT", int(facts.get("transfer_count") or 0) == expected,
            f"after the repeated install {facts.get('transfer_count')!r} transports carried a "
            f"payload, expected {expected}")
    require("AIO-IDEMPOTENT", int(facts.get("missing_request_ids") or 0) == 0,
            f"the endpoint never saw {facts.get('missing_request_ids')!r} requests after the "
            "repeated install")
    unverified = [item["tag"] for item in facts.get("transfers") or []
                  if not (item.get("request_id_match") and item.get("body_match"))]
    require("AIO-IDEMPOTENT", not unverified,
            "the endpoint did not echo the payload after the repeated install for: "
            + ", ".join(unverified))
    require("AIO-IDEMPOTENT", facts.get("source_ips") == [host.plan.data_target_ip],
            f"the payload after the repeated install left from {facts.get('source_ips')!r} instead "
            f"of the installed host {host.plan.data_target_ip}")

    return {
        "reinstall_returncode": repeat.get("reinstall_returncode"),
        "reinstall_duration_seconds": repeat.get("reinstall_duration_seconds"),
        "panel_counts": ",".join(
            f"{area}={(current.get(area) or {}).get('count')}"
            for area in ("nodes", "profiles", "squads", "hosts", "tokens")
        ),
        "credentials": ",".join(current_host.get("credentials") or []),
        "nginx_files": len(current_host.get("nginx") or []),
        "unit_files": len(current_host.get("unit-files") or []),
        "credential_digest_changed": (
            baseline_subscription.get("credential_digest") != after_subscription.get("credential_digest")
        ),
        "subscription_representations_identical": baseline_reps == after_reps,
        "user_identities_and_rights_identical": (
            baseline.get("default_user") == current.get("default_user")
            and baseline.get("users") == current.get("users")
        ),
        "readiness_elapsed_seconds": readiness["elapsed_seconds"],
        "readiness_attempts": readiness["attempts"],
        "readiness_outcome": readiness["outcome"],
        "readiness_reason": readiness["reason"],
        "readiness_pending_tuples": (
            "unknown"
            if readiness["pending_tuples"] == "unknown"
            else ",".join(readiness["pending_tuples"])
        ),
        "readiness_evidence_file": readiness["evidence_file"],
        "transfer_count": facts.get("transfer_count"),
        "source_ips": ",".join(facts.get("source_ips") or []),
    }


BACKUP_FAULT_CASE_ID = "AIO-FAULT-DISK"
# The product's own store, the tmpfs size that stands in for a full filesystem,
# and the filler that leaves it that way. 512k holds the filler and nothing else:
# the panel archive this host produces is ~76k, so the write cannot complete.
BACKUP_FAULT_STORE = "/var/backups/gowave"
BACKUP_FAULT_TMPFS_SIZE = "512k"
BACKUP_FAULT_FILLER_KB = 500
BACKUP_FAULT_TIMEOUT_SECONDS = 600

BACKUP_FAULT_SCRIPT = r"""
store=BACKUP_STORE_PLACEHOLDER
size=BACKUP_TMPFS_SIZE_PLACEHOLDER
filler=BACKUP_FILLER_PLACEHOLDER

created=no
if [[ ! -d "$store" ]]; then
    mkdir -p "$store"
    created=yes
fi

# The fault is the case's own to remove, whatever the run of the command below
# does: a full store left behind would be read by every case that follows as a
# product failure of its own.
cleanup() {
    set +e
    rm -f -- "$store"/filler "$store"/gowave-backup-*.tar.gz "$store"/*.partial 2>/dev/null
    if mountpoint -q "$store" 2>/dev/null; then
        umount "$store"
    fi
    if [[ "$created" == "no" ]]; then
        rmdir "$store" 2>/dev/null
    fi
    return 0
}
trap cleanup EXIT

mount -t tmpfs -o "size=$size,mode=0700" tmpfs "$store"
dd if=/dev/zero of="$store/filler" bs=1k "count=$filler" status=none
free_kb=$(df -k --output=avail "$store" | tail -1 | tr -d ' ')

rc=0
bash "$repo/gowave-auto.sh" backup --type panel \
    >/tmp/gowave-e2e-fault-backup.out 2>/tmp/gowave-e2e-fault-backup.err || rc=$?
files_during=$(ls -1A "$store" | tr '\n' ' ')

# The fault is removed and the operator's own command is run again: an archive
# that appears and validates is what separates a store that refused the write
# from a backup that no longer works at all.
umount "$store"
rc_after=0
bash "$repo/gowave-auto.sh" backup --type panel \
    >/tmp/gowave-e2e-fault-backup2.out 2>/tmp/gowave-e2e-fault-backup2.err || rc_after=$?
archive=$(ls -1 "$store"/gowave-backup-panel-*.tar.gz 2>/dev/null | tail -1)
archive_mode=""
archive_bytes=""
verify=127
if [[ -n "$archive" ]]; then
    archive_mode=$(stat -c '%a' "$archive")
    archive_bytes=$(stat -c '%s' "$archive")
    verify=0
    bash "$repo/assets/backup/gowave-backup.sh" verify "$archive" panel \
        >/tmp/gowave-e2e-fault-verify.out 2>&1 || verify=$?
fi

RC="$rc" RC_AFTER="$rc_after" VERIFY="$verify" FREE="$free_kb" FILES="$files_during" \
ARCHIVE="$archive" ARCHIVE_MODE="$archive_mode" ARCHIVE_BYTES="$archive_bytes" python3 - <<'PY'
import json, os, subprocess, urllib.request


def read(path, tail=1200):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()[-tail:]
    except OSError:
        return ""


unit = {}
show = subprocess.run(
    ["systemctl", "show", "gowave.service", "nginx", "-p", "Id", "-p", "ActiveState"],
    capture_output=True, text=True,
)
for block in (show.stdout or "").split("\n\n"):
    fields = dict(
        line.partition("=")[::2] for line in block.splitlines() if "=" in line
    )
    if fields.get("Id"):
        unit[fields["Id"]] = fields.get("ActiveState")

health = None
try:
    with urllib.request.urlopen("http://127.0.0.1:3000/api/system/health", timeout=5) as response:
        health = response.status
except Exception as error:  # noqa: BLE001 - the probe reports, the case decides
    health = type(error).__name__ + ": " + str(error)

print(json.dumps({
    "free_kb": os.environ.get("FREE", ""),
    "returncode": int(os.environ.get("RC") or 0),
    "stdout": read("/tmp/gowave-e2e-fault-backup.out"),
    "stderr": read("/tmp/gowave-e2e-fault-backup.err"),
    "files_during": os.environ.get("FILES", "").split(),
    "returncode_after": int(os.environ.get("RC_AFTER") or 0),
    "stderr_after": read("/tmp/gowave-e2e-fault-backup2.err"),
    "archive": os.path.basename(os.environ.get("ARCHIVE", "")),
    "archive_mode": os.environ.get("ARCHIVE_MODE", ""),
    "archive_bytes": os.environ.get("ARCHIVE_BYTES", ""),
    "verify_returncode": int(os.environ.get("VERIFY") or 0),
    "verify_output": read("/tmp/gowave-e2e-fault-verify.out"),
    "unit": unit,
    "health": health,
}, sort_keys=True))
PY
"""


def backup_fault_script() -> str:
    """Fill the backup store with a tmpfs and run the operator's own backup twice."""
    return (
        "set -Eeuo pipefail\n"
        "umask 077\n"
        f"repo={shlex.quote(topology.REPO_IN_CONTAINER)}\n"
        + BACKUP_FAULT_SCRIPT
        .replace("BACKUP_STORE_PLACEHOLDER", shlex.quote(BACKUP_FAULT_STORE))
        .replace("BACKUP_TMPFS_SIZE_PLACEHOLDER", shlex.quote(BACKUP_FAULT_TMPFS_SIZE))
        .replace("BACKUP_FILLER_PLACEHOLDER", str(BACKUP_FAULT_FILLER_KB))
        .strip()
        + "\n"
    )


def case_backup_store_full(product: AioProduct) -> Dict[str, Any]:
    """AIO-FAULT-DISK: a store that cannot hold the archive fails without publishing one.

    The injected fault is a filesystem that runs out of space while the archive is
    being written. What the operator must be able to rely on is the name: an
    archive that appears in the store is complete, so a write that cannot finish
    leaves no file a later restore would offer and reject as truncated. The live
    tree is read around the fault because a backup that damaged the Panel while
    failing would be the worse defect, and the same command is run again after
    the fault is removed so "the store refused" is separated from "backup is
    broken".

    The database is read where the Panel serves it. A running Panel writes to
    SQLite on its own schedule — a heartbeat, a traffic sample, the rows it
    writes when it starts — so a dump comparison across a window in which the
    Panel served would measure the Panel's own write log, not the fault; the
    rows are read as "nothing the database held is gone" and the client surface
    is compared byte for byte through the API.
    """
    product.require_installed()
    read_started = time.monotonic()
    before = channel_state(product, BACKUP_FAULT_CASE_ID)
    captured = channel_client_surface(product, BACKUP_FAULT_CASE_ID, "capture")
    before_seconds = round(time.monotonic() - read_started, 3)
    require(
        BACKUP_FAULT_CASE_ID,
        before.get("database", {}).get("integrity") == "ok"
        and before.get("unit", {}).get("ActiveState") == "active",
        f"the host was not healthy before the fault: database "
        f"{before.get('database', {}).get('integrity')!r}, unit "
        f"{before.get('unit', {}).get('ActiveState')!r}",
    )
    require(
        BACKUP_FAULT_CASE_ID,
        captured.get("readback_status") == 200 and captured.get("short_uuid_length"),
        f"the Panel served no default client before the fault, so keeping it afterwards "
        f"would prove nothing: {captured!r}",
    )

    fault_started = time.monotonic()
    facts = probe_json(
        BACKUP_FAULT_CASE_ID, "the backup store fault",
        product.host_script(backup_fault_script(), timeout=BACKUP_FAULT_TIMEOUT_SECONDS),
    )
    fault_seconds = round(time.monotonic() - fault_started, 3)
    require(
        BACKUP_FAULT_CASE_ID, int(facts.get("free_kb") or 0) < 64,
        f"the injected store still had {facts.get('free_kb')!r} KiB free, so the write was not "
        "the one that could fail",
    )
    require(
        BACKUP_FAULT_CASE_ID, facts.get("returncode") not in (None, 0),
        "the backup reported success on a store with no room left for the archive: "
        f"{(facts.get('stdout') or '').strip()[-600:]!r}",
    )
    require(
        BACKUP_FAULT_CASE_ID, "nothing was published" in (facts.get("stderr") or ""),
        f"the failed backup did not report that nothing was published: "
        f"{(facts.get('stderr') or '').strip()[-800:]!r}",
    )
    published = [
        name for name in (facts.get("files_during") or [])
        if name.endswith(".tar.gz") or name.endswith(".partial")
    ]
    require(
        BACKUP_FAULT_CASE_ID, not published,
        f"the failed backup left {published!r} in the store, so a later restore would be "
        "offered an archive that cannot be complete",
    )

    after_started = time.monotonic()
    after = channel_state(product, BACKUP_FAULT_CASE_ID)
    surface = channel_client_surface(product, BACKUP_FAULT_CASE_ID, "verify")
    after_seconds = round(time.monotonic() - after_started, 3)
    # The database is read by its integrity, by the tables it holds and by the
    # rows it kept, never by its file digest or by a whole-dump digest: the
    # product checkpoints the WAL before it stages a copy, so even a backup that
    # publishes nothing moves the pages of the live file, and the Panel writes
    # its own rows while it serves. What a failed backup can destroy is what is
    # asserted. Everything else is written by the operator's configuration and
    # must not move at all.
    database = require_database_intact(
        BACKUP_FAULT_CASE_ID, before, after, "after the failed backup",
    )
    served = require_served_surface_unchanged(
        BACKUP_FAULT_CASE_ID, captured, surface, "the failed backup",
    )
    for field, label in (
        ("env_digest", "the environment file"),
        ("frontend", "the frontend tree"),
        ("state", "state.json"),
        ("nginx", "the NGINX tree"),
        ("letsencrypt", "the ACME tree"),
    ):
        require(
            BACKUP_FAULT_CASE_ID, after.get(field) == before.get(field),
            f"the failed backup changed {label}: {after.get(field)!r} vs {before.get(field)!r}",
        )
    require(
        BACKUP_FAULT_CASE_ID, after.get("unit", {}).get("ActiveState") == "active",
        f"gowave.service is {after.get('unit', {}).get('ActiveState')!r} after the failed backup",
    )
    require(
        BACKUP_FAULT_CASE_ID, facts.get("health") == 200,
        f"the Panel's health route answered {facts.get('health')!r} after the failed backup",
    )

    # The fault is gone by the time the probe returns; the same command has to
    # publish an archive that the product's own validator accepts.
    require(
        BACKUP_FAULT_CASE_ID, facts.get("returncode_after") == 0,
        f"the backup still failed once the store had room again: "
        f"{(facts.get('stderr_after') or '').strip()[-800:]!r}",
    )
    require(
        BACKUP_FAULT_CASE_ID, bool(facts.get("archive")),
        "the backup after the fault published no archive in the store",
    )
    require(
        BACKUP_FAULT_CASE_ID, facts.get("archive_mode") == "600",
        f"the published archive has mode {facts.get('archive_mode')!r}",
    )
    require(
        BACKUP_FAULT_CASE_ID, facts.get("verify_returncode") == 0
        and "15-point preflight archive validation PASSED" in (facts.get("verify_output") or ""),
        f"the product's own validator rejected the published archive: "
        f"{facts.get('verify_output')!r}",
    )
    return {
        "free_kb_with_fault": facts.get("free_kb"),
        "returncode_with_fault": facts.get("returncode"),
        "files_with_fault": ",".join(facts.get("files_during") or []),
        "returncode_after": facts.get("returncode_after"),
        "archive": facts.get("archive"),
        "archive_bytes": facts.get("archive_bytes"),
        "archive_mode": facts.get("archive_mode"),
        "verify_returncode": facts.get("verify_returncode"),
        "database_integrity": after.get("database", {}).get("integrity"),
        "database_tables": database.get("tables"),
        "database_tables_added": ",".join(database.get("tables_added") or []),
        "database_rows_before": database.get("rows_before"),
        "database_rows_after": database.get("rows_after"),
        "database_dump_digest_changed": str(
            after.get("database", {}).get("logical") != before.get("database", {}).get("logical")
        ).lower(),
        "clients_served": served.get("users"),
        "clients_captured": served.get("users_captured"),
        "representations_identical": served.get("representations_identical"),
        "seconds_before": before_seconds,
        "seconds_fault": fault_seconds,
        "seconds_after": after_seconds,
        "unit_state": after.get("unit", {}).get("ActiveState"),
        "health": facts.get("health"),
    }


def require_database_intact(
    case_id: str, before: Dict[str, Any], after: Dict[str, Any], what: str,
) -> Dict[str, Any]:
    """The database lost no table and no row, and what the Panel added is named.

    Two statements are kept apart on purpose. A failed backup can only destroy,
    so destruction is asserted: the integrity check, every table that was there,
    and every row it held. Growth is the Panel's own writing — its heartbeat, a
    traffic sample, the rows a fresh process writes on startup — and is reported
    as evidence rather than refused, because a window in which the Panel served
    cannot have a stable dump and a case that pretended otherwise would fail on
    the Panel's schedule instead of on the backup's behaviour.
    """
    database_before = before.get("database") or {}
    database_after = after.get("database") or {}
    require(
        case_id, database_after.get("integrity") == "ok",
        f"the database does not pass integrity_check {what}: "
        f"{database_after.get('integrity')!r}",
    )
    tables_before = [str(name) for name in database_before.get("tables") or []]
    tables_after = [str(name) for name in database_after.get("tables") or []]
    require(
        case_id, bool(tables_before),
        f"the database listed no table before the fault, so nothing about its schema "
        f"could be compared: {database_before!r}",
    )
    missing = [name for name in tables_before if name not in tables_after]
    require(
        case_id, not missing,
        f"the database {what} no longer holds {missing!r}, which it held before",
    )
    rows_before = database_before.get("rows") or {}
    rows_after = database_after.get("rows") or {}
    unreadable = [name for name in tables_before if not isinstance(rows_after.get(name), int)]
    require(
        case_id, not unreadable,
        f"the rows of {unreadable!r} could not be counted {what}, so a table that "
        f"cannot be read is not a table that survived: {rows_after!r}",
    )
    lost = {
        name: [rows_before.get(name), rows_after.get(name)]
        for name in tables_before
        if isinstance(rows_before.get(name), int) and rows_after[name] < rows_before[name]
    }
    require(
        case_id, not lost,
        f"the database {what} lost rows the Panel stored (before, after): {lost!r}",
    )
    return {
        "tables": len(tables_before),
        "tables_added": [name for name in tables_after if name not in tables_before],
        "rows_before": sum(
            value for value in rows_before.values() if isinstance(value, int)
        ),
        "rows_after": sum(value for value in rows_after.values() if isinstance(value, int)),
    }


def require_served_surface_unchanged(
    case_id: str, captured: Dict[str, Any], surface: Dict[str, Any], what: str,
) -> Dict[str, Any]:
    """The Panel serves the client it served before, byte for byte.

    This is the database claim read from the side a client reads it: the client
    list and the digest of every representation the default client fetches. A
    backup that damaged the rows would change one of them, and neither moves on
    the Panel's own schedule.
    """
    require(
        case_id, surface.get("inventory_identical") is True,
        f"{what} changed the client inventory: {surface.get('users')!r} clients after "
        f"{surface.get('users_captured')!r} before",
    )
    require(
        case_id, surface.get("user_present") is True,
        "the client the Panel served before the fault is gone from its inventory",
    )
    identical = surface.get("representations_identical") or {}
    require(
        case_id, identical and all(identical.values()),
        f"{what} changed the bytes the Panel serves its client: "
        f"{surface.get('representations')!r}",
    )
    return {
        "users": surface.get("users"),
        "users_captured": surface.get("users_captured"),
        "representations_identical": len(
            [name for name, same in identical.items() if same]
        ),
    }


# ------------------------------------------------------------- fault contracts
FAULT_CONFIGURATION_FIELDS = (
    ("env_digest", "the environment file"),
    ("binary", "the Panel binary"),
    ("frontend", "the frontend tree"),
    ("frontend_index", "the frontend document"),
    ("state", "state.json"),
    ("nginx", "the NGINX tree"),
    ("nginx_conf", "the NGINX configuration"),
    ("letsencrypt", "the ACME tree"),
    ("lineage_chain", "the ACME lineage chain"),
)


def require_configuration_unchanged(
    case_id: str, before: Dict[str, Any], after: Dict[str, Any], what: str,
) -> None:
    """Nothing the operator owns moved while the fault was in place.

    The database is read by its integrity only. A running Panel writes to SQLite
    on its own schedule, so its rows are a moving target outside the one case
    that stops the Panel first; that case compares the rows separately, because
    there nothing can have written them.
    """
    require(
        case_id, after.get("database", {}).get("integrity") == "ok",
        f"the database does not pass integrity_check {what}: "
        f"{after.get('database', {}).get('integrity')!r}",
    )
    for field, label in FAULT_CONFIGURATION_FIELDS:
        require(
            case_id, after.get(field) == before.get(field) and before.get(field),
            f"{what} changed {label}: {after.get(field)!r} vs {before.get(field)!r}",
        )


# --------------------------------------------------------------- Panel outage
PANEL_FAULT_CASE_ID = "AIO-FAULT-PANEL"
PANEL_FAULT_TIMEOUT_SECONDS = 900
PANEL_SERVICE = "gowave.service"
# What NGINX answers for a vhost whose upstream refuses the connection.
PANEL_FAULT_UNAVAILABLE_STATUS = 502


def case_panel_service_down(product: AioProduct) -> Dict[str, Any]:
    """AIO-FAULT-PANEL: a Panel that is down takes its own surface, not the tunnels.

    The Panel is the control plane: an operator restarting it, or a host that
    lost it, must leave what is already configured working. The case stops the
    unit and reads the result from both sides — NGINX still answers on 443, but
    the Panel's own routes come back as a gateway error, while every served
    outbound still carries a payload. Nothing on disk may move while the unit is
    down, which is what separates a stopped control plane from a damaged one, and
    the same client has to be served the same bytes once the unit is started.
    """
    host = product.require_installed()
    case = PANEL_FAULT_CASE_ID
    before = channel_state(product, case)
    require(
        case, before.get("unit", {}).get("ActiveState") == "active",
        f"{PANEL_SERVICE} is {before.get('unit', {}).get('ActiveState')!r} before the fault",
    )
    require(
        case, before.get("health") == 200,
        f"the Panel health route answered {before.get('health')!r} before the fault",
    )
    captured = channel_client_surface(product, case, "capture")
    require(
        case, captured.get("readback_status") == 200 and captured.get("short_uuid_length"),
        f"the Panel served no default client before the fault, so its return would prove "
        f"nothing: {captured!r}",
    )
    product.wait_tunnel_ready(case)

    stop = product.host_script(
        f"systemctl stop {PANEL_SERVICE}; systemctl is-active {PANEL_SERVICE} || true",
        timeout=120,
    )
    require(
        case, stop.returncode == 0 and (stop.stdout or "").strip().endswith("inactive"),
        f"{PANEL_SERVICE} did not stop: {(stop.stdout or stop.stderr or '').strip()[-600:]!r}",
    )

    down: Dict[str, Any] = {}
    page: Dict[str, Any] = {}
    subscription: Dict[str, Any] = {}
    during: Dict[str, Any] = {}
    try:
        down = channel_state(product, case)
        require(
            case, down.get("unit", {}).get("ActiveState") == "inactive",
            f"{PANEL_SERVICE} is {down.get('unit', {}).get('ActiveState')!r} after the stop",
        )
        require(
            case, down.get("health") != 200,
            f"the Panel health route still answered {down.get('health')!r} with the unit stopped",
        )
        require_configuration_unchanged(case, before, down, "while the Panel was stopped")

        page = host.client_http(product.dashboard_url(), timeout=30)
        require(
            case, page["probe"].get("status") == PANEL_FAULT_UNAVAILABLE_STATUS,
            f"the public Panel surface answered {page['probe'].get('status')!r} with the unit "
            f"stopped, expected NGINX's {PANEL_FAULT_UNAVAILABLE_STATUS}: "
            f"{(page.get('stderr') or page.get('stdout') or '').strip()[-600:]!r}",
        )
        # The route a client fetches its configuration from is the Panel's too, so it
        # has to fail with the same gateway error rather than with a subscription.
        subscription = host.client_http(f"{PUBLIC_PANEL}/api/sub/000000000000", timeout=30)
        require(
            case, subscription["probe"].get("status") == PANEL_FAULT_UNAVAILABLE_STATUS,
            f"the subscription route answered {subscription['probe'].get('status')!r} with the "
            f"Panel stopped, expected {PANEL_FAULT_UNAVAILABLE_STATUS}: "
            f"{(subscription.get('stderr') or subscription.get('stdout') or '').strip()[-600:]!r}",
        )
        # The vhost adds these with ``always``, so the gateway error a pasted link
        # receives carries them too. A 502 a cache could keep, or a 502 a crawler
        # may index, would outlive the outage it belongs to.
        headers = subscription["probe"].get("headers") or {}
        require(
            case, "no-store" in str(headers.get("cache-control") or "").lower(),
            f"the gateway answer carries Cache-Control {headers.get('cache-control')!r}; "
            f"a cached 502 is what a pasted link would keep",
        )
        require(
            case, headers.get("x-robots-tag") == SUBSCRIPTION_ROBOTS_TAG,
            f"the gateway answer lost X-Robots-Tag: {headers.get('x-robots-tag')!r} instead of "
            f"{SUBSCRIPTION_ROBOTS_TAG!r}",
        )

        # The data plane is the node's, not the Panel's: the tunnels that were already
        # configured must keep carrying payload while the control plane is down.
        during = require_channel_traffic(product, case, host)

        # Nothing read above reached the Panel — the two requests stopped at NGINX and
        # the transfers went to the node — so a stopped control plane cannot have
        # written a row since the state read after the stop. That is what separates a
        # Panel that is down from a database that is damaged.
        idle = channel_state(product, case)
        require(
            case, idle.get("database", {}).get("logical") == down.get("database", {}).get("logical"),
            "the stopped Panel changed the rows it had stored: "
            f"{idle.get('database', {}).get('logical')!r} vs "
            f"{down.get('database', {}).get('logical')!r}",
        )

    finally:
        # A case that failed above must not leave the host without its control
        # plane: every case after this one reads the Panel.
        start = product.host_script(f"systemctl start {PANEL_SERVICE}", timeout=120)
    require(
        case, start.returncode == 0,
        f"{PANEL_SERVICE} did not start: {(start.stderr or start.stdout or '').strip()[-600:]!r}",
    )
    health = wait_for_channel_health(product, case)
    require(case, health == "200", f"the Panel health route answered {health!r} after the restart")

    surface = channel_client_surface(product, case, "verify")
    require(
        case, surface.get("inventory_identical") is True,
        f"the outage changed the client inventory: {surface.get('users')!r} clients after "
        f"{surface.get('users_captured')!r} before",
    )
    require(
        case, surface.get("user_present") is True,
        "the client the Panel served before the outage is gone from its inventory afterwards",
    )
    identical = surface.get("representations_identical") or {}
    require(
        case, identical and all(identical.values()),
        f"the Panel did not come back serving the same bytes: {surface.get('representations')!r}",
    )

    after = channel_state(product, case)
    require(
        case, after.get("unit", {}).get("ActiveState") == "active",
        f"{PANEL_SERVICE} is {after.get('unit', {}).get('ActiveState')!r} after the restart",
    )
    require_configuration_unchanged(case, before, after, "after the Panel came back")
    recovered = require_channel_traffic(product, case, host)

    return {
        "public_status_with_panel_down": page["probe"].get("status"),
        "subscription_status_with_panel_down": subscription["probe"].get("status"),
        "subscription_cache_control_with_panel_down": (
            (subscription.get("probe") or {}).get("headers", {}).get("cache-control")
        ),
        "subscription_robots_tag_with_panel_down": (
            (subscription.get("probe") or {}).get("headers", {}).get("x-robots-tag")
        ),
        "health_with_panel_down": str(down.get("health"))[:120],
        "unit_sub_state_with_panel_down": down.get("unit", {}).get("SubState"),
        "rows_stable_with_panel_down": str(
            idle.get("database", {}).get("logical") == down.get("database", {}).get("logical")
        ).lower(),
        "transfers_with_panel_down": during.get("transfer_count"),
        "health_after": str(after.get("health")),
        "inventory_identical": str(surface.get("inventory_identical")).lower(),
        "representations_identical": str(bool(identical) and all(identical.values())).lower(),
        "transfers_after": recovered.get("transfer_count"),
    }


# ------------------------------------------------------------- core supervision
CORE_FAULT_CASE_ID = "AIO-FAULT-XRAY"
CORE_FAULT_TIMEOUT_SECONDS = 900
CORE_FAULT_RESTART_TIMEOUT_SECONDS = 120
CORE_FAULT_UNIT = "gowave-node.service"
CORE_FAULT_CORE_NAMES = ("rw-core", "xray")

CORE_FAULT_PROBE = r"""
import json, os, signal, subprocess, sys, time

MODE, unit, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
PROC = "/proc"
NAMES = set("CORE_NAMES_PLACEHOLDER".split(","))


def text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def parent_of(pid):
    for line in text("%s/%d/status" % (PROC, pid)).splitlines():
        if line.startswith("PPid:"):
            return int(line.split()[1])
    return 0


def unit_facts():
    show = subprocess.run(
        ["systemctl", "show", unit, "-p", "Id", "-p", "ActiveState", "-p", "SubState",
         "-p", "MainPID", "-p", "NRestarts", "-p", "ActiveEnterTimestamp"],
        capture_output=True, text=True,
    )
    fields = {}
    for line in (show.stdout or "").splitlines():
        key, _, value = line.partition("=")
        fields[key] = value
    return fields


def supervising_units():
    listing = subprocess.run(
        ["systemctl", "list-units", "--all", "--type=service", "--no-legend", "--plain"],
        capture_output=True, text=True,
    )
    names = []
    for line in (listing.stdout or "").splitlines():
        columns = line.split()
        if columns and "xray" in columns[0].lower():
            names.append(columns[0])
    return sorted(names)


def scan():
    found = []
    for entry in os.listdir(PROC):
        if not entry.isdigit():
            continue
        pid = int(entry)
        comm = text("%s/%d/comm" % (PROC, pid)).strip()
        if comm not in NAMES:
            continue
        found.append({
            "pid": pid,
            "comm": comm,
            "ppid": parent_of(pid),
            "in_unit": unit in text("%s/%d/cgroup" % (PROC, pid)),
        })
    return sorted(found, key=lambda item: item["pid"])


report = {"unit_before": unit_facts(), "xray_units": supervising_units(), "cores_before": scan()}
if MODE != "restart":
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0)

cores = report["cores_before"]
if len(cores) != 1 or not cores[0]["in_unit"]:
    report["error"] = (
        "expected exactly one core process inside %s, saw %s" % (unit, json.dumps(cores))
    )
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0)

killed = cores[0]["pid"]
started = time.monotonic()
os.kill(killed, signal.SIGKILL)
cores_after = []
while time.monotonic() - started < timeout:
    cores_after = scan()
    if cores_after and all(item["pid"] != killed for item in cores_after):
        break
    time.sleep(1)
report["killed_pid"] = killed
report["cores_after"] = cores_after
report["restart_seconds"] = round(time.monotonic() - started, 2)
report["unit_after"] = unit_facts()
print(json.dumps(report, sort_keys=True))
"""


def core_fault_script(mode: str, timeout: float) -> str:
    """Kill the node's core, or only look at it, without going through a unit."""
    return (
        "python3 - "
        + " ".join([
            shlex.quote(mode), shlex.quote(CORE_FAULT_UNIT), shlex.quote(str(timeout)),
        ])
        + " <<'PY'\n"
        + CORE_FAULT_PROBE.replace("CORE_NAMES_PLACEHOLDER", ",".join(CORE_FAULT_CORE_NAMES)).strip()
        + "\nPY\n"
    )


def case_core_process_killed(product: AioProduct) -> Dict[str, Any]:
    """AIO-FAULT-XRAY: the node replaces a killed core, and no unit of its own appears.

    Xray is supervised by ``gowave-node`` and by nothing else. Killing the core
    with SIGKILL is the fault the policy exists for: the node has to bring it
    back inside its own unit, systemd must not have restarted the node to do it,
    and no separate xray unit may appear. The case is read from the host's own
    process table and cgroups, and the data plane is exercised afterwards because
    a node that respawns its core without reapplying users would otherwise look
    recovered.
    """
    host = product.require_installed()
    case = CORE_FAULT_CASE_ID
    before = channel_state(product, case)
    product.wait_tunnel_ready(case)

    scan = probe_json(case, "the core scan", product.host_script(core_fault_script("scan", 0)))
    # The unit that has to survive the kill is the node's, read from the same
    # probe that finds the core: the Panel may already be down for its own
    # reasons, and the core this case kills does not depend on it.
    require(
        case, (scan.get("unit_before") or {}).get("ActiveState") == "active",
        f"{CORE_FAULT_UNIT} is {(scan.get('unit_before') or {}).get('ActiveState')!r} before "
        "the fault",
    )
    cores = scan.get("cores_before") or []
    require(
        case, len(cores) == 1 and cores[0].get("in_unit"),
        f"expected one core process inside {CORE_FAULT_UNIT}, saw {cores!r}",
    )
    require(
        case, not (scan.get("xray_units") or []),
        f"a unit of its own supervises the core: {scan.get('xray_units')!r}",
    )

    facts = probe_json(
        case, "the core fault",
        product.host_script(
            core_fault_script("restart", CORE_FAULT_RESTART_TIMEOUT_SECONDS),
            timeout=CORE_FAULT_TIMEOUT_SECONDS,
        ),
    )
    require(
        case, not facts.get("error"),
        f"the fault could not be injected: {facts.get('error')!r}",
    )
    killed = facts.get("killed_pid")
    after_cores = facts.get("cores_after") or []
    require(
        case, len(after_cores) == 1 and after_cores[0].get("pid") != killed,
        f"the core the case killed (pid {killed!r}) was not replaced inside "
        f"{CORE_FAULT_RESTART_TIMEOUT_SECONDS}s: {after_cores!r}",
    )
    require(
        case, after_cores[0].get("in_unit"),
        f"the replacement core runs outside {CORE_FAULT_UNIT}: {after_cores[0]!r}",
    )
    unit_before = facts.get("unit_before") or {}
    unit_after = facts.get("unit_after") or {}
    require(
        case,
        unit_after.get("MainPID") == unit_before.get("MainPID")
        and unit_after.get("ActiveEnterTimestamp") == unit_before.get("ActiveEnterTimestamp")
        and unit_after.get("NRestarts") == unit_before.get("NRestarts"),
        "the node's own unit was restarted to bring the core back: "
        f"MainPID {unit_before.get('MainPID')!r} -> {unit_after.get('MainPID')!r}, "
        f"NRestarts {unit_before.get('NRestarts')!r} -> {unit_after.get('NRestarts')!r}",
    )
    require(
        case, unit_after.get("ActiveState") == "active",
        f"{CORE_FAULT_UNIT} is {unit_after.get('ActiveState')!r} after the core was replaced",
    )

    traffic = require_channel_traffic(product, case, host)
    after = channel_state(product, case)
    require_configuration_unchanged(case, before, after, "while the core was replaced")

    return {
        "core_comm": (facts.get("cores_before") or [{}])[0].get("comm"),
        "killed_pid": killed,
        "core_pid_after": after_cores[0].get("pid"),
        "core_ppid_after": after_cores[0].get("ppid"),
        "restart_seconds": facts.get("restart_seconds"),
        "node_main_pid": unit_after.get("MainPID"),
        "node_restarts": unit_after.get("NRestarts"),
        "xray_units": ",".join(facts.get("xray_units") or []),
        "transfer_count": traffic.get("transfer_count"),
    }


# ----------------------------------------------------------------- latency fault
LATENCY_FAULT_CASE_ID = "AIO-FAULT-LATENCY"
LATENCY_FAULT_TIMEOUT_SECONDS = 900
LATENCY_FAULT_DELAY_MS = 300
LATENCY_FAULT_SAMPLES = 3
# One request pays the delay on several server-to-client flights (handshake and
# response), so the observable rise is well above the configured 300 ms; the
# floor is kept under it so a slower machine cannot turn the case red.
LATENCY_FAULT_MINIMUM_RISE_SECONDS = 0.45
LATENCY_FAULT_BASELINE_TOLERANCE_SECONDS = 0.2

LATENCY_FAULT_APPLY_SCRIPT = r"""
ifaces=""
remove() {
    for applied in $ifaces; do
        tc qdisc del dev "$applied" root 2>/dev/null || true
    done
}
for path in /sys/class/net/*; do
    name=$(basename "$path")
    if [[ "$name" == "lo" ]]; then
        continue
    fi
    if ! tc qdisc replace dev "$name" root netem delay DELAY_PLACEHOLDER 2>/dev/null; then
        remove
        echo "latency could not be injected on $name" >&2
        exit 1
    fi
    ifaces="$ifaces $name"
done
echo "delayed:$ifaces"
tc qdisc show | sed -n '1,40p'
"""

LATENCY_FAULT_CLEAR_SCRIPT = r"""
for path in /sys/class/net/*; do
    name=$(basename "$path")
    if [[ "$name" == "lo" ]]; then
        continue
    fi
    tc qdisc del dev "$name" root 2>/dev/null || true
done
echo "cleared"
tc qdisc show | sed -n '1,20p'
"""


def latency_fault_apply_script() -> str:
    return LATENCY_FAULT_APPLY_SCRIPT.replace("DELAY_PLACEHOLDER", f"{LATENCY_FAULT_DELAY_MS}ms").strip()


def public_latency(
    product: AioProduct, host: topology.AioTopology, case_id: str,
) -> List[float]:
    """Time the public Panel surface from the Control Machine, not from the host."""
    samples: List[float] = []
    for _ in range(LATENCY_FAULT_SAMPLES):
        report = host.client_http(product.dashboard_url(), timeout=60)
        status = report["probe"].get("status")
        require(
            case_id, status == 200,
            f"the public Panel surface answered {status!r} while it was being timed: "
            f"{(report.get('stderr') or report.get('stdout') or '').strip()[-600:]!r}",
        )
        seconds = report["probe"].get("seconds")
        require(
            case_id, isinstance(seconds, (int, float)),
            f"the HTTP probe reported no elapsed time: {report['probe']!r}",
        )
        samples.append(float(seconds))
    return samples


def case_public_latency(product: AioProduct) -> Dict[str, Any]:
    """AIO-FAULT-LATENCY: a slower host still works, and the delay is provably gone.

    The fault is a netem delay on every interface of the host under test, which is
    what a degraded link looks like to the client: the Panel answers and the
    tunnels carry payload, only slower. The claim is measured on both sides —
    the request time the Control Machine observes and the transfers the endpoint
    confirms — and the delay is removed in the case's own ``finally``, so a case
    that fails part-way cannot leave the next one measuring a host it slowed.
    """
    host = product.require_installed()
    case = LATENCY_FAULT_CASE_ID
    server_dns.wait_local_user_resync_window(host, case)
    before = channel_state(product, case)
    require(
        case, before.get("unit", {}).get("ActiveState") == "active",
        f"{PANEL_SERVICE} is {before.get('unit', {}).get('ActiveState')!r} before the fault",
    )
    baseline = public_latency(product, host, case)
    traffic: Dict[str, Any] = {}
    cleared: Any = None
    try:
        applied = product.host_script(latency_fault_apply_script(), timeout=120)
        require(
            case, applied.returncode == 0 and "delayed:" in (applied.stdout or ""),
            f"the latency fault could not be injected: "
            f"{(applied.stderr or applied.stdout or '').strip()[-800:]!r}",
        )
        delayed = public_latency(product, host, case)
        traffic = require_channel_traffic(product, case, host)
    finally:
        cleared = product.host_script(LATENCY_FAULT_CLEAR_SCRIPT.strip(), timeout=120)
    require(
        case, cleared is not None and cleared.returncode == 0,
        f"the injected delay could not be removed: "
        f"{(getattr(cleared, 'stderr', '') or '').strip()[-800:]!r}",
    )

    recovered = public_latency(product, host, case)
    baseline_median = _median(baseline)
    delayed_median = _median(delayed)
    recovered_median = _median(recovered)
    require(
        case, delayed_median - baseline_median >= LATENCY_FAULT_MINIMUM_RISE_SECONDS,
        f"the injected {LATENCY_FAULT_DELAY_MS} ms delay did not reach the client: "
        f"{delayed_median:.3f}s against {baseline_median:.3f}s before it",
    )
    require(
        case, recovered_median <= baseline_median + LATENCY_FAULT_BASELINE_TOLERANCE_SECONDS,
        f"the client still waits {recovered_median:.3f}s after the delay was removed, "
        f"against {baseline_median:.3f}s before it",
    )

    after = channel_state(product, case)
    require(
        case, after.get("unit", {}).get("ActiveState") == "active",
        f"{PANEL_SERVICE} is {after.get('unit', {}).get('ActiveState')!r} after the fault",
    )
    require(
        case, after.get("health") == 200,
        f"the Panel health route answered {after.get('health')!r} after the fault",
    )
    require_configuration_unchanged(case, before, after, "while the host was delayed")

    return {
        "delay_ms": str(LATENCY_FAULT_DELAY_MS),
        "baseline_seconds": ",".join(f"{value:.3f}" for value in baseline),
        "delayed_seconds": ",".join(f"{value:.3f}" for value in delayed),
        "recovered_seconds": ",".join(f"{value:.3f}" for value in recovered),
        "transfers_with_delay": traffic.get("transfer_count"),
        "health_after": str(after.get("health")),
    }


def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def case_negative_destination(product: AioProduct) -> Dict[str, Any]:
    """AIO-NEG-DEST: a destination the product's egress policy excludes is denied.

    The product compiles one routing rule that sends private and loopback
    destinations to its block outbound, and the same subscription is used for
    both halves of this case. The permitted control must arrive first: a refusal
    that also happens on a working destination is a broken tunnel, not a policy.
    """
    product.subscription_payloads("AIO-NEG-DEST")
    facts = product.prohibited_facts("AIO-NEG-DEST")
    require("AIO-NEG-DEST", facts.get("control_delivered") is True,
            "the permitted control transfer did not reach the endpoint, so a refusal of the "
            "prohibited destination would prove nothing")
    require("AIO-NEG-DEST", facts.get("delivered") is False,
            "a payload addressed to a private destination the product's routing excludes was "
            f"delivered (status {facts.get('status')!r})")
    require("AIO-NEG-DEST", facts.get("recorded_request_ids") == 0,
            f"the endpoint recorded {facts.get('recorded_request_ids')!r} request(s) sent to a "
            "destination the product excludes")
    return {
        "engine": facts.get("engine"),
        "network": facts.get("network"),
        "control_delivered": facts.get("control_delivered"),
        "delivered": facts.get("delivered"),
        "status": facts.get("status"),
        "reason": facts.get("reason"),
        "endpoint_records": facts.get("endpoint_records"),
    }


def case_foreign_listener(product: AioProduct) -> Dict[str, Any]:
    """AIO-NEG-PORT: preflight refuses a foreign listener and keeps the product's own.

    A repeated install legitimately rediscovers the product on the ports it is
    about to check, so the port guard has exactly two jobs and both are asserted
    here on the installed host: a port this topology leaves free, held by a
    process outside the managed units, must be a conflict, and 443 — held by the
    product's own NGINX — must not be one.
    """
    result = product.host_script(FOREIGN_LISTENER_SCRIPT, timeout=240)
    require("AIO-NEG-PORT", result.returncode == 0,
            f"the port-conflict probe failed: {(result.stderr or result.stdout or '').strip()[-600:]}")
    values = _parse_key_values(result.stdout or "")
    require("AIO-NEG-PORT", values.get("port", "").isdigit(),
            f"the probe found no declared port to hold: {values}")
    require("AIO-NEG-PORT", values.get("foreign") == "refused",
            f"a foreign listener on port {values.get('port')} was accepted as no conflict")
    require("AIO-NEG-PORT", values.get("managed") == "accepted",
            "the product's own listener on 443 was reported as a port conflict")
    require("AIO-NEG-PORT", values.get("released") == "accepted",
            f"port {values.get('port')} stayed a conflict after the foreign listener exited")
    return {
        "port": int(values["port"]),
        "foreign_listener": values.get("foreign"),
        "managed_listener": values.get("managed"),
        "after_release": values.get("released"),
    }


def case_acme_fail_closed(product: AioProduct) -> Dict[str, Any]:
    """AIO-NEG-ACME: the local ACME fixture is reachable only through its pinned opt-in.

    Both directions are asserted, because only the pair is safe: enabling test
    mode must not turn the fixture into an arbitrary-URL option, and the fixture
    must stay unusable without it. The production directory has to remain
    accepted, which is what keeps the default path unchanged.
    """
    result = product.host_script(ACME_FAIL_CLOSED_SCRIPT)
    require("AIO-NEG-ACME", result.returncode == 0,
            f"the ACME validation probe failed: {(result.stderr or result.stdout or '').strip()[-600:]}")
    values = _parse_key_values(result.stdout or "")
    require("AIO-NEG-ACME", values.get("fixture_without_optin") == "refused",
            "the local ACME fixture endpoint was accepted without GOWAVE_ACME_TEST_MODE=1")
    require("AIO-NEG-ACME", values.get("arbitrary_in_test_mode") == "refused",
            "an arbitrary ACME URL was accepted inside test mode")
    require("AIO-NEG-ACME", values.get("unpinned_ca") == "refused",
            "test mode accepted a CA file whose digest does not match the pinned one")
    require("AIO-NEG-ACME", values.get("letsencrypt_production") == "accepted",
            "the production ACME directory was rejected, so the default path changed")
    return {
        "fixture_without_optin": values.get("fixture_without_optin"),
        "arbitrary_in_test_mode": values.get("arbitrary_in_test_mode"),
        "unpinned_ca": values.get("unpinned_ca"),
        "letsencrypt_production": values.get("letsencrypt_production"),
    }


def case_prestart_window(product: AioProduct, context: Any) -> Dict[str, Any]:
    """AIO-PRESTART-WINDOW: the API port is denied while the Node is starting.

    The measurement happens inside the install, because the window exists only
    there: the unit's start is held open after it is up and before the installer
    returns. This case asserts what the install recorded, so a run that removed
    the measurement cannot pass by pointing at an absent fact.
    """
    facts = getattr(product, "prestart_window", None)
    require(
        "AIO-PRESTART-WINDOW", isinstance(facts, dict) and facts,
        "the install recorded no pre-start window: the stall drop-in was not written or "
        "the measurement never ran",
    )
    require("AIO-PRESTART-WINDOW", facts.get("dropin_written") is True,
            f"the stall drop-in was not written: {facts.get('dropin_written')!r}")
    if facts.get("window") == "expired":
        # The watch ended before the install did, so the Node was never observed
        # either way. Measured on ubuntu-26.04 on 2026-12-04, where a degrading
        # APT mirror stretched the install past the old 900-second cap.
        raise CaseIncomplete(
            f"AIO-PRESTART-WINDOW: the watch ended after {PRESTART_WINDOW_SECONDS} s while the "
            f"install was still running, so the Node was never observed: {facts.get('reason')!r}",
        )
    require("AIO-PRESTART-WINDOW", facts.get("listener_bound") is True,
            f"the Node never listened during the window: {facts.get('reason')!r}")
    problems = window_verdict(
        facts.get("foreign_connection") == "refused",
        facts.get("loopback_connection") == "open",
        int(facts.get("deny_rows") or 0) > 0,
    )
    require("AIO-PRESTART-WINDOW", not problems, "; ".join(problems))
    return {
        "listener_bound": facts.get("listener_bound"),
        "foreign_connection": facts.get("foreign_connection"),
        "loopback_connection": facts.get("loopback_connection"),
        "deny_rows": facts.get("deny_rows"),
    }


def case_installer_pin(product: AioProduct) -> Dict[str, Any]:
    """AIO-NEG-PIN: a floating branch or an unverified installer never runs.

    Both halves of the pin are asserted, because either one alone leaves the hole
    open: a branch name must be refused even when a digest is configured, and bytes
    that do not match the digest must be refused even when the commit is a real
    SHA. The last probe calls the product's own install entrypoint with a scratch
    SCRIPT_DIR, so what is proven is that the refusal happens before the installer
    runs — not merely that a validator returns non-zero.
    """
    result = product.host_script(INSTALLER_PIN_SCRIPT, timeout=240)
    require("AIO-NEG-PIN", result.returncode == 0,
            f"the installer-pin probe failed: {(result.stderr or result.stdout or '').strip()[-600:]}")
    values = _parse_key_values(result.stdout or "")
    require("AIO-NEG-PIN", values.get("floating_commit") == "refused",
            "a floating installer branch was accepted as a pinned commit")
    require("AIO-NEG-PIN", values.get("missing_digest") == "refused",
            "a pinned commit was accepted without the mandatory installer digest")
    require("AIO-NEG-PIN", values.get("short_digest") == "refused",
            "an installer digest that is not a 64-hex SHA-256 was accepted")
    require("AIO-NEG-PIN", values.get("pinned_pair") == "accepted",
            "a 40-hex commit with a 64-hex digest was refused, so the pin is unsatisfiable")
    require("AIO-NEG-PIN", values.get("url_names_commit") == "yes",
            "the derived installer URL does not name the pinned commit")
    require("AIO-NEG-PIN", values.get("matching_bytes") == "accepted",
            "an installer whose bytes match the configured digest was refused")
    require("AIO-NEG-PIN", values.get("mismatched_bytes") == "refused",
            "an installer whose bytes do not match the configured digest was accepted")
    require("AIO-NEG-PIN", values.get("scratch_carries_bundle") == "no",
            "the scratch directory carried a bundled installer, so the pinned branch was not the one exercised")
    require("AIO-NEG-PIN", values.get("node_binary_present") == "yes",
            "the node binary was not found, so an untouched installer proves nothing")
    require("AIO-NEG-PIN", values.get("install_refused") == "yes",
            f"install_local_node accepted a floating installer branch as a pin: {values.get('refusal_text', '')}")
    require("AIO-NEG-PIN", values.get("refusal_names_pin") == "yes",
            f"the install was refused, but not by the installer pin: {values.get('refusal_text', '')}")
    require("AIO-NEG-PIN", values.get("installer_untouched") == "yes",
            "the node binary or its unit changed, so an installer ran despite the refused pin")
    return {
        "floating_commit": values.get("floating_commit"),
        "missing_digest": values.get("missing_digest"),
        "short_digest": values.get("short_digest"),
        "pinned_pair": values.get("pinned_pair"),
        "url_names_commit": values.get("url_names_commit"),
        "matching_bytes": values.get("matching_bytes"),
        "mismatched_bytes": values.get("mismatched_bytes"),
        "install_refused": values.get("install_refused"),
        "installer_untouched": values.get("installer_untouched"),
    }


def case_public_dependency(product: AioProduct) -> Dict[str, Any]:
    """AIO-NEG-DEP: the public surface fails with its NGINX dependency and recovers.

    NGINX is what terminates 443 and hands the SNI to the Panel and to Xray, so
    taking it down must remove the public surface while the Panel's loopback API
    keeps answering. The restart is then followed to a deadline rather than
    assumed: a unit that reports active before its listeners are bound would
    otherwise pass, and the recovered public call has to be the same request the
    stopped dependency broke.
    """
    host = product.require_installed()
    before = host.client_http(product.dashboard_url(), expect_status=200, timeout=30)
    require("AIO-NEG-DEP", before["returncode"] == 0,
            f"the public surface did not answer before the dependency was removed: "
            f"{before['probe'].get('error')}")

    stopped = product.host_script("systemctl stop nginx; systemctl is-active nginx || true")
    require("AIO-NEG-DEP", stopped.returncode == 0,
            f"NGINX did not stop: {(stopped.stderr or '').strip()[-400:]}")
    down = host.client_http(product.dashboard_url(), expect_status=200, timeout=20)
    require("AIO-NEG-DEP", down["returncode"] != 0,
            "the public surface still answered with NGINX stopped, so 443 does not depend on it")

    loopback = product.host_script(panel_probe_script())
    values = _parse_key_values(loopback.stdout or "")
    require("AIO-NEG-DEP", values.get("login") == "200",
            f"the Panel itself stopped answering when NGINX stopped: login {values.get('login')!r}")

    started = product.host_script("systemctl start nginx; systemctl is-active nginx || true")
    require("AIO-NEG-DEP", (started.stdout or "").strip() == "active",
            f"NGINX did not come back active: {(started.stdout or '').strip()!r}")

    def recovered() -> bool:
        probe = host.client_http(product.dashboard_url(), expect_status=200, timeout=20)
        return probe["returncode"] == 0

    ready = wait_until(recovered, RECOVERY_TIMEOUT_SECONDS, "the public surface after NGINX returned",
                       interval_seconds=RECOVERY_INTERVAL_SECONDS)
    require("AIO-NEG-DEP", ready,
            f"the public surface did not recover within {RECOVERY_TIMEOUT_SECONDS}s of NGINX restarting")
    return {
        "public_before": before["probe"].get("status"),
        "public_without_dependency": "failed",
        "panel_loopback_login": values.get("login"),
        "public_after_recovery": 200,
    }


VISION_FAILURE_CASE_ID = "VIS-05"
# A name inside the fixture zone that answers, and answers nowhere the run listens:
# the Vision validation of that lineage is what fails. The address has to resolve,
# because a name the resolver does not answer is refused by the direct-DNS
# preflight before any ACME stage runs, and this case would then measure a refusal
# that is not the one it is about. The offset is above every fixture the topology
# places, so nothing in the run binds it and the HTTP-01 request cannot complete.
VISION_FAILURE_DOMAIN = "vision-failed.testbed.internal"
VISION_FAILURE_ADDRESS_OFFSET = 250
# The failed attempt repeats the operator's install, so it runs the same stages
# and gets the same hang ceiling rather than a shorter one that would read a slow
# package step as a defect.
VISION_FAILURE_TIMEOUT_SECONDS = INSTALL_TIMEOUT_SECONDS


def vision_failure_inventory(host: Any, domain: str) -> str:
    """The files a failed Vision stage must leave exactly as it found them.

    Every value is a digest or a single word, because the case compares two runs
    of this script and a prose answer cannot be compared. The lineages are the
    certificate material the rollback has to preserve, the deploy hook and its
    ownership record are the two files the ACME stage owns, and the NGINX digests
    are the tree a half-applied Vision route would show up in.
    """
    lineages = [("panel", host.panel_domain), ("reality", host.reality_domain)]
    if host.vision_domain:
        lineages.append(("vision", host.vision_domain))
    script = [
        "set -uo pipefail",
        "digest_of() {",
        '    if [[ -f "$1" ]]; then sha256sum -- "$1" | cut -d" " -f1; else printf absent; fi',
        "}",
        "lineage_digest() {",
        '    local live="/etc/letsencrypt/live/$1"',
        '    if [[ -f "$live/fullchain.pem" && -f "$live/privkey.pem" ]]; then',
        '        cat "$live/fullchain.pem" "$live/privkey.pem" | sha256sum | cut -d" " -f1',
        "    else",
        "        printf absent",
        "    fi",
        "}",
    ]
    for role, name in lineages:
        script.append(f'echo "lineage_{role}=$(lineage_digest {shlex.quote(name)})"')
    failed = shlex.quote(domain)
    script += [
        f"if [[ -e /etc/letsencrypt/renewal/{domain}.conf"
        f" || -d /etc/letsencrypt/live/{domain} || -d /etc/letsencrypt/archive/{domain} ]]; then",
        '    echo "failed_lineage=present"',
        "else",
        '    echo "failed_lineage=absent"',
        "fi",
        'echo "deploy_hook=$(digest_of /etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh)"',
        'echo "ownership_record=$(digest_of /var/lib/gowave-auto-nginx/recovery/deploy-hook-ownership.json)"',
        'echo "stream_config=$(digest_of /etc/nginx/stream-enabled/gowave-stream.conf)"',
        'echo "http_vhost=$(digest_of /etc/nginx/conf.d/gowave-http.conf)"',
        'if [[ -e /etc/nginx/conf.d/gowave-vision-fallback.conf ]]; then',
        '    echo "vision_fallback=present"',
        "else",
        '    echo "vision_fallback=absent"',
        "fi",
        'if [[ -e /etc/nginx/conf.d/00-bootstrap-acme.conf ]]; then',
        '    echo "bootstrap_vhost=present"',
        "else",
        '    echo "bootstrap_vhost=absent"',
        "fi",
        f'echo "failed_domain_mentions=$(grep -rF -- {failed} /etc/nginx/stream-enabled'
        ' /etc/nginx/conf.d 2>/dev/null | wc -l)"',
        'echo "nginx_active=$(systemctl is-active nginx 2>/dev/null || true)"',
        'if nginx -t -q >/dev/null 2>&1; then echo "nginx_test=0"; else echo "nginx_test=1"; fi',
    ]
    return "\n".join(script) + "\n"


def vision_failure_facts(product: AioProduct, host: Any, domain: str) -> Dict[str, str]:
    result = product.host_script(vision_failure_inventory(host, domain))
    require(VISION_FAILURE_CASE_ID, result.returncode == 0,
            f"the Vision-failure inventory probe exited {result.returncode}: "
            f"{(result.stderr or result.stdout or '').strip()[-800:]}")
    return _parse_key_values(result.stdout or "")


def case_vision_certificate_failure(product: AioProduct) -> Dict[str, Any]:
    """VIS-05: a Vision certificate failure aborts a fresh installation and rolls back.

    Vision belongs to protocol packs 2 and 4. Under the pack model a repeat
    install preserves the composition already served, so a fresh target is
    started beside the installed host, asked for pack 2 with a Vision name the
    fixture resolver steers to an address nothing answers on, and checked for
    the full rollback: the Panel, REALITY and Vision certificate lineages this
    attempt would have issued are removed, the bootstrap ACME vhost and deploy
    hook are gone, and an unrelated certificate lineage that predated the
    attempt is still byte-identical afterwards.
    """
    import ipaddress

    host = product.require_installed()
    aux_name = host.context.resource_name("visfail")
    aux_ip = host.plan._address(14)
    black_hole = str(
        ipaddress.ip_network(host.plan.subnet, strict=False).network_address
        + VISION_FAILURE_ADDRESS_OFFSET
    )
    panel = "visfail-panel.testbed.internal"
    reality = "visfail-reality.testbed.internal"
    cover = "visfail-cover.testbed.internal"
    vision = VISION_FAILURE_DOMAIN
    original_zone = json.loads(json.dumps(host.zone()))
    steered = json.loads(json.dumps(original_zone))
    records = steered.setdefault("records", {})
    records[panel] = {"A": [aux_ip]}
    records[reality] = {"A": [aux_ip]}
    records[cover] = {"A": [aux_ip]}
    records[f"www.{cover}"] = {"A": [aux_ip]}
    records[vision] = {"A": [black_hole]}
    image_alias = target_image.build(host.podman, host.distribution)
    environment = dict(host.install_environment())
    environment["GOWAVE_PODMAN_PANEL_ADDRESS"] = aux_ip
    environment["GOWAVE_COVER_DOMAIN"] = cover
    keep_dir = "/etc/letsencrypt/live/keep-existing"
    facts_script = f"""
import json, subprocess
from pathlib import Path
vision = {vision!r}
live = Path("/etc/letsencrypt/live")
dirs = sorted(p.name for p in live.iterdir() if p.is_dir()) if live.is_dir() else []
mentions = 0
nginx = Path("/etc/nginx")
if nginx.is_dir():
    for path in nginx.rglob("*"):
        if path.is_file():
            try:
                if vision in path.read_text(encoding="utf-8", errors="ignore"):
                    mentions += 1
            except OSError:
                pass
active = subprocess.run(["systemctl", "is-active", "nginx"], capture_output=True, text=True).stdout.strip()
keep = Path({keep_dir!r}) / "probe.txt"
state_path = Path("/var/lib/gowave-auto-nginx/state.json")
state_nodes = 0
state_cascades = 0
state_parse_error = ""
if state_path.is_file():
    try:
        state_doc = json.loads(state_path.read_text(encoding="utf-8"))
        state_nodes = len(state_doc.get("nodes") or [])
        state_cascades = len(state_doc.get("cascades") or {{}})
    except (OSError, ValueError) as exc:
        state_parse_error = str(exc)
print(json.dumps({{
    "lineage_dirs": dirs,
    "failed_domain_mentions": mentions,
    "bootstrap_vhost": Path("/etc/nginx/conf.d/00-bootstrap-acme.conf").exists(),
    "stream_config": Path("/etc/nginx/stream-enabled/gowave-stream.conf").exists(),
    "state_file": state_path.exists(),
    "state_nodes": state_nodes,
    "state_cascades": state_cascades,
    "state_parse_error": state_parse_error,
    "deploy_hook": Path("/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh").exists(),
    "nginx_active": active,
    "keep_marker": keep.read_text(encoding="utf-8") if keep.is_file() else "",
}}))
"""
    attempt = None
    started = time.monotonic()
    host.write_dns_zone(steered)
    try:
        host.podman.run(
            name=aux_name,
            image_alias=image_alias,
            network=host.network,
            aliases=(panel,),
            privileged=True,
            volumes=(f"{host._ca_dir}:{topology.CA_MOUNT}:ro,Z",),
            environment=environment,
            systemd="always",
            extra_args=(
                "--ip", aux_ip,
                "--dns", host.plan.dns_ip,
                *[option for resolver in host.egress_resolvers for option in ("--dns", resolver)],
            ),
        )
        host.podman.wait_systemd(aux_name, timeout_seconds=180)
        seeded = host.podman.exec_bash(
            aux_name,
            f"mkdir -p {keep_dir} && printf keep > {keep_dir}/probe.txt && chmod 0600 {keep_dir}/probe.txt",
            timeout=60,
        )
        require(VISION_FAILURE_CASE_ID, seeded.returncode == 0,
                f"could not seed the unrelated certificate lineage: {(seeded.stderr or '').strip()[-400:]}")
        started = time.monotonic()
        attempt = host.podman.exec_bash(
            aux_name,
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh install --protocol-pack 2 "
            f"{shlex.quote(panel)} {shlex.quote(reality)} "
            f"{shlex.quote(host.admin_email)} {shlex.quote(vision)}",
            check=False,
            timeout=INSTALL_TIMEOUT_SECONDS,
        )
        elapsed = time.monotonic() - started
        output = f"{attempt.stdout or ''}\n{attempt.stderr or ''}"
        probe = host.podman.exec_bash(aux_name, "python3 - <<'PY'\n" + facts_script + "\nPY", timeout=60)
        require(VISION_FAILURE_CASE_ID, probe.returncode == 0,
                f"could not read the fresh host after the failed attempt: {(probe.stderr or '')[-400:]}")
        facts = json.loads((probe.stdout or "").strip().splitlines()[-1])
    finally:
        try:
            host.podman.remove(aux_name)
        except Exception:
            pass
        host.write_dns_zone(original_zone)

    require(VISION_FAILURE_CASE_ID, attempt is not None and attempt.returncode != 0,
            f"the install asking for an unissuable Vision certificate exited 0:\n{output[-2500:]}")
    require(VISION_FAILURE_CASE_ID,
            f"Acquiring Let's Encrypt TLS certificate for VLESS Vision ({vision})" in output,
            "the fresh attempt never reached the Vision certificate stage:\n" + output[-2500:])
    require(VISION_FAILURE_CASE_ID,
            "ACME certificate lineage rollback completed successfully." in output,
            "the failed Vision stage did not report a complete lineage rollback:\n" + output[-2500:])
    require(VISION_FAILURE_CASE_ID, "CRITICAL: ACME rollback incomplete" not in output,
            "the failed Vision stage reported an incomplete rollback:\n" + output[-2500:])
    require(VISION_FAILURE_CASE_ID, facts.get("keep_marker") == "keep",
            f"the failed attempt deleted or changed a pre-existing certificate lineage: {facts.get('keep_marker')!r}")
    require(VISION_FAILURE_CASE_ID, facts.get("lineage_dirs") == ["keep-existing"],
            f"the failed attempt left certificate lineages behind: {facts.get('lineage_dirs')!r}")
    require(VISION_FAILURE_CASE_ID, facts.get("failed_domain_mentions") == 0,
            f"the failed attempt left {facts.get('failed_domain_mentions')!r} reference(s) to {vision} in NGINX")
    require(VISION_FAILURE_CASE_ID, facts.get("bootstrap_vhost") is False,
            "the failed attempt left the bootstrap ACME vhost behind")
    require(VISION_FAILURE_CASE_ID,
            facts.get("stream_config") is False and facts.get("deploy_hook") is False
            and facts.get("state_parse_error") == "" and facts.get("state_nodes") == 0
            and facts.get("state_cascades") == 0,
            f"the failed attempt left managed artifacts behind: {facts!r}")
    return {
        "attempt_returncode": attempt.returncode,
        "attempt_seconds": round(elapsed, 1),
        "vision_stage": "reached",
        "rollback": "complete",
        "failed_lineage": "absent",
        "lineage_panel": True,
        "lineage_reality": True,
        "deploy_hook": False,
        "failed_domain_mentions": facts.get("failed_domain_mentions"),
        "bootstrap_vhost": facts.get("bootstrap_vhost"),
        "public_panel": "untouched",
    }


def nginx_config_facts(
    podman: Any, container: str, case_id: str, mode: str, primary_domain: str,
    timeout: int = NGX_CONFIG_PROBE_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """One phase of the configuration contract, measured on one role.

    ``mode`` is the phase name the probe reports back: ``before`` plants nothing,
    ``break`` writes an invalid snippet and drives the product's reload guard,
    and ``restore`` removes it and drives the same guard again.
    """
    result = podman.exec_bash(
        container, ngx_config_script(mode, primary_domain), check=False, timeout=timeout,
    )
    return probe_json(case_id, f"the NGINX {mode} probe on {container}", result)


def require_generated_nginx_config(case_id: str, role: str, facts: Dict[str, Any]) -> None:
    """The generated tree is valid, complete, and behind the guard the product ships.

    ``nginx -t`` alone would pass on an empty configuration, so the dump is read
    too: the tree has to carry the deployment's own server name and the stream
    SNI routing both roles are built around.
    """
    service = facts.get("before_hook") or {}
    require(case_id, facts.get("mode") == "before",
            f"{role}: the baseline probe answered for {facts.get('mode')!r}, not for the untouched tree")
    require(case_id, service.get("active") == "active",
            f"{role}: NGINX reports {service.get('active')!r} before the case touched its configuration")
    test = facts.get("test") or {}
    require(case_id, test.get("returncode") == 0,
            f"{role}: the generated NGINX configuration does not pass `nginx -t`:\n{test.get('tail', '')}")
    dump = facts.get("dump") or {}
    require(case_id, dump.get("returncode") == 0 and int(dump.get("bytes") or 0) > 0,
            f"{role}: `nginx -T` produced no configuration dump: {dump.get('tail', '')}")
    require(case_id, dump.get("ssl_preread"),
            f"{role}: the generated configuration carries no ssl_preread SNI routing")
    require(case_id, dump.get("primary_server_name"),
            f"{role}: the generated configuration carries no server_name for "
            f"{facts.get('primary_domain')!r}")
    require(case_id, facts.get("config_files"),
            f"{role}: the product generated no NGINX configuration file")
    require(case_id, not (facts.get("snippet") or {}).get("present_before"),
            f"{role}: {NGX_CONFIG_SNIPPET} existed before the case planted it")
    hook = facts.get("hook") or {}
    require(case_id, hook.get("present"),
            f"{role}: the managed ACME deploy hook {NGX_CONFIG_HOOK} is missing, so a renewal "
            "would never reload NGINX")
    require(case_id, hook.get("executable"),
            f"{role}: the managed ACME deploy hook {NGX_CONFIG_HOOK} is not executable")
    require(case_id, str(service.get("main_pid") or "").isdigit(),
            f"{role}: NGINX reported no panel PID ({service.get('main_pid')!r})")
    require(case_id, service.get("worker_pids"),
            f"{role}: NGINX reported no node process, so a reload could not be observed")
    require(case_id, int(service.get("listeners_443") or 0) >= 1,
            f"{role}: nothing listens on 443 while the generated configuration is loaded")


def require_refused_reload(
    case_id: str, role: str, before: Dict[str, Any], broken: Dict[str, Any],
) -> None:
    """An invalid configuration must fail `nginx -t` and must not reach the panel.

    The three facts are one conclusion: the guard saw the broken tree, refused,
    and left the running panel, its nodes and its listener exactly as they
    were. Requiring the whole trio is what tells "the reload was suppressed" from
    "the hook crashed before it could matter".

    The node baseline is the break phase's own reading, taken after the snippet
    was planted and before the guard ran: comparing against the earlier baseline
    phase would count any reload that happened between the two probes as a reload
    the guard caused, which is what the phase itself is here to measure.
    """
    require(case_id, broken.get("mode") == "break",
            f"{role}: the failing probe answered for {broken.get('mode')!r}")
    require(case_id, (broken.get("snippet") or {}).get("present"),
            f"{role}: the invalid snippet {NGX_CONFIG_SNIPPET} was not written")
    test = broken.get("test") or {}
    require(case_id, test.get("returncode") != 0,
            f"{role}: the invalid snippet in {NGX_CONFIG_SNIPPET} left `nginx -t` succeeding, so the "
            "tree NGINX validates is not the tree the product generates")
    tail = test.get("tail") or ""
    require(case_id, NGX_CONFIG_DIRECTIVE in tail and "zz-gowave-e2e-broken.conf" in tail,
            f"{role}: `nginx -t` failed without naming the planted snippet:\n{tail}")
    hook = broken.get("hook") or {}
    require(case_id, hook.get("returncode") == 0,
            f"{role}: the managed deploy hook exited {hook.get('returncode')!r} on an invalid "
            f"configuration instead of leaving NGINX alone: {hook.get('stderr') or hook.get('stdout')}")
    baseline = before.get("before_hook") or {}
    same_phase = broken.get("before_hook") or {}
    after = broken.get("after_hook") or {}
    require(case_id, same_phase.get("worker_pids"),
            f"{role}: the break probe read no worker before driving the guard "
            f"({same_phase.get('worker_pids')!r}), so no reload could be observed")
    require(case_id, after.get("active") == "active",
            f"{role}: NGINX stopped after the deploy hook ran against an invalid configuration")
    require(case_id, after.get("main_pid") == baseline.get("main_pid"),
            f"{role}: the deploy hook replaced the NGINX master on an invalid configuration "
            f"({baseline.get('main_pid')} -> {after.get('main_pid')})")
    appeared = sorted(set(after.get("worker_pids") or []) - set(same_phase.get("worker_pids") or []))
    require(case_id, not appeared,
            f"{role}: the deploy hook reloaded NGINX with an invalid configuration "
            f"({same_phase.get('worker_pids')} -> {after.get('worker_pids')})")
    require(case_id, int(after.get("listeners_443") or 0) >= 1,
            f"{role}: the 443 listener disappeared while the loaded configuration was untouched")


def require_reload_after_restore(
    case_id: str, role: str, before: Dict[str, Any], restored: Dict[str, Any],
) -> None:
    """A valid tree must be reloaded — and reloaded, not restarted."""
    require(case_id, restored.get("mode") == "restore",
            f"{role}: the restoring probe produced no report ({restored.get('error') or restored})")
    require(case_id, not (restored.get("snippet") or {}).get("present"),
            f"{role}: the invalid snippet {NGX_CONFIG_SNIPPET} survived the restore")
    test = restored.get("test") or {}
    require(case_id, test.get("returncode") == 0,
            f"{role}: the restored configuration still fails `nginx -t`:\n{test.get('tail', '')}")
    hook = restored.get("hook") or {}
    require(case_id, hook.get("returncode") == 0,
            f"{role}: the managed deploy hook exited {hook.get('returncode')!r} on a valid "
            f"configuration: {hook.get('stderr') or hook.get('stdout')}")
    baseline = before.get("before_hook") or {}
    after = restored.get("after_hook") or {}
    appeared = sorted(set(after.get("worker_pids") or []) - set(baseline.get("worker_pids") or []))
    require(case_id, appeared,
            f"{role}: the deploy hook did not reload NGINX once the configuration was valid again "
            f"(nodes stayed {baseline.get('worker_pids')} after "
            f"{restored.get('reload_waited_seconds')}s)")
    require(case_id, after.get("main_pid") == baseline.get("main_pid"),
            f"{role}: the configuration change replaced the NGINX master instead of reloading it "
            f"({baseline.get('main_pid')} -> {after.get('main_pid')})")
    require(case_id, after.get("active") == "active",
            f"{role}: NGINX is {after.get('active')!r} after the reload")
    require(case_id, int(after.get("listeners_443") or 0) >= 1,
            f"{role}: nothing listens on 443 after the reload")


def _restore_nginx_configuration(
    podman: Any, container: str, primary_domain: str,
) -> Dict[str, Any]:
    """Remove the planted snippet and drive a real reload, never masking a finding.

    This runs from a ``finally`` block, so it reports its own failure instead of
    raising: the case's primary assertion is what the operator needs to read.
    The runner's deadline is the exception — it says the harness, not the
    product, ran out of time, so it passes through and the case is finished by
    the runner's budget branch instead of being turned into a restore failure.
    """
    try:
        result = podman.exec_bash(
            container, ngx_config_script("restore", primary_domain), check=False,
            timeout=NGX_CONFIG_PROBE_TIMEOUT_SECONDS,
        )
    except CaseTimeout:
        raise
    except Exception as error:  # noqa: BLE001 - cleanup must not hide the primary finding
        return {"error": f"{type(error).__name__}: {error}"}
    detail = (result.stderr or result.stdout or "").strip()[-600:]
    if result.returncode != 0:
        return {"error": f"the restore probe exited {result.returncode}: {detail}"}
    try:
        return json.loads(result.stdout or "")
    except json.JSONDecodeError:
        return {"error": f"the restore probe did not print JSON: {(result.stdout or '')[:300]}"}


def nginx_config_reload_contract(
    podman: Any, container: str, case_id: str, role: str, primary_domain: str,
) -> Dict[str, Any]:
    """Prove the generated configuration is valid and a broken one is never loaded.

    The snippet is planted and removed either way, so the host is left with the
    configuration the product generated even when an assertion fails.
    """
    before = nginx_config_facts(podman, container, case_id, "before", primary_domain)
    require_generated_nginx_config(case_id, role, before)
    broken: Dict[str, Any] = {}
    try:
        broken = nginx_config_facts(podman, container, case_id, "break", primary_domain)
        require_refused_reload(case_id, role, before, broken)
    finally:
        restored = _restore_nginx_configuration(podman, container, primary_domain)
    require_reload_after_restore(case_id, role, before, restored)
    return {
        "role": role,
        "primary_domain": primary_domain,
        "generated_config_files": len(before.get("config_files") or []),
        "generated_config_dump_bytes": (before.get("dump") or {}).get("bytes"),
        "generated_config_sha256": (before.get("dump") or {}).get("sha256"),
        "generated_config_server_names": (before.get("dump") or {}).get("server_name_lines"),
        "invalid_configuration": {
            "nginx_test_returncode": (broken.get("test") or {}).get("returncode"),
            "nginx_test_tail": (broken.get("test") or {}).get("tail"),
            "hook_returncode": (broken.get("hook") or {}).get("returncode"),
            "hook_stdout": (broken.get("hook") or {}).get("stdout"),
            "hook_stderr": (broken.get("hook") or {}).get("stderr"),
            "master_pid": (broken.get("after_hook") or {}).get("main_pid"),
            "worker_pids_before_hook": (broken.get("before_hook") or {}).get("worker_pids"),
            "worker_pids": (broken.get("after_hook") or {}).get("worker_pids"),
            "listener_443": (broken.get("after_hook") or {}).get("listeners_443"),
        },
        "restored_configuration": {
            "nginx_test_returncode": (restored.get("test") or {}).get("returncode"),
            "hook_returncode": (restored.get("hook") or {}).get("returncode"),
            "master_pid": (restored.get("after_hook") or {}).get("main_pid"),
            "worker_pids_before": (before.get("before_hook") or {}).get("worker_pids"),
            "worker_pids_after": (restored.get("after_hook") or {}).get("worker_pids"),
            "reload_waited_seconds": restored.get("reload_waited_seconds"),
        },
    }


def case_nginx_config(product: AioProduct) -> Dict[str, Any]:
    """NGX-05: the generated configuration validates and a broken one never reloads.

    The product generates the NGINX tree and then relies on one guard everywhere
    it touches the running panel: `nginx -t` first, reload only if it passes.
    The case drives that guard through the file the product itself installs —
    the Certbot deploy hook that fires on every renewal — because an unattended
    renewal is exactly when an invalid tree would otherwise reach NGINX.

    Nothing is reimplemented: the snippet is a file the generated tree cannot
    contain, and the guard is the product's own script. What the case asserts is
    the pair of behaviours that file has to have — refuse a broken tree, reload a
    valid one — and that the refusal left the running panel serving.
    """
    host = product.require_installed()
    return nginx_config_reload_contract(
        product.podman, host.target_name, NGX_CONFIG_CASE_ID, "the All-in-One host", PANEL_DOMAIN,
    )


def acme_renewal_facts(
    podman: Any, container: str, case_id: str, mode: str, domain: str, ca_file: str,
    timeout: int = ACME_PROBE_TIMEOUT_SECONDS, reload_wait: int = ACME_RENEWAL_WAIT_SECONDS,
) -> Dict[str, Any]:
    """One phase of the ACME contract: the lineage as it is, or renewed and read again."""
    result = podman.exec_bash(
        container, acme_renewal_script(mode, domain, ca_file, reload_wait),
        check=False, timeout=timeout,
    )
    return probe_json(case_id, f"the ACME {mode} probe on {container}", result)


def require_webroot_lineage(case_id: str, role: str, domain: str, facts: Dict[str, Any]) -> None:
    """Certbot's own renewal record describes the webroot lineage the install used.

    The record is what an unattended renewal reads, so an ``authenticator`` or
    ``webroot_path`` that differs from the install's would make the renewal
    validate through a route this case never observes — or fail outright.
    """
    lineage = facts.get("lineage") or {}
    values = lineage.get("values") or {}
    require(case_id, lineage.get("present"),
            f"{role}: Certbot keeps no renewal lineage at {lineage.get('path')!r} for {domain}, "
            "so the installed certificate would never be renewed")
    require(case_id, values.get("authenticator") == "webroot",
            f"{role}: the renewal lineage for {domain} authenticates as "
            f"{values.get('authenticator')!r} instead of the webroot method the install used")
    webroots = values.get("webroot_paths") or []
    require(case_id, webroots == [ACME_WEBROOT],
            f"{role}: the renewal lineage for {domain} writes its challenge under "
            f"{webroots!r} (certbot recorded {values.get('webroot_path')!r}) instead of "
            f"[{ACME_WEBROOT!r}], which is the path the port 80 vhost serves")
    require(case_id, values.get("server") == acme_fixture.ACME_DIRECTORY_URL,
            f"{role}: the renewal lineage for {domain} points at {values.get('server')!r} "
            f"instead of this run's ACME directory {acme_fixture.ACME_DIRECTORY_URL!r}")


def require_certificate_was_issued_in_this_run(
    case_id: str, role: str, domain: str, facts: Dict[str, Any], now: float,
) -> Dict[str, Any]:
    """The installed leaf is fresh, so it came from this run and not from an image.

    A certificate baked into an image or copied in by the harness would still be
    served, still chain to the fixture CA, and still pass a TLS case — its
    ``notBefore`` is the one fact that puts its issuance inside this run.

    Readability is the reader's exit status, not a ``subject`` field: Certbot
    builds a SAN-only CSR with no subject at all, so the certificate this product
    legitimately obtains has an empty subject and only the SAN carries the name.
    """
    live = facts.get("live") or {}
    require(case_id, live.get("present"),
            f"{role}: no certificate is installed at {live.get('path')!r} for {domain}")
    require(case_id, live.get("returncode") == 0,
            f"{role}: the installed certificate for {domain} could not be read: "
            f"{live.get('path')!r} (`openssl x509` exited {live.get('returncode')!r}: "
            f"{live.get('error') or 'no diagnostics'})")
    issued = live.get("not_before_epoch")
    require(case_id, isinstance(issued, int),
            f"{role}: the installed certificate reports no parseable notBefore "
            f"({live.get('not_before')!r})")
    require(case_id, issued >= int(now) - ACME_ISSUANCE_WINDOW_SECONDS,
            f"{role}: the certificate installed for {domain} was issued at "
            f"{live.get('not_before')!r}, more than {ACME_ISSUANCE_WINDOW_SECONDS}s before this "
            "case ran, so it was seeded rather than obtained through the operator's ACME path")
    return {
        "serial": live.get("serial"),
        "not_before": live.get("not_before"),
        "not_after": live.get("not_after"),
        "san": live.get("san"),
        "issuer": live.get("issuer"),
        "installed_certificates": len(facts.get("archive") or []),
    }


def require_webroot_route(case_id: str, role: str, domain: str, probe: Dict[str, Any]) -> Dict[str, Any]:
    """The product's own port 80 vhost serves the token a validator has to fetch.

    The token is fetched from the Control Machine, not from the host: what an ACME
    validator sees is a request over the network to the challenge URL, so a file
    read from the host would prove the wrong thing.
    """
    report = probe.get("probe") or {}
    require(case_id, probe.get("returncode") == 0,
            f"{role}: an independent client could not fetch "
            f"http://{domain}/.well-known/acme-challenge/ through the product's port 80 vhost: "
            f"{report.get('error') or (probe.get('stderr') or '').strip()[-600:]}")
    require(case_id, report.get("status") == 200,
            f"{role}: the product's port 80 vhost answered {report.get('status')!r} for "
            f"http://{domain}/.well-known/acme-challenge/ instead of serving the token")
    return {
        "url": report.get("url"),
        "status": report.get("status"),
        "body_length": report.get("body_length"),
        "body_sha256": report.get("body_sha256"),
    }


def _archive_sequence(entry: Dict[str, Any]) -> int:
    name = os.path.basename(str(entry.get("path") or ""))
    digits = "".join(character for character in name if character.isdigit())
    return int(digits or 0)


def require_renewal_issued(case_id: str, role: str, domain: str, facts: Dict[str, Any]) -> Dict[str, Any]:
    """A forced renewal performs a real HTTP-01 challenge and yields a new certificate.

    Issuance is the validator's own verdict: the fixture directory is not
    configured to accept challenges without fetching them, so a new certificate
    with a new serial and a later ``notBefore`` can only exist after a successful
    HTTP-01 fetch from the challenge URL. The challenge type is read from
    Certbot's log for this invocation, which is what rules out a DNS-01 or
    TLS-ALPN-01 path that the route probe could never have observed.
    """
    renewal = facts.get("renewal") or {}
    require(case_id, facts.get("mode") == "renew",
            f"{role}: the renewal probe answered for {facts.get('mode')!r}")
    require(case_id, renewal.get("returncode") == 0,
            f"{role}: `certbot renew --force-renewal` for {domain} exited "
            f"{renewal.get('returncode')!r}: {renewal.get('tail')}")
    transcript = "\n".join([
        str(facts.get("certbot_log") or ""),
        str(renewal.get("stdout") or ""),
        str(renewal.get("stderr") or ""),
    ])
    attempts = renewal.get("attempts") or []
    require(case_id, f"http-01 challenge for {domain}" in transcript,
            f"{role}: the renewal for {domain} performed no HTTP-01 challenge in "
            f"{len(attempts)} attempt(s) ({[item.get('returncode') for item in attempts]}), so the "
            f"challenge route this case validates is not the one that was used (a CA that "
            f"reuses a valid authorization asks for no challenge at all): "
            f"{transcript.strip()[-800:]}")
    require(case_id, CERTBOT_RENEWAL_SUCCEEDED in transcript,
            f"{role}: `certbot renew` for {domain} exited 0 without printing its "
            f"completed-renewal summary ({CERTBOT_RENEWAL_SUCCEEDED!r}), so no certificate "
            f"was received: {renewal.get('tail')}")
    before = facts.get("archive") or []
    after = facts.get("archive_after") or []
    before_seq = max((_archive_sequence(item) for item in before), default=0)
    after_seq = max((_archive_sequence(item) for item in after), default=0)
    require(case_id,
            (after_seq > before_seq) or (before_seq == 0 and after_seq == 0 and len(after) > len(before)),
            f"{role}: the archive for {domain} holds {len(after)} certificate(s) after a forced "
            f"renewal, the same count it held before it ({[item.get('path') for item in after]})")
    old = facts.get("live") or {}
    new = facts.get("live_after") or {}
    require(case_id, old.get("serial") and new.get("serial") and old.get("serial") != new.get("serial"),
            f"{role}: the renewed lineage for {domain} still reports certificate serial "
            f"{new.get('serial')!r}")
    issued, renewed = old.get("not_before_epoch"), new.get("not_before_epoch")
    require(case_id, isinstance(renewed, int) and isinstance(issued, int) and renewed > issued,
            f"{role}: the renewed certificate for {domain} is not newer than the one it replaced "
            f"({old.get('not_before')!r} -> {new.get('not_before')!r})")
    return {
        "returncode": renewal.get("returncode"),
        "duration_seconds": renewal.get("duration_seconds"),
        "challenge": f"http-01 for {domain}",
        "attempts": len(attempts),
        "authorization_reused": len(attempts) > 1,
        "installed_certificates_before": len(before),
        "installed_certificates_after": len(after),
        "serial_before": old.get("serial"),
        "serial_after": new.get("serial"),
        "not_before_before": old.get("not_before"),
        "not_before_after": new.get("not_before"),
        "certbot_tail": str(renewal.get("tail") or "")[-600:],
    }


def require_renewed_certificate_is_served(
    case_id: str, role: str, domain: str, facts: Dict[str, Any], report: Dict[str, Any],
    expected_status: int,
) -> Dict[str, Any]:
    """The handshake a client gets now carries the certificate the renewal issued.

    Reloading NGINX onto a new lineage is the only way the served leaf can change,
    so matching the client's ``notBefore`` to the renewed file is what proves the
    renewal reached the public surface rather than only the disk.
    """
    verified = require_client_certificate(case_id, role, domain, report, expected_status)
    renewed = (facts.get("live_after") or {}).get("not_before_epoch")
    require(case_id, isinstance(renewed, int),
            f"{role}: the renewed certificate for {domain} reports no parseable notBefore")
    served = verified.get("not_before")
    expected = datetime.fromtimestamp(renewed, timezone.utc).isoformat()
    require(case_id, served == expected,
            f"{role}: the certificate served for {domain} starts at {served!r}, not at the "
            f"{expected!r} the renewal issued, so NGINX is still serving the replaced lineage")
    return verified


def require_renewal_reloaded_nginx(
    case_id: str, role: str, facts: Dict[str, Any],
) -> Dict[str, Any]:
    """The product's deploy hook reloaded the panel onto the renewed lineage.

    A renewal that never reloads leaves NGINX serving the expired certificate
    until the next restart, which is the exact failure the managed hook exists to
    prevent; replacing the panel instead of reloading it would drop the
    listeners the hook is supposed to leave alone.
    """
    baseline = facts.get("service") or {}
    refreshed = facts.get("service_after") or {}
    require(case_id, baseline.get("worker_pids"),
            f"{role}: the renewal probe read no worker before the renewal "
            f"({baseline.get('worker_pids')!r}), so no reload could be observed")
    require(case_id, refreshed.get("active") == "active",
            f"{role}: NGINX is {refreshed.get('active')!r} after the renewal")
    require(case_id, refreshed.get("main_pid") == baseline.get("main_pid"),
            f"{role}: the renewal replaced the NGINX master "
            f"({baseline.get('main_pid')} -> {refreshed.get('main_pid')}) instead of reloading it")
    appeared = sorted(set(refreshed.get("worker_pids") or []) - set(baseline.get("worker_pids") or []))
    require(case_id, appeared,
            f"{role}: the product's deploy hook did not reload NGINX after the renewal "
            f"(nodes stayed {baseline.get('worker_pids')} for "
            f"{facts.get('reload_waited_seconds')}s)")
    require(case_id, int(refreshed.get("listeners_443") or 0) >= 1,
            f"{role}: nothing listens on 443 after the renewal reloaded NGINX")
    test = facts.get("test_after") or {}
    require(case_id, test.get("returncode") == 0,
            f"{role}: the configuration fails `nginx -t` after the renewal:\n{test.get('tail', '')}")
    return {
        "master_pid": refreshed.get("main_pid"),
        "worker_pids_before": baseline.get("worker_pids"),
        "worker_pids_after": refreshed.get("worker_pids"),
        "listener_443": refreshed.get("listeners_443"),
        "nginx_test_returncode": test.get("returncode"),
        "reload_waited_seconds": facts.get("reload_waited_seconds"),
    }


def _acme_route_probe(
    product: AioProduct, case_id: str, role: str, domain: str,
) -> Dict[str, Any]:
    """Place a token in the product's webroot and fetch it as a validator would.

    The token is removed in a ``finally`` block: a case that fails must not leave
    a challenge file behind for the next renewal or for a later case to read.
    """
    token = uuid.uuid4().hex
    body = f"gowave-e2e-acme-{token}"
    directory = f"{ACME_WEBROOT}/.well-known/acme-challenge"
    challenge = f"{directory}/{token}"
    write = product.host_script(
        f"install -d -m 0755 {shlex.quote(directory)} && "
        f"printf '%s' {shlex.quote(body)} > {shlex.quote(challenge)}",
        timeout=60,
    )
    try:
        require(case_id, write.returncode == 0,
                f"{role}: the case could not write a challenge token into the product's ACME "
                f"webroot: {(write.stderr or write.stdout or '').strip()[-600:]}")
        return product.host.client_http(
            f"http://{domain}/.well-known/acme-challenge/{token}",
            expect_status=200, expect_body=body, timeout=ACME_ROUTE_TIMEOUT_SECONDS,
        )
    finally:
        product.host_script(f"rm -f {shlex.quote(challenge)}", timeout=60)


def acme_renewal_contract(
    product: AioProduct, case_id: str, role: str, domain: str,
    container: str = "", expected_status: int = 200,
) -> Dict[str, Any]:
    """Prove issuance and renewal run through the target's own webroot route.

    Four observations make one conclusion, and none of them substitutes for
    another: Certbot's renewal record names the webroot method, the product's
    port 80 vhost serves a token written into that webroot to an independent
    client, a forced renewal performs an HTTP-01 challenge and yields a new
    serial, and the certificate the client now receives is that renewed leaf
    behind a reloaded — not restarted — NGINX.
    """
    host = product.require_installed()
    target = container or host.target_name
    ca_file = str(host.install_environment().get("GOWAVE_ACME_TEST_CA_FILE", ""))
    now = time.time()
    before = acme_renewal_facts(product.podman, target, case_id, "before", domain, ca_file)
    require_webroot_lineage(case_id, role, domain, before)
    installed = require_certificate_was_issued_in_this_run(case_id, role, domain, before, now)
    route = require_webroot_route(
        case_id, role, domain, _acme_route_probe(product, case_id, role, domain),
    )
    renewed = acme_renewal_facts(product.podman, target, case_id, "renew", domain, ca_file)
    issuance = require_renewal_issued(case_id, role, domain, renewed)
    served = require_renewed_certificate_is_served(
        case_id, role, domain, renewed,
        host.client_http(f"https://{domain}{product.dashboard_path()}", expect_status=expected_status,
                         expect_san=[domain], timeout=30),
        expected_status,
    )
    reload_facts = require_renewal_reloaded_nginx(case_id, role, renewed)
    return {
        "role": role,
        "domain": domain,
        "webroot": ACME_WEBROOT,
        "lineage": (before.get("lineage") or {}).get("values"),
        "installed_certificate": installed,
        "challenge_route": route,
        "renewal": issuance,
        "served_after_renewal": served,
        "reload": reload_facts,
    }


def case_acme_renewal(product: AioProduct) -> Dict[str, Any]:
    """ACME-01: the certificate serving the Panel is issued and renewed for real.

    The product does not ship a certificate: it asks the pinned ACME directory
    for one through Certbot's webroot method, and the port 80 vhost it generated
    is what the validator fetches. The case never writes a certificate and never
    answers a challenge itself — it plants one token to prove the route, then lets
    Certbot renew the lineage and checks that the leaf a client receives changed.
    """
    return acme_renewal_contract(product, ACME_CASE_ID, "the All-in-One host", PANEL_DOMAIN)


def acme_outage_facts(
    podman: Any, container: str, case_id: str, mode: str, webroot_mode: str = "",
    timeout: int = ACME_PROBE_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """One outage phase: install the failure, remove it, or report what it left behind."""
    result = podman.exec_bash(
        container, acme_outage_script(mode, webroot_mode), check=False, timeout=timeout,
    )
    return probe_json(case_id, f"the ACME outage {mode} probe on {container}", result)


def acme_renewal_attempt(
    podman: Any, container: str, case_id: str, domain: str, ca_file: str,
) -> Dict[str, Any]:
    """A forced renewal that is expected to fail, with no reload budget to spend."""
    return acme_renewal_facts(
        podman, container, case_id, "renew", domain, ca_file,
        reload_wait=ACME_OUTAGE_RELOAD_WAIT_SECONDS,
    )


def require_challenge_route_is_down(
    case_id: str, role: str, domain: str, probe: Dict[str, Any],
) -> Dict[str, Any]:
    """Positive control: the token route really stopped answering before Certbot is blamed.

    A renewal that fails while the route still serves tokens would mean the case
    broke something else, and the failure it then reported would name the wrong
    cause; the control is what keeps the assertion attributable.
    """
    report = probe.get("probe") or {}
    served = probe.get("returncode") == 0 and report.get("status") == 200
    require(case_id, not served,
            f"{role}: the product's port 80 vhost still served a challenge token for {domain} "
            "after the webroot was closed, so the challenge outage this phase measures never "
            "happened")
    return {
        "url": report.get("url"),
        "status": report.get("status"),
        "returncode": probe.get("returncode"),
        "error": (report.get("error") or (probe.get("stderr") or "").strip()[-300:]),
    }


def require_directory_is_unreachable(
    case_id: str, role: str, facts: Dict[str, Any], reachable: bool,
) -> Dict[str, Any]:
    """Positive control for the directory phase: the name now answers loopback.

    Certbot resolves the pinned directory per invocation, so pointing that name
    at the target itself is an outage it has to notice; reading the resolution
    back proves the outage was in place instead of assuming it.
    """
    resolution = str(facts.get("resolution_after") or facts.get("resolution") or "")
    loopback = "127.0.0.1" in resolution
    require(case_id, loopback is not reachable,
            f"{role}: the target resolved {acme_fixture.FIXTURE_HOST} to {resolution!r} when the "
            f"directory was supposed to be {'reachable' if reachable else 'unreachable'}")
    return {"resolution": resolution, "loopback": loopback}


FAILED_RENEWAL_MARKERS = {
    "challenge": ("Some challenges have failed", "Challenge failed", "unauthorized"),
    "directory": ("Connection refused", "ConnectionError", "Max retries exceeded",
                  "Failed to establish a new connection"),
}


def require_renewal_failed(
    case_id: str, role: str, domain: str, facts: Dict[str, Any], kind: str,
) -> Dict[str, Any]:
    """A forced renewal reports the failure this phase installed, and no certificate.

    Certbot exits non-zero and quotes the validator's own verdict, so the failure
    is attributable to the outage rather than to a client that could not reach the
    host: the same transcript has to carry the HTTP-01 attempt for this domain, or
    the directory's own connection error.
    """
    renewal = facts.get("renewal") or {}
    transcript = "\n".join([
        str(facts.get("certbot_log") or ""),
        str(renewal.get("stdout") or ""),
        str(renewal.get("stderr") or ""),
    ])
    require(case_id, facts.get("mode") == "renew",
            f"{role}: the failed-attempt probe answered for {facts.get('mode')!r}")
    require(case_id, renewal.get("returncode") not in (0, None),
            f"{role}: `certbot renew --force-renewal` for {domain} exited "
            f"{renewal.get('returncode')!r} although the {kind} was down, so the outage never "
            f"reached the renewal this case is about (a CA that reuses a valid authorization "
            f"asks for no challenge at all): {transcript.strip()[-800:]}")
    if kind == "challenge":
        require(case_id, f"http-01 challenge for {domain}" in transcript,
                f"{role}: the renewal for {domain} never attempted an HTTP-01 challenge, so the "
                f"challenge route that failed is not the one it used: "
                f"{transcript.strip()[-800:]}")
    markers = FAILED_RENEWAL_MARKERS[kind]
    matched = [marker for marker in markers if marker in transcript]
    require(case_id, matched,
            f"{role}: the renewal for {domain} failed without naming the {kind} it was denied: "
            f"{transcript.strip()[-800:]}")
    require(case_id, CERTBOT_RENEWAL_SUCCEEDED not in transcript,
            f"{role}: the renewal for {domain} reported a completed renewal while the "
            f"{kind} was down: {transcript.strip()[-800:]}")
    return {
        "returncode": renewal.get("returncode"),
        "reported": matched,
        "duration_seconds": renewal.get("duration_seconds"),
        "tail": str(renewal.get("tail") or "")[-600:],
    }


def require_failure_left_the_lineage_alone(
    case_id: str, role: str, domain: str, facts: Dict[str, Any],
) -> Dict[str, Any]:
    """A failed renewal neither replaced nor extended the lineage on disk.

    Certbot only saves on success, so the archive growing without a new leaf — or
    the leaf changing without a served reload — would mean the certificate the
    host depends on was mutated by an attempt that never succeeded.

    The comparison starts from the reading taken immediately before the attempt
    whose verdict is being explained, not from the phase's opening one: a phase
    that first produced a certificate without performing a challenge (the fixture
    reusing a valid authorization) legitimately replaced the leaf, and blaming
    that replacement on the attempt that then failed would report a fixture's
    reuse as a product defect. The attempt list travels with the verdict so both
    events stay visible.
    """
    before = facts.get("live_before_renewal") or facts.get("live") or {}
    after = facts.get("live_after") or {}
    require(case_id, before.get("present") and after.get("present"),
            f"{role}: the lineage for {domain} disappeared after a failed renewal "
            f"({before.get('path')!r})")
    require(case_id, before.get("serial") == after.get("serial")
            and before.get("not_before_epoch") == after.get("not_before_epoch"),
            f"{role}: a failed renewal for {domain} changed the installed certificate "
            f"({before.get('serial')!r}/{before.get('not_before')!r} -> "
            f"{after.get('serial')!r}/{after.get('not_before')!r})")
    before_entries = facts.get("archive_before_renewal") or facts.get("archive") or []
    after_entries = facts.get("archive_after") or []
    before_paths = [item.get("path") for item in before_entries]
    after_paths = [item.get("path") for item in after_entries]
    require(case_id, before_paths == after_paths,
            f"{role}: a failed renewal for {domain} added a certificate to the archive "
            f"({len(before_paths)} -> {len(after_paths)}; {before_paths!r} -> {after_paths!r})")
    return {
        "serial": after.get("serial"),
        "not_before": after.get("not_before"),
        "archive": len(after_paths),
        "attempts": (facts.get("renewal") or {}).get("attempts") or [],
    }


def require_failure_left_the_certificate_serving(
    case_id: str, role: str, domain: str, facts: Dict[str, Any], report: Dict[str, Any],
    expected_status: int,
) -> Dict[str, Any]:
    """The client still receives the working leaf, so the outage never reached 443.

    This is the half of the contract that protects the users during a failed
    renewal: the validator failing must not take the served certificate with it.
    """
    verified = require_client_certificate(case_id, role, domain, report, expected_status)
    unchanged = (facts.get("live_before_renewal") or facts.get("live") or {}).get(
        "not_before_epoch")
    require(case_id, isinstance(unchanged, int),
            f"{role}: the installed certificate for {domain} reports no parseable notBefore")
    served = verified.get("not_before")
    expected = datetime.fromtimestamp(unchanged, timezone.utc).isoformat()
    require(case_id, served == expected,
            f"{role}: after a failed renewal for {domain} a client is served a certificate "
            f"starting at {served!r} instead of the {expected!r} the lineage already held, so the "
            "failed attempt disturbed the certificate the host was serving")
    return verified


def require_recovery_issued(
    case_id: str, role: str, domain: str, facts: Dict[str, Any], previous: Dict[str, Any],
) -> Dict[str, Any]:
    """With the outage gone, the same forced renewal succeeds and replaces the leaf."""
    issuance = require_renewal_issued(case_id, role, domain, facts)
    require(case_id, issuance.get("serial_after") != previous.get("serial"),
            f"{role}: the renewal after recovery for {domain} reports the serial the failed "
            f"attempt left behind ({issuance.get('serial_after')!r}), so nothing was reissued")
    return issuance


def _release_acme_outage(
    product: AioProduct, target: str, case_id: str, mode: str, argument: str = "",
) -> Dict[str, Any]:
    """Remove an outage; a cleanup that fails must not replace the reason the case did.

    The host is left as the outage phase found it either way, so the report is
    returned for the success path and swallowed when an assertion is already on
    its way out of the case.
    """
    try:
        return acme_outage_facts(product.podman, target, case_id, mode, argument)
    except AssertionError:
        return {}


def acme_outage_contract(
    product: AioProduct, case_id: str, role: str, domain: str,
    container: str = "", expected_status: int = 200,
) -> Dict[str, Any]:
    """Prove both ACME failures fail closed, and that the lineage survives them.

    Two outages are installed one after the other, each with a positive control
    that shows the outage is real before Certbot is asked about it: the webroot
    the validator reads stops answering, and the pinned directory becomes
    unreachable from the target. In both, the renewal must fail, name its own
    cause, and leave the installed lineage and the certificate on 443 exactly as
    they were; after the outage is removed, the same forced renewal must succeed.
    Nothing is answered or reissued by the harness.
    """
    host = product.require_installed()
    target = container or host.target_name
    ca_file = str(host.install_environment().get("GOWAVE_ACME_TEST_CA_FILE", ""))
    now = time.time()
    before = acme_renewal_facts(product.podman, target, case_id, "before", domain, ca_file)
    require_webroot_lineage(case_id, role, domain, before)
    installed = require_certificate_was_issued_in_this_run(case_id, role, domain, before, now)

    blocked = acme_outage_facts(product.podman, target, case_id, "challenge-block")
    original_mode = str(blocked.get("webroot_mode") or "")
    challenge: Dict[str, Any] = {}
    directory: Dict[str, Any] = {}
    try:
        require(case_id, blocked.get("webroot_mode_after") == "0700",
                f"{role}: the product's ACME webroot is {blocked.get('webroot_mode_after')!r} "
                "after the outage, so the validator's path was never closed")
        challenge["control"] = require_challenge_route_is_down(
            case_id, role, domain, _acme_route_probe(product, case_id, role, domain),
        )
        attempt = acme_renewal_attempt(product.podman, target, case_id, domain, ca_file)
        challenge["failure"] = require_renewal_failed(case_id, role, domain, attempt, "challenge")
        challenge["lineage"] = require_failure_left_the_lineage_alone(
            case_id, role, domain, attempt,
        )
        challenge["served"] = require_failure_left_the_certificate_serving(
            case_id, role, domain, attempt,
            host.client_http(f"https://{domain}{product.dashboard_path()}", expect_status=expected_status,
                             expect_san=[domain], timeout=30),
            expected_status,
        )
    except BaseException:
        _release_acme_outage(product, target, case_id, "challenge-restore", original_mode)
        raise
    restored = acme_outage_facts(
        product.podman, target, case_id, "challenge-restore", original_mode,
    )
    require(case_id, restored.get("webroot_mode_after") == original_mode,
            f"{role}: the ACME webroot was left at {restored.get('webroot_mode_after')!r} instead "
            f"of {original_mode!r} after the outage was removed")
    challenge["restored_mode"] = restored.get("webroot_mode_after")
    challenge["route_after_restore"] = require_webroot_route(
        case_id, role, domain, _acme_route_probe(product, case_id, role, domain),
    )
    recovered = acme_renewal_facts(product.podman, target, case_id, "renew", domain, ca_file)
    challenge["recovery"] = require_recovery_issued(
        case_id, role, domain, recovered, {"serial": (before.get("live") or {}).get("serial")},
    )
    require_renewed_certificate_is_served(
        case_id, role, domain, recovered,
        host.client_http(f"https://{domain}{product.dashboard_path()}", expect_status=expected_status,
                         expect_san=[domain], timeout=30),
        expected_status,
    )

    blackholed = acme_outage_facts(product.podman, target, case_id, "directory-block")
    try:
        directory["control"] = require_directory_is_unreachable(
            case_id, role, blackholed, reachable=False,
        )
        attempt = acme_renewal_attempt(product.podman, target, case_id, domain, ca_file)
        directory["failure"] = require_renewal_failed(case_id, role, domain, attempt, "directory")
        directory["lineage"] = require_failure_left_the_lineage_alone(
            case_id, role, domain, attempt,
        )
        directory["served"] = require_failure_left_the_certificate_serving(
            case_id, role, domain, attempt,
            host.client_http(f"https://{domain}{product.dashboard_path()}", expect_status=expected_status,
                             expect_san=[domain], timeout=30),
            expected_status,
        )
    except BaseException:
        _release_acme_outage(product, target, case_id, "directory-restore")
        raise
    released = acme_outage_facts(product.podman, target, case_id, "directory-restore")
    directory["resolution_after_release"] = require_directory_is_unreachable(
        case_id, role, released, reachable=True,
    )["resolution"]
    renewed = acme_renewal_facts(product.podman, target, case_id, "renew", domain, ca_file)
    directory["recovery"] = require_recovery_issued(
        case_id, role, domain, renewed,
        {"serial": (recovered.get("live_after") or {}).get("serial")},
    )
    require_renewed_certificate_is_served(
        case_id, role, domain, renewed,
        host.client_http(f"https://{domain}{product.dashboard_path()}", expect_status=expected_status,
                         expect_san=[domain], timeout=30),
        expected_status,
    )

    return {
        "role": role,
        "domain": domain,
        "webroot": ACME_WEBROOT,
        "installed_certificate": installed,
        "challenge_outage": challenge,
        "directory_outage": directory,
    }


def case_acme_outage(product: AioProduct) -> Dict[str, Any]:
    """ACME-02: both ACME failures fail closed, and the lineage survives them.

    A renewal is the one operation a host performs unattended, so the two ways it
    can be denied — the validator cannot read the challenge, the directory cannot
    be reached — are exactly the cases where a wrong reaction would either drop
    the working certificate or silently keep serving an expired one. The case
    installs each outage, proves Certbot reports it, proves the lineage and the
    served certificate are untouched, then removes the outage and proves the same
    renewal now succeeds.
    """
    return acme_outage_contract(product, ACME_OUTAGE_CASE_ID, "the All-in-One host", PANEL_DOMAIN)


DNS_CASE_ID = "DNS-01"
DNS_SUFFIX = topology.DNS_ZONE_SUFFIX
DNS_A_NAME = f"dns-a.{DNS_SUFFIX}"
DNS_AAAA_NAME = f"dns-aaaa.{DNS_SUFFIX}"
DNS_BOTH_NAME = f"dns-both.{DNS_SUFFIX}"
DNS_TTL_NAME = f"dns-ttl.{DNS_SUFFIX}"
DNS_ABSENT_NAME = f"dns-absent.{DNS_SUFFIX}"
DNS_WRONG_NAME = f"dns-wrong.{DNS_SUFFIX}"
DNS_STALE_NAME = f"dns-stale.{DNS_SUFFIX}"
# An address in a family the run does not otherwise carry, so a published AAAA
# can be told from an A answer by value alone.
DNS_AAAA_ANSWER = "2001:db8::53"
# The record lifetime the case publishes: long enough that a resolver which
# caches at all will cache it, short enough that one which ignores expiry is
# caught by the deadline instead of being believed for the rest of the run.
DNS_CASE_TTL = 5
DNS_EXPIRY_DEADLINE_SECONDS = 60
DNS_EXPIRY_INTERVAL_SECONDS = 3
DNS_CASE_TIMEOUT_SECONDS = 600
RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3


def dns_vantages(host: topology.AioTopology) -> List[Dict[str, str]]:
    """The two places answers are read from: the host under test and a client.

    The host's own resolution path is what a product step gets; the Control
    Machine shares nothing with the product, so an answer it receives can only
    have come from the resolver both of them were given.
    """
    return [
        {"role": "target", "container": host.target_name, "source": str(host.plan.target_ip)},
        {"role": "client", "container": host.client_name, "source": str(host.plan.client_ip)},
    ]


def dns_case_zone(
    host: topology.AioTopology, ttl_address: str = "",
    behavior: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The install's own zone plus the names this case steers.

    The probe names are added to the base zone rather than replacing it, so a
    rewrite cannot make a later case resolve differently. The zone's TTL is
    shortened for the expiry half, and restored with the zone at the end.
    """
    data = json.loads(json.dumps(host.zone()))
    data["ttl"] = DNS_CASE_TTL
    records = data["records"]
    records[DNS_A_NAME] = {"A": [str(host.plan.target_ip)]}
    records[DNS_AAAA_NAME] = {"AAAA": [DNS_AAAA_ANSWER]}
    records[DNS_BOTH_NAME] = {
        "A": [str(host.plan.target_ip)], "AAAA": [DNS_AAAA_ANSWER],
    }
    records[DNS_TTL_NAME] = {"A": [ttl_address or str(host.plan.target_ip)]}
    data["behavior"] = behavior or {"mode": "answer", "delay_ms": 0}
    return data


def _dns_report(
    product: AioProduct, case_id: str, vantage: Dict[str, str], scope: str,
    queries: Sequence[str] = (), names: Sequence[str] = (),
) -> Dict[str, Any]:
    host = product.require_installed()
    result = host.dns_probe(vantage["container"], scope, queries=queries, names=names)
    return probe_json(case_id, f"the DNS {scope} probe on {vantage['role']}", result)


def _direct_entry(report: Dict[str, Any], name: str, qtype: str) -> Dict[str, Any]:
    for entry in report.get("queries") or []:
        if entry.get("name") == name and entry.get("type") == qtype:
            return entry
    return {}


def _system_entry(report: Dict[str, Any], name: str) -> Dict[str, Any]:
    for entry in report.get("names") or []:
        if entry.get("name") == name:
            return entry
    return {}


def require_direct_answer(
    case_id: str, role: str, report: Dict[str, Any], name: str, qtype: str,
    expected: Sequence[str], rcode: int = RCODE_NOERROR,
) -> Dict[str, Any]:
    """One authoritative answer, read without a resolver library in between."""
    entry = _direct_entry(report, name, qtype)
    require(case_id, entry,
            f"{role}: the direct probe reported no {qtype} query for {name!r} "
            f"({[(item.get('name'), item.get('type')) for item in report.get('queries') or []]})")
    require(case_id, not entry.get("error"),
            f"{role}: a direct {qtype} query for {name} never reached the resolver: {entry.get('error')}")
    require(case_id, entry.get("rcode") == rcode,
            f"{role}: a direct {qtype} query for {name} answered "
            f"{entry.get('rcode')} ({entry.get('rcode_name')}) instead of {rcode} from "
            f"{report.get('server')}")
    answers = list(entry.get("answers") or [])
    require(case_id, answers == list(expected),
            f"{role}: a direct {qtype} query for {name} answered {answers} instead of "
            f"{list(expected)}, so the resolver published a different record set than the zone")
    return entry


def require_system_family(
    case_id: str, role: str, report: Dict[str, Any], name: str, family: str,
    expected: Sequence[str],
) -> Dict[str, Any]:
    """One family's addresses, resolved through the role's own path."""
    entry = _system_entry(report, name)
    require(case_id, entry,
            f"{role}: the system probe reported no resolution for {name!r} "
            f"({[item.get('name') for item in report.get('names') or []]})")
    addresses = list(entry.get(family) or [])
    require(case_id, addresses == list(expected),
            f"{role}: {name} resolved to {addresses} for {family} instead of {list(expected)}, "
            f"through the resolver configuration {report.get('resolver')}")
    return entry


def require_fixture_attribution(
    case_id: str, role: str, source: str, events: Sequence[Dict[str, Any]], name: str,
    qtype: str, expected: Sequence[str], rcode: int = RCODE_NOERROR,
    mode: str = "answer",
) -> Dict[str, Any]:
    """The resolver's own log names this vantage and this answer.

    A name that resolves says nothing about where the answer came from: a hosts
    entry or a cache left by an earlier phase would look identical. Only the
    fixture recording this source address asking this question lets the answer be
    attributed to the zone the case published.
    """
    matches = [
        event for event in events
        if event.get("qname") == name and event.get("qtype") == qtype
        and str(event.get("client", "")).startswith(f"{source}:")
    ]
    require(case_id, matches,
            f"{role}: the resolver recorded no {qtype} query for {name!r} from {source}, "
            "so the answer did not come from the fixture zone")
    event = matches[-1]
    require(case_id, event.get("rcode") == rcode,
            f"{role}: the resolver recorded rcode {event.get('rcode')} for the {qtype} query "
            f"for {name} from {source} instead of {rcode}")
    require(case_id, event.get("mode") == mode,
            f"{role}: the resolver recorded mode {event.get('mode')!r} for {name!r} instead of "
            f"{mode!r}, so the answer was not the one this phase published")
    if rcode == RCODE_NOERROR:
        answers = list(event.get("answers") or [])
        require(case_id, answers == list(expected),
                f"{role}: the resolver recorded {answers} for {name} from {source} instead of "
                f"{list(expected)}")
    return event


def require_address_selection(
    case_id: str, role: str, direct: Dict[str, Any], system: Dict[str, Any], target_address: str,
) -> Dict[str, Any]:
    """Each family answers with its own records and never with the other's.

    A resolver that substituted one family for the other would still resolve
    every name here, so the empty side is as much an assertion as the filled one.
    """
    a_only = require_direct_answer(case_id, role, direct, DNS_A_NAME, "A", [target_address])
    a_empty = require_direct_answer(case_id, role, direct, DNS_A_NAME, "AAAA", [])
    aaaa_only = require_direct_answer(case_id, role, direct, DNS_AAAA_NAME, "AAAA", [DNS_AAAA_ANSWER])
    aaaa_empty = require_direct_answer(case_id, role, direct, DNS_AAAA_NAME, "A", [])
    both_a = require_direct_answer(case_id, role, direct, DNS_BOTH_NAME, "A", [target_address])
    both_aaaa = require_direct_answer(case_id, role, direct, DNS_BOTH_NAME, "AAAA", [DNS_AAAA_ANSWER])

    system_a = require_system_family(case_id, role, system, DNS_A_NAME, "inet", [target_address])
    require(case_id, not system_a.get("inet6"),
            f"{role}: {DNS_A_NAME} carries only an A record, yet the system path resolved "
            f"{system_a.get('inet6')} for inet6")
    system_aaaa = require_system_family(case_id, role, system, DNS_AAAA_NAME, "inet6", [DNS_AAAA_ANSWER])
    require(case_id, not system_aaaa.get("inet"),
            f"{role}: {DNS_AAAA_NAME} carries only an AAAA record, yet the system path resolved "
            f"{system_aaaa.get('inet')} for inet")
    system_both = require_system_family(case_id, role, system, DNS_BOTH_NAME, "inet", [target_address])
    require(case_id, list(system_both.get("inet6") or []) == [DNS_AAAA_ANSWER],
            f"{role}: {DNS_BOTH_NAME} resolved to {system_both.get('inet6')} for inet6 instead of "
            f"[{DNS_AAAA_ANSWER!r}]")

    require(case_id, a_only.get("ttl") == DNS_CASE_TTL and aaaa_only.get("ttl") == DNS_CASE_TTL,
            f"{role}: the fixture published TTL {a_only.get('ttl')}/{aaaa_only.get('ttl')} for the "
            f"A/AAAA records instead of the zone's {DNS_CASE_TTL}s, so a downstream cache would keep "
            "an answer past the change this case makes")
    require(case_id, a_empty.get("answers") == [] and aaaa_empty.get("answers") == [],
            f"{role}: the fixture answered the empty family instead of publishing no record for it")
    return {
        "a": {"answers": a_only.get("answers"), "ttl": a_only.get("ttl")},
        "a_aaaa": {"rcode": a_empty.get("rcode")},
        "aaaa": {"answers": aaaa_only.get("answers"), "ttl": aaaa_only.get("ttl")},
        "aaaa_a": {"rcode": aaaa_empty.get("rcode")},
        "both": {"a": both_a.get("answers"), "aaaa": both_aaaa.get("answers")},
        "system": {
            "a": {"inet": system_a.get("inet"), "inet6": system_a.get("inet6")},
            "aaaa": {"inet": system_aaaa.get("inet"), "inet6": system_aaaa.get("inet6")},
            "both": {"inet": system_both.get("inet"), "inet6": system_both.get("inet6")},
        },
    }


def require_nxdomain(
    case_id: str, role: str, direct: Dict[str, Any], system: Dict[str, Any],
) -> Dict[str, Any]:
    """A name the zone does not carry is refused by the zone, not by a fallback."""
    entry = require_direct_answer(
        case_id, role, direct, DNS_ABSENT_NAME, "A", [], rcode=RCODE_NXDOMAIN,
    )
    missing = require_system_family(case_id, role, system, DNS_ABSENT_NAME, "inet", [])
    require(case_id, not missing.get("inet6"),
            f"{role}: {DNS_ABSENT_NAME} does not exist in the zone, yet the system path resolved "
            f"{missing.get('inet6')} for inet6")
    return {"rcode": entry.get("rcode"), "answers": entry.get("answers"),
            "system_error": missing.get("inet_error")}


def require_ttl_expiry(
    case_id: str, role: str, earlier: Dict[str, Any], later: Dict[str, Any],
    previous: Sequence[str], expected: Sequence[str], polls: int,
) -> Dict[str, Any]:
    """The answer a record changes to is visible by the time its TTL has passed.

    Both ends are asserted: the old answer really was what the role resolved
    before the zone changed, and the new one replaced it inside the deadline. A
    resolver that never caches passes the second half immediately, which is the
    correct outcome for it — what must not happen is an old answer surviving
    beyond the TTL the record published.
    """
    observed = list(earlier.get("inet") or [])
    require(case_id, observed == list(previous),
            f"{role}: {DNS_TTL_NAME} resolved to {observed} instead of {list(previous)} before the "
            "zone changed, so the change had nothing observable to replace")
    addresses = list(later.get("inet") or [])
    require(case_id, addresses == list(expected),
            f"{role}: {DNS_TTL_NAME} still resolved to {addresses} instead of {list(expected)} "
            f"after {polls} polls inside {DNS_EXPIRY_DEADLINE_SECONDS}s, so the answer the previous "
            f"zone published ({list(previous)}) outlived the {DNS_CASE_TTL}s record TTL")
    return {"before": observed, "after": addresses, "polls": polls}


def require_wrong_answer(
    case_id: str, role: str, direct: Dict[str, Any], wrong_address: str,
) -> Dict[str, Any]:
    """A steered wrong answer is served as published instead of being repaired.

    Making the resolver lie is the precondition for proving the product refuses a
    wrong address later, so the wrong address has to arrive intact.
    """
    entry = require_direct_answer(case_id, role, direct, DNS_WRONG_NAME, "A", [wrong_address])
    require(case_id, entry.get("ttl") == DNS_CASE_TTL,
            f"{role}: the wrong answer for {DNS_WRONG_NAME} carried TTL {entry.get('ttl')} instead "
            f"of {DNS_CASE_TTL}s")
    return {"answers": entry.get("answers"), "ttl": entry.get("ttl")}


def require_stale_answer(
    case_id: str, role: str, direct: Dict[str, Any], stale_address: str,
) -> Dict[str, Any]:
    """An answer about to expire is served with the short TTL that says so."""
    entry = require_direct_answer(case_id, role, direct, DNS_STALE_NAME, "A", [stale_address])
    require(case_id, entry.get("ttl") == DNS_CASE_TTL,
            f"{role}: the stale answer for {DNS_STALE_NAME} carried TTL {entry.get('ttl')} instead "
            f"of {DNS_CASE_TTL}s, so it was not published as an answer about to expire")
    return {"answers": entry.get("answers"), "ttl": entry.get("ttl")}


def _restore_dns_zone(host: topology.AioTopology, data: Dict[str, Any]) -> None:
    """Put the install's own zone back; a cleanup failure must not replace the real error."""
    try:
        host.write_dns_zone(data)
    except OSError:
        pass


def case_dns(product: AioProduct) -> Dict[str, Any]:
    """DNS-01: the fixture's answers are measured from both vantages, twice.

    The product trusts this resolver at install time and at renewal time, so the
    resolver's behaviour is part of what an acceptance run rests on: a name that
    answers the wrong family, an expired record that keeps being served, a
    missing name that resolves anyway, or an injected wrong address that is
    silently repaired would each make a later case pass or fail for a reason
    nobody attributed. Every answer is read twice — through the host's own
    resolution path and from the Control Machine — and matched against the
    resolver's own query log, which is the only thing that can say the answer
    came from the zone rather than from a cache or a hosts file.
    """
    host = product.require_installed()
    case_id = DNS_CASE_ID
    target_address = str(host.plan.target_ip)
    changed_address = str(host.plan.client_ip)
    wrong_address = str(host.plan.echo_ip)
    base_zone = host.zone()
    resolution = str(host.plan.dns_ip)

    host.write_dns_zone(dns_case_zone(host))
    answers: Dict[str, Dict[str, Any]] = {}
    attribution: Dict[str, Any] = {}
    selection: Dict[str, Any] = {}
    expiry: Dict[str, Any] = {}
    steered: Dict[str, Any] = {}
    try:
        for vantage in dns_vantages(host):
            role = vantage["role"]
            direct = _dns_report(product, case_id, vantage, "direct", queries=[
                f"{DNS_A_NAME}:A", f"{DNS_A_NAME}:AAAA",
                f"{DNS_AAAA_NAME}:AAAA", f"{DNS_AAAA_NAME}:A",
                f"{DNS_BOTH_NAME}:A", f"{DNS_BOTH_NAME}:AAAA",
                f"{DNS_ABSENT_NAME}:A", f"{DNS_TTL_NAME}:A",
            ])
            system = _dns_report(product, case_id, vantage, "system", names=[
                DNS_A_NAME, DNS_AAAA_NAME, DNS_BOTH_NAME, DNS_ABSENT_NAME, DNS_TTL_NAME,
            ])
            selection[role] = require_address_selection(
                case_id, role, direct, system, target_address,
            )
            selection[role]["nxdomain"] = require_nxdomain(case_id, role, direct, system)
            # The expiry half compares this resolution with the same name's later
            # one, so what is kept is the name's own entry, not the whole report.
            answers[role] = require_system_family(
                case_id, role, system, DNS_TTL_NAME, "inet", [target_address],
            )
            events = host.dns_queries()
            attribution[role] = {
                "source": vantage["source"],
                "resolver": resolution,
                "resolv_conf": (system.get("resolver") or {}).get("nameservers"),
                "a": require_fixture_attribution(
                    case_id, role, vantage["source"], events, DNS_A_NAME, "A", [target_address],
                ),
                "absent": require_fixture_attribution(
                    case_id, role, vantage["source"], events, DNS_ABSENT_NAME, "A", [],
                    rcode=RCODE_NXDOMAIN,
                ),
            }

        host.write_dns_zone(dns_case_zone(host, ttl_address=changed_address))
        for vantage in dns_vantages(host):
            role = vantage["role"]
            published = require_direct_answer(
                case_id, role,
                _dns_report(product, case_id, vantage, "direct", queries=[f"{DNS_TTL_NAME}:A"]),
                DNS_TTL_NAME, "A", [changed_address],
            )
            observed: Dict[str, Any] = {}

            def expired() -> bool:
                observed.clear()
                observed.update(_dns_report(
                    product, case_id, vantage, "system", names=[DNS_TTL_NAME],
                ))
                return list(_system_entry(observed, DNS_TTL_NAME).get("inet") or []) == [changed_address]

            expired_in_time = wait_until(
                expired, DNS_EXPIRY_DEADLINE_SECONDS,
                f"{case_id} {role} resolution of {DNS_TTL_NAME}",
                interval_seconds=DNS_EXPIRY_INTERVAL_SECONDS,
            )
            require(case_id, expired_in_time,
                    f"{role}: {DNS_TTL_NAME} never resolved to {changed_address} within "
                    f"{DNS_EXPIRY_DEADLINE_SECONDS}s after the zone changed")
            require(case_id, published.get("answers") == [changed_address],
                    f"{role}: the resolver published {published.get('answers')} for {DNS_TTL_NAME} "
                    f"instead of the changed record {[changed_address]}")
            expiry[role] = require_ttl_expiry(
                case_id, role, answers[role], _system_entry(observed, DNS_TTL_NAME),
                [target_address], [changed_address],
                DNS_EXPIRY_DEADLINE_SECONDS // DNS_EXPIRY_INTERVAL_SECONDS,
            )
            attribution[role]["ttl_after_change"] = require_fixture_attribution(
                case_id, role, vantage["source"], host.dns_queries(), DNS_TTL_NAME, "A",
                [changed_address],
            )

        host.write_dns_zone(dns_case_zone(
            host,
            behavior={"mode": "wrong", "overrides": {DNS_WRONG_NAME: {"A": [wrong_address]}}},
        ))
        for vantage in dns_vantages(host):
            role = vantage["role"]
            direct = _dns_report(
                product, case_id, vantage, "direct", queries=[f"{DNS_WRONG_NAME}:A"],
            )
            steered[role] = {"wrong": require_wrong_answer(case_id, role, direct, wrong_address)}
            steered[role]["wrong"]["attribution"] = require_fixture_attribution(
                case_id, role, vantage["source"], host.dns_queries(), DNS_WRONG_NAME, "A",
                [wrong_address], mode="wrong",
            )

        host.write_dns_zone(dns_case_zone(
            host,
            behavior={
                "mode": "stale", "ttl": DNS_CASE_TTL,
                "overrides": {DNS_STALE_NAME: {"A": [wrong_address]}},
            },
        ))
        for vantage in dns_vantages(host):
            role = vantage["role"]
            direct = _dns_report(
                product, case_id, vantage, "direct", queries=[f"{DNS_STALE_NAME}:A"],
            )
            steered[role]["stale"] = require_stale_answer(case_id, role, direct, wrong_address)
            steered[role]["stale"]["attribution"] = require_fixture_attribution(
                case_id, role, vantage["source"], host.dns_queries(), DNS_STALE_NAME, "A",
                [wrong_address], mode="stale",
            )
    except BaseException:
        _restore_dns_zone(host, base_zone)
        raise

    host.write_dns_zone(base_zone)
    restored: Dict[str, Any] = {}
    for vantage in dns_vantages(host):
        role = vantage["role"]
        direct = _dns_report(
            product, case_id, vantage, "direct",
            queries=[f"{topology.PANEL_DOMAIN}:A", f"{DNS_A_NAME}:A"],
        )
        restored[role] = {
            "panel_domain": require_direct_answer(
                case_id, role, direct, topology.PANEL_DOMAIN, "A", [target_address],
            ).get("answers"),
            "probe_name": require_direct_answer(
                case_id, role, direct, DNS_A_NAME, "A", [], rcode=RCODE_NXDOMAIN,
            ).get("rcode"),
        }

    return {
        "case": case_id,
        "zone": {"ttl": DNS_CASE_TTL, "suffix": DNS_SUFFIX, "resolver": resolution},
        "selection": selection,
        "expiry": expiry,
        "steered": steered,
        "restored": restored,
        "attribution": attribution,
    }


def case_template_compat(product: AioProduct) -> Dict[str, Any]:
    """SUB-COMPAT: every family survives a RU-split preset through its own endpoint.

    The probe compares the four real endpoints before and after replacing the
    `Default` rows, so a body that parses but lost its exit outbound is caught by
    the body's own route, and an empty answer is attributed to the baseline, the
    Panel render or the client load instead of being reported as one failure.
    Every touched row is restored; the after-restore read is part of the case.
    """
    case_id = "SUB-COMPAT"
    result = product.host_script(
        "python3 /repo/tools/podman_e2e/template_compat.py --base http://127.0.0.1:3000",
        timeout=900,
    )
    detail = (result.stderr or result.stdout or "").strip()[-2000:]
    require(case_id, result.returncode == 0,
            f"the four-family probe exited {result.returncode}: {detail}")
    try:
        facts = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        require(case_id, False, f"the four-family probe printed no JSON: {(result.stdout or '')[:400]}")
        return {}
    require(case_id, facts.get("credentials_printed") is False,
            "the probe printed its credentials")
    baseline = facts.get("baseline") or {}
    applied = facts.get("applied") or {}
    classification = facts.get("classification") or {}
    for family in ("xray-json", "mihomo", "singbox", "stash"):
        before = baseline.get(family) or {}
        after = applied.get(family) or {}
        require(case_id, before.get("status") == 200 and int(before.get("bytes") or 0) > 0,
                f"the {family} endpoint was already empty before the preset, so the template "
                f"is not the cause: {before}")
        require(case_id, after.get("status") == 200 and int(after.get("bytes") or 0) > 0,
                f"the {family} endpoint answered {after.get('status')!r} with "
                f"{after.get('bytes')!r} bytes after the preset")
        require(case_id, classification.get(family) == "ok",
                f"the {family} family was classified {classification.get(family)!r}: {after}")
        require(case_id, after.get("parse_ok") is True and after.get("has_exit") is True,
                f"the {family} body no longer parses with an exit route: {after}")
    share = facts.get("share_links") or {}
    require(case_id, int(share.get("baseline_bytes") or 0) > 0,
            "the ordinary share-link list was empty before the preset")
    require(case_id, share.get("identical") is True,
            "the RU-split preset rewrote the ordinary share links, which no preset may do")
    restored = facts.get("restored") or []
    touched = {row.get("template_type") for row in facts.get("applied_rows") or []}
    require(case_id, touched <= set(restored),
            f"the probe restored {sorted(restored)!r}, not every row it touched "
            f"({sorted(touched)!r})")
    after_restore = facts.get("after_restore") or {}
    for family in ("xray-json", "mihomo", "singbox", "stash"):
        record = after_restore.get(family) or {}
        require(case_id, record.get("identical_to_baseline") is True,
                f"the {family} endpoint did not return to its baseline content after the restore")
    return {
        "families": facts.get("families"),
        "applied_rows": facts.get("applied_rows"),
        "restored": restored,
        "classification": classification,
    }


def case_subscriptions(product: AioProduct) -> Dict[str, Any]:
    """SUB-SERVED: every served representation is fetched and loaded by its real client.

    The Panel serves five representations and none of them substitutes for
    another: the base64 list is what an Xray-family mobile client imports, the
    Xray JSON is a config object or a list of complete per-profile configs, and
    the Mihomo YAML is loaded by Mihomo itself. The Clash YAML is loaded by the
    same engine but carries only the trojan subset the shipped Clash generator
    keeps. Only the representations a pinned engine consumes are executed,
    because the sing-box client is not part of the pinned matrix.
    """
    facts = product.collect_subscriptions("SUB-SERVED")
    require("SUB-SERVED", int(facts.get("short_uuid_length") or 0) > 0,
            "the default client has no shortUuid, so no subscription could be fetched")
    # A scan with nothing to look for passes for the wrong reason. The values a
    # leak would hand an attacker — the administrator's password, the Panel's
    # signing key and, on an All-in-One host, the Node's key — are each readable
    # on the host the probe ran on, so the probe has to have found more than the
    # one value it could always fall back on before its counts mean anything.
    require("SUB-SERVED", int(facts.get("secret_skipped") or 0) == 0,
            f"{facts.get('secret_skipped')!r} value(s) in the product's environment files were "
            "too short to scan, so the needle count below covers fewer secrets than the host "
            "holds and a zero hit count is not evidence")
    require("SUB-SERVED", int(facts.get("secret_needles") or 0) >= 2,
            f"the secret scan looked for {facts.get('secret_needles')!r} value(s), so a zero hit "
            "count is not evidence: the administrator's password and the keys in the product's "
            "environment files are readable on the host the probe ran on")

    served = facts.get("representations") or {}
    for name in REPRESENTATIONS:
        record = served.get(name) or {}
        require("SUB-SERVED", record.get("status") == 200,
                f"GET /api/sub/<shortUuid>/{name} returned {record.get('status')!r} instead of 200")
        require("SUB-SERVED", int(record.get("bytes") or 0) > 0,
                f"the {name} representation is empty")
        # The type is a claim about which importer the bytes belong to, so a
        # generic or wrong one is not a cosmetic difference: a client selects on
        # the type before it parses.
        expected_type = REPRESENTATION_MEDIA_TYPES[name]
        require("SUB-SERVED", record.get("content_type") == expected_type,
                f"the {name} representation came back as media type "
                f"{record.get('content_type')!r} instead of {expected_type!r}")
        require("SUB-SERVED", int(record.get("secret_hits") or 0) == 0,
                f"the {name} representation carries {record.get('secret_hits')!r} server-side "
                f"secret(s) out of the {facts.get('secret_needles')!r} the probe looked for, so a "
                f"client that stores its subscription stores the server's credentials too")
        # The vhost disables caching on /api/sub/, because a cached list would
        # keep working after the client it describes was revoked. The Panel
        # process itself sends no Cache-Control, so the header is read through
        # the public edge — the response a client actually receives — and the
        # loopback value is recorded beside it to show which side adds it.
        edge_control = str(record.get("edge_cache_control") or "")
        require("SUB-SERVED", record.get("edge_status") == 200,
                f"the public edge answered GET /api/sub/<shortUuid>/{name} with "
                f"{record.get('edge_status')!r} instead of 200, so the headers a client receives "
                f"could not be read")
        require("SUB-SERVED", "no-store" in edge_control.lower(),
                f"the public edge answered the {name} representation with Cache-Control "
                f"{edge_control!r} (the Panel process itself answered "
                f"{record.get('cache_control')!r}), which lets a cache serve a subscription the "
                f"Panel no longer stands behind")
        require("SUB-SERVED", record.get("edge_identical") is True,
                f"the public edge served different bytes for the {name} representation than the "
                f"Panel issued, so the Cache-Control header describes a body no engine consumed")
        # The pinned policy is "a non-empty header", not "a header naming this
        # format". Sending a header that names no client family is the only way
        # to keep the suite from turning client identification into a server
        # requirement the Panel never had.
        require("SUB-SERVED", record.get("foreign_status") == 200,
                f"GET /api/sub/<shortUuid>/{name} answered {record.get('foreign_status')!r} to "
                f"User-Agent {panel_surface.FOREIGN_USER_AGENT!r}, which names no client family; "
                f"the Panel requires a non-empty header, not a format")
        require("SUB-SERVED", record.get("foreign_identical") is True,
                f"the {name} representation answers User-Agent {panel_surface.FOREIGN_USER_AGENT!r} "
                f"with different bytes than the header of the client that consumes it, so the header "
                f"is selecting the representation instead of identifying the client")

    loaded = product.engine_facts("SUB-SERVED", "representations")

    redaction = product.engine_facts("SUB-SERVED", "redaction")
    require("SUB-SERVED", int(redaction.get("credential_values_checked") or 0) >= 2,
            "the probe output redaction check found fewer than two credential values in the "
            f"served payloads ({redaction.get('credential_values_checked')!r}), so a clean "
            "output would not prove the redaction")
    require("SUB-SERVED", int(redaction.get("credential_hits") or 0) == 0,
            f"the probe output carries {redaction.get('credential_hits')!r} credential value(s)")
    require("SUB-SERVED", redaction.get("probe_output_clean") is True,
            "the probe output was not reported clean")
    require("SUB-SERVED", redaction.get("unknown_credential_field_masked") is True,
            "a credential-named field the redaction registry never saw was not masked by key")
    host = product.require_installed()
    scan_result = product.podman.exec(
        host.target_name,
        ["python3", PANEL_SURFACE_SCRIPT, "--scope", "secret-scan"],
        check=False, input_text="abc123\n", timeout=120,
    )
    secret_scan = (product._probe_json(
        "SUB-SERVED", "the short-secret scan probe", scan_result,
    ).get("secret_scan") or {})
    require("SUB-SERVED", secret_scan.get("short_password_included") is True,
            "a six-character operator password was not included as a secret needle")
    require("SUB-SERVED", int(secret_scan.get("short_hit") or 0) >= 1,
            "a log line carrying the six-character password was not reported as a hit")
    require("SUB-SERVED", int(secret_scan.get("clean_hit") or 0) == 0,
            "a clean log line was reported as carrying the password")
    require("SUB-SERVED", int(secret_scan.get("short_env_value_skipped") or 0) == 1,
            "a short environment value was not counted as skipped instead of silently dropped")
    require("SUB-SERVED", secret_scan.get("cleanup_removed") is True,
            "the secret-scan fixture directory was not removed after the scan")

    base64 = loaded.get("base64") or {}
    require("SUB-SERVED", base64.get("decoded"), "the base64 subscription did not decode")
    require("SUB-SERVED", base64.get("link_count") == product.subscription_inbound_count,
            f"the base64 list carries {base64.get('link_count')!r} links, expected one per inbound "
            f"({product.subscription_inbound_count})")

    xray_json = loaded.get("xray_json") or {}
    shape = xray_json.get("shape")
    require("SUB-SERVED", shape in ("list", "object"),
            f"the Xray JSON is neither a config object nor a profile list (shape {shape!r})")
    expected_entries = product.subscription_inbound_count if shape == "list" else 1
    require("SUB-SERVED", xray_json.get("entries") == expected_entries,
            f"the Xray JSON {shape} carries {xray_json.get('entries')!r} profile(s), "
            f"expected {expected_entries}")
    expected_protocols = sorted({
        str(inbound.get("protocol") or inbound.get("subscription_protocol") or "")
        for inbound in product.subscription_inbounds()
        if inbound.get("protocol") or inbound.get("subscription_protocol")
    })
    require("SUB-SERVED", sorted(xray_json.get("protocols") or []) == expected_protocols,
            f"the Xray profiles carry outbound protocols {xray_json.get('protocols')!r} instead of "
            f"the selected protocol pack's {expected_protocols!r} set (trojan is present only on "
            "the compatibility packs)")
    # Every served profile is a complete config and is validated as one; the
    # runtime wrapper exists for a bare outbound object, which is not what the
    # Panel serves.
    require("SUB-SERVED", xray_json.get("wrapped") == 0,
            f"a served Xray {shape} profile needed {xray_json.get('wrapped')!r} runtime wrapper(s) "
            "before Xray accepted it, so it is not a runnable config")

    # The matrix names the protocol/transport/security tuple and the client
    # fingerprint each inbound is issued for, so the served outbound has to dial
    # that same tuple: a client that imports the subscription can only reach the
    # host the pair describes. The expectation is read from the subscription's
    # own inbound set, so a matrix edit moves it instead of leaving a hand list
    # behind.
    inbounds = product.subscription_inbounds()
    expected_transports = sorted({
        f"{str(inbound.get('subscription_protocol') or inbound.get('protocol'))}"
        f"/{inbound.get('transport')}/{inbound.get('security')}"
        for inbound in inbounds
    })
    expected_fingerprints = sorted({
        str(inbound.get("fingerprint") or "")
        for inbound in inbounds
        if inbound.get("fingerprint")
    })
    require("SUB-SERVED", sorted(xray_json.get("transports") or []) == expected_transports,
            f"the Xray profiles dial {xray_json.get('transports')!r} instead of the matrix's own "
            f"transport set {expected_transports!r}, so a served outbound names a transport no "
            "inbound was issued for")
    require("SUB-SERVED", sorted(xray_json.get("fingerprints") or []) == expected_fingerprints,
            f"the Xray profiles carry fingerprints {xray_json.get('fingerprints')!r} instead of "
            f"the matrix's own {expected_fingerprints!r}")
    require("SUB-SERVED", xray_json.get("sni_missing") == 0,
            f"{xray_json.get('sni_missing')!r} served Xray outbound(s) carry no SNI, so the "
            "certificate the client presents its name to is the wrong one")

    # Every served outbound has to dial a host the Panel itself records, or the
    # client reaches a name the fleet does not describe. The comparison is with
    # `GET /api/hosts` — the document the Panel derives a client's config from —
    # and not with the projection the installer posted, which would agree with
    # itself. Address and SNI are what the clause names; the path or gRPC service
    # name is what tells two inbounds sharing one name apart.
    def dial_path(dial: Dict[str, Any]) -> str:
        return str(dial.get("path") or dial.get("service_name") or "")

    hosts = facts.get("hosts") or {}
    records = [record for record in hosts.get("records") or [] if isinstance(record, dict)]
    require("SUB-SERVED", hosts.get("status") == 200,
            f"GET /api/hosts answered {hosts.get('status')!r}, so the served subscription could "
            "not be compared with the records it is supposed to describe")
    require("SUB-SERVED", bool(records),
            "GET /api/hosts returned no Host record, so a subscription that agrees with nothing "
            "would pass the comparison")
    dials = [dial for dial in xray_json.get("dials") or [] if isinstance(dial, dict)]
    require("SUB-SERVED", len(dials) == product.subscription_inbound_count,
            f"{len(dials)} served Xray outbound(s) carry a dial tuple, expected one per inbound "
            f"({product.subscription_inbound_count})")
    unrecorded = []
    mispathed = []
    for dial in dials:
        candidates = [
            record for record in records
            if record.get("address") == dial.get("address") and record.get("sni") == dial.get("sni")
        ]
        if not candidates:
            unrecorded.append(dial)
        elif dial_path(dial) and not any(record.get("path") == dial_path(dial) for record in candidates):
            mispathed.append(dial)
    described = ", ".join(
        f"{record.get('remark')!r} {record.get('address')!r}/{record.get('sni')!r}"
        f"{' path ' + repr(record.get('path')) if record.get('path') else ''}"
        for record in records
    )
    require("SUB-SERVED", not unrecorded,
            "the subscription dials "
            + ", ".join(f"{dial.get('tag')!r} at {dial.get('address')!r}/{dial.get('sni')!r}"
                        for dial in unrecorded)
            + f", which no Host record names (records: {described})")
    require("SUB-SERVED", not mispathed,
            "the subscription dials "
            + ", ".join(f"{dial.get('tag')!r} at path {dial_path(dial)!r}" for dial in mispathed)
            + f", which no Host record on that address and SNI names (records: {described})")

    # Clash keeps only the trojan subset, and each node issues one, so a cluster
    # serves one Clash proxy per node rather than the single one an All-in-One
    # install serves. A protocol pack without Trojan gRPC (packs 1 and 2) leaves
    # that subset empty: the Panel still answers the representation with zero
    # proxies, which Mihomo refuses as an empty select group because there is
    # no outbound to select. The Mihomo representation itself is always loaded.
    trojan_inbounds = subscription_protocol_counts(product).get("trojan", 0)
    mihomo_types = sorted({
        {"hysteria": "hysteria2"}.get(str(inbound.get("protocol")), str(inbound.get("protocol")))
        for inbound in product.subscription_inbounds()
        if inbound.get("protocol")
    })
    for name, proxies, expected_types, reason in (
        ("mihomo", product.subscription_inbound_count, mihomo_types,
         "typed by the selected protocol pack's inbounds"),
        ("clash", trojan_inbounds, CLASH_PROXY_TYPES if trojan_inbounds else (),
         "one per trojan inbound, so the trojan subset GenerateClash keeps"),
    ):
        record = loaded.get(name) or {}
        empty_clash = name == "clash" and trojan_inbounds == 0
        require("SUB-SERVED", record.get("exit") == 0 or empty_clash,
                f"{name} did not load the Panel YAML (exit {record.get('exit')!r})")
        require("SUB-SERVED", record.get("proxies") == proxies,
                f"the {name} YAML declares {record.get('proxies')!r} proxies, expected {proxies} "
                f"({reason})")
        require("SUB-SERVED", sorted(record.get("proxy_types") or []) == list(expected_types),
                f"the {name} YAML declares proxy types {record.get('proxy_types')!r}, expected "
                f"{list(expected_types)!r}")
        require("SUB-SERVED", record.get("duplicate_names") == 0,
                f"the {name} YAML declares {record.get('duplicate_names')!r} duplicate proxy "
                "name(s), so a client would route to one of two entries by the same name")
        # A representation the engine loads but never routes through is not a
        # working subscription, so a routing rule has to exist. Either family is
        # accepted: the pinned Panel's Mihomo template ships `GEOIP,LAN,DIRECT`
        # followed by `MATCH`, while the live contract names
        # `GEOIP,private,DIRECT,no-resolve`, and the live runner accepts either.
        rule_names = record.get("rule_names") or []
        require("SUB-SERVED", record.get("match_rule") or "GEOIP" in rule_names,
                f"the {name} YAML has no MATCH and no GEOIP rule (rules {rule_names!r}), so a "
                "client would route nothing through it")

    mihomo = loaded.get("mihomo") or {}
    require("SUB-SERVED", sorted(mihomo.get("client_fingerprints") or []) == expected_fingerprints,
            f"the Mihomo YAML carries client-fingerprint {mihomo.get('client_fingerprints')!r} "
            f"instead of the matrix's own {expected_fingerprints!r}, so the uTLS preset a "
            "REALITY host authenticates is not the one the fleet was configured with")

    # A subscription that loads is not yet a subscription for this cluster: the
    # YAML has to address the Node too, or the client would only ever reach the
    # Panel. Every name the run configured for its nodes must appear as a server.
    mihomo_servers = _require_mihomo_reaches_nodes(case_id="SUB-SERVED", mihomo=mihomo, product=product)

    singbox = loaded.get("singbox") or {}
    require("SUB-SERVED", singbox.get("parsed"), "the sing-box JSON did not parse")
    require("SUB-SERVED", int(singbox.get("outbounds") or 0) > 0,
            "the sing-box JSON carries no outbounds")
    # The representation has a consumer: the pinned binary checks the served body
    # itself, and the version is read back from that binary. A label alone would
    # not notice that 1.10.0 rejects the legiz template's `dns.servers[0].type`.
    require("SUB-SERVED", singbox.get("check_exit") == 0,
            f"the pinned sing-box binary refused the served body: {singbox.get('check_exit')!r}")
    require("SUB-SERVED", "sing-box version 1.14.11" in str(singbox.get("version") or ""),
            f"the /singbox body was checked by {singbox.get('version')!r}, not the pinned 1.14.11")

    # The private half of REALITY never leaves the Panel: a client is issued
    # `publicKey` and has no reader for the other one, so a document that carries
    # it hands every subscriber the server's own key. The count is of key names in
    # the served bytes, which is why a Trojan password — legitimate client
    # material — is not mistaken for one.
    private_documents = (
        ("base64", base64), ("xray-json", xray_json),
        ("mihomo", mihomo), ("clash", loaded.get("clash") or {}), ("singbox", singbox),
    )
    for name, record in private_documents:
        require("SUB-SERVED", int(record.get("private_keys") or 0) == 0,
                f"the {name} representation carries {record.get('private_keys')!r} server-side "
                "private key field(s), so every client that imports it holds the server's key")

    evidence: Dict[str, Any] = {"short_uuid_length": facts.get("short_uuid_length")}
    evidence["secret_needles"] = facts.get("secret_needles")
    evidence["probe_redaction_credentials_checked"] = redaction.get("credential_values_checked")
    evidence["probe_redaction_hits"] = redaction.get("credential_hits")
    evidence["probe_redaction_unknown_field_masked"] = redaction.get(
        "unknown_credential_field_masked")
    evidence["probe_redaction_output_clean"] = redaction.get("probe_output_clean")
    evidence["short_password_scanned"] = secret_scan.get("short_password_included")
    evidence["short_password_forms_searched"] = secret_scan.get("forms_searched")
    evidence["secret_scan_short_hit"] = secret_scan.get("short_hit")
    evidence["secret_scan_clean_hit"] = secret_scan.get("clean_hit")
    evidence["secret_scan_cleanup_removed"] = secret_scan.get("cleanup_removed")
    evidence["secret_scan_env_mode"] = secret_scan.get("env_mode")
    evidence["secret_scan_directory_mode"] = secret_scan.get("directory_mode")
    for name in REPRESENTATIONS:
        record = served.get(name) or {}
        evidence[f"{name}_status"] = record.get("status")
        evidence[f"{name}_content_type"] = record.get("content_type")
        evidence[f"{name}_secret_hits"] = record.get("secret_hits")
        evidence[f"{name}_cache_control"] = record.get("edge_cache_control")
        evidence[f"{name}_backend_cache_control"] = record.get("cache_control")
        evidence[f"{name}_edge_status"] = record.get("edge_status")
        evidence[f"{name}_edge_identical"] = record.get("edge_identical")
        evidence[f"{name}_bytes"] = record.get("bytes")
        evidence[f"{name}_foreign_status"] = record.get("foreign_status")
        evidence[f"{name}_foreign_identical"] = record.get("foreign_identical")
    evidence["ua_foreign"] = panel_surface.FOREIGN_USER_AGENT
    evidence["base64_link_count"] = base64.get("link_count")
    evidence["base64_schemes"] = ",".join(base64.get("schemes") or [])
    evidence["xray_json_shape"] = shape
    evidence["xray_json_entries"] = xray_json.get("entries")
    evidence["xray_json_wrapped"] = xray_json.get("wrapped")
    evidence["xray_json_protocols"] = ",".join(xray_json.get("protocols") or [])
    evidence["xray_json_transports"] = ",".join(xray_json.get("transports") or [])
    evidence["xray_json_fingerprints"] = ",".join(xray_json.get("fingerprints") or [])
    evidence["xray_json_sni_missing"] = xray_json.get("sni_missing")
    evidence["xray_json_expected_transports"] = ",".join(expected_transports)
    evidence["xray_json_dials"] = len(dials)
    evidence["host_records"] = len(records)
    evidence["host_record_mismatches"] = len(unrecorded) + len(mispathed)
    evidence["xray_json_private_keys"] = xray_json.get("private_keys")
    for name in ("mihomo", "clash"):
        record = loaded.get(name) or {}
        evidence[f"{name}_proxies"] = record.get("proxies")
        evidence[f"{name}_exit"] = record.get("exit")
        evidence[f"{name}_proxy_types"] = ",".join(record.get("proxy_types") or [])
        evidence[f"{name}_groups"] = record.get("groups")
        evidence[f"{name}_match_rule"] = record.get("match_rule")
        evidence[f"{name}_rule_names"] = ",".join(record.get("rule_names") or [])
        evidence[f"{name}_duplicate_names"] = record.get("duplicate_names")
        evidence[f"{name}_client_fingerprints"] = ",".join(record.get("client_fingerprints") or [])
        evidence[f"{name}_private_keys"] = record.get("private_keys")
    evidence["mihomo_servers"] = ",".join(sorted(mihomo_servers))
    # The assertion above is only evidence if it can fail: replay it over the
    # endpoints an allow-list without `server` would leave and keep the reason.
    # The runner flattens evidence to scalars, so the probe reports two strings.
    probe = mihomo_reach_probe("SUB-SERVED", mihomo, product)
    evidence["mutation_probe"] = probe["mutation"]
    evidence["mutation_outcome"] = probe["outcome"]
    evidence["base64_private_keys"] = base64.get("private_keys")
    evidence["singbox_outbounds"] = singbox.get("outbounds")
    evidence["singbox_private_keys"] = singbox.get("private_keys")
    evidence["singbox_check_exit"] = singbox.get("check_exit")
    evidence["singbox_binary_version"] = singbox.get("version")

    # A routing preset is a row replacement, so the served bodies are where it
    # has to be visible: the legiz bundles ship their own remote rule sets, and
    # the Panel's seed template carries none. The counts are recorded for a run
    # without a preset too, so the two runs are comparable instead of one of
    # them asserting nothing.
    mihomo = loaded.get("mihomo") or {}
    clash = loaded.get("clash") or {}
    # Evidence is flattened to primitives by the runner, so each count is its own
    # scalar and the Xray rule counts are joined in the order the profiles were
    # served.
    rule_counts = [int(count) for count in (xray_json.get("routing_rules") or [])]
    evidence["routing_mihomo_rule_providers"] = int(mihomo.get("rule_providers") or 0)
    evidence["routing_clash_rule_providers"] = int(clash.get("rule_providers") or 0)
    evidence["routing_singbox_rule_sets"] = int(singbox.get("rule_sets") or 0)
    evidence["routing_xray_rule_counts"] = ",".join(str(count) for count in rule_counts)
    preset = (os.environ.get("GOWAVE_E2E_ROUTING_PRESET") or "").strip()
    evidence["routing_preset"] = preset or "none"
    if preset and preset != "none":
        require("SUB-SERVED", int(mihomo.get("rule_providers") or 0) > 0,
                f"the run asked for routing preset {preset!r}, but the served Mihomo document "
                f"carries no rule-providers block: {mihomo.get('rule_providers')!r}")
        # `/v2ray-json` and `/singbox` are rendered from the Panel's own profile
        # blocks, so a preset cannot carry them: replacing either row made the
        # endpoint answer zero bytes. Mihomo is the representation the probe
        # reads that a preset replaces, so its remote rule sets are the visible
        # proof; the `CLASH` row is deliberately untouched and stays without
        # them.
    return evidence


def _user_agent_case(product: AioProduct, case_id: str, scope: str, policy: str) -> Dict[str, Any]:
    """Assert the pinned policy: no header and a blank header are both refused."""
    facts = _panel_facts(product, case_id, scope).get("policy") or {}
    require(case_id, facts.get("policy") == policy,
            f"the probe reported policy {facts.get('policy')!r} instead of {policy!r}")
    statuses = facts.get("representations") or {}
    require(case_id, set(statuses) == set(REPRESENTATIONS),
            f"the probe asked {sorted(statuses)} instead of every served representation")
    served = sorted(name for name, status in statuses.items() if status != UA_REFUSAL_STATUS)
    require(case_id, not served,
            f"the Panel served {', '.join(served)} with a {policy} User-Agent instead of "
            f"refusing it with {UA_REFUSAL_STATUS}")
    return {
        "policy": policy,
        "representation_count": len(statuses),
        "statuses": ",".join(f"{name}={statuses[name]}" for name in REPRESENTATIONS),
    }


def case_user_agent_absent(product: AioProduct) -> Dict[str, Any]:
    """SUB-UA-ABSENT: a subscription request without a User-Agent header is refused."""
    return _user_agent_case(product, "SUB-UA-ABSENT", "ua-absent", "absent")


def case_user_agent_blank(product: AioProduct) -> Dict[str, Any]:
    """SUB-UA-BLANK: a subscription request with an explicitly blank header is refused."""
    return _user_agent_case(product, "SUB-UA-BLANK", "ua-blank", "blank")


SUB_EDGE_CASE_ID = "SUB-EDGE"
SUB_EDGE_FORGERY_CASE_ID = "SUB-EDGE-BAD"
SUB_EDGE_TIMEOUT_SECONDS = 300
# The two headers the shipped subscription location attaches to every answer it
# sends. ``always`` is what makes them survive a refusal the Panel itself
# produced, so the absent-header answer is read for them too.
SUBSCRIPTION_CACHE_CONTROL = "no-store"
SUBSCRIPTION_ROBOTS_TAG = "noindex, nofollow, noarchive, nosnippet"
def case_subscription_edge(product: AioProduct) -> Dict[str, Any]:
    """SUB-EDGE: the subscription surface answers crawlers and clients differently.

    A subscription URL is what a client keeps on its phone, so it is also what
    gets pasted into a chat. The listener therefore has to answer three audiences
    differently: a client gets the bytes the Panel issued, a link-preview crawler
    gets an empty ``204`` that unfurls into nothing, and a headerless request gets
    whatever the Panel itself decides. The Panel's own request counter is read on
    both sides of the crawler sweep, because the Panel is the process that would
    have served them and it counts them whether or not its request log is enabled.
    A loopback fetch after the sweep is the control that proves the counter moves.

    The forged targets are the refusal case's subject; this one reads only the
    answers a client and a crawler are meant to receive.
    """
    case = SUB_EDGE_CASE_ID
    edge = _subscription_edge_facts(product, case)

    served = edge.get("served") or {}
    require(case, served.get("status") == 200,
            f"a client fetch of the subscription answered {served.get('status')!r} instead of 200")
    require(case, served.get("bytes", 0) > 0, "the subscription body was empty for a real client")
    require(case, SUBSCRIPTION_CACHE_CONTROL in str(served.get("cache_control") or "").lower(),
            f"the served subscription carries Cache-Control {served.get('cache_control')!r}, "
            f"which would let a pasted link be cached")
    require(case, (served.get("x_robots_tag") or "") == SUBSCRIPTION_ROBOTS_TAG,
            f"the served subscription carries X-Robots-Tag {served.get('x_robots_tag')!r} "
            f"instead of {SUBSCRIPTION_ROBOTS_TAG!r}")
    require(case, edge.get("served_identical_to_loopback") is True,
            "the edge did not hand the client the bytes the Panel issued")

    foreign = edge.get("foreign") or {}
    require(case, foreign.get("status") == 200,
            f"a header naming no client family answered {foreign.get('status')!r}: the "
            f"listener is selecting a representation from the header instead of the path")
    require(case, edge.get("foreign_identical") is True,
            "the same path answered a foreign User-Agent with different bytes")

    absent = edge.get("absent") or {}
    require(case, absent.get("status") == panel_surface.SUBSCRIPTION_ABSENT_HEADER_STATUS,
            f"a request with no User-Agent answered {absent.get('status')!r} instead of the "
            f"Panel's own {panel_surface.SUBSCRIPTION_ABSENT_HEADER_STATUS}")
    require(case, SUBSCRIPTION_CACHE_CONTROL in str(absent.get("cache_control") or "").lower()
            and (absent.get("x_robots_tag") or "") == SUBSCRIPTION_ROBOTS_TAG,
            f"the Panel's refusal lost the transport headers: {absent.get('cache_control')!r} / "
            f"{absent.get('x_robots_tag')!r}")

    previews = edge.get("previews") or {}
    require(case, set(previews) == set(panel_surface.PREVIEW_USER_AGENTS),
            f"the probe classified {len(previews)} preview families instead of "
            f"{len(panel_surface.PREVIEW_USER_AGENTS)}")
    served_previews = sorted(
        agent for agent, answer in previews.items()
        if answer.get("status") != panel_surface.SUBSCRIPTION_PREVIEW_STATUS
    )
    require(case, not served_previews,
            f"the listener answered {', '.join(served_previews)} with a subscription instead "
            f"of {panel_surface.SUBSCRIPTION_PREVIEW_STATUS}")
    leaked = sorted(agent for agent, answer in previews.items() if answer.get("bytes"))
    require(case, not leaked, f"the empty answer carried a body for {', '.join(leaked)}")
    missing_headers = sorted(
        agent for agent, answer in previews.items()
        if SUBSCRIPTION_CACHE_CONTROL not in str(answer.get("cache_control") or "").lower()
        or (answer.get("x_robots_tag") or "") != SUBSCRIPTION_ROBOTS_TAG
    )
    require(case, not missing_headers,
            f"the empty answer lost the transport headers for {', '.join(missing_headers)}")

    counters = edge.get("counters") or {}
    before = (counters.get("before") or {}).get("counts") or {}
    after = (counters.get("after") or {}).get("counts") or {}
    control = (counters.get("control") or {}).get("counts") or {}
    require(case, (counters.get("before") or {}).get("status") == 200,
            f"the Panel's route counters answered {(counters.get('before') or {}).get('status')!r}")
    require(case, before == after,
            f"the preview sweep reached the Panel: {after!r} vs {before!r}")
    added = sum(int(control.get(pattern) or 0) for pattern in panel_surface.SUBSCRIPTION_ROUTE_PATTERNS) \
        - sum(int(after.get(pattern) or 0) for pattern in panel_surface.SUBSCRIPTION_ROUTE_PATTERNS)
    require(case, added == 1,
            f"the control fetch moved the Panel's counter by {added!r}; without it the quiet "
            f"sweep above would be an instrument that never moves")
    require(case, counters.get("control_status") == 200,
            f"the control fetch answered {counters.get('control_status')!r}")

    return {
        "served_status": served.get("status"),
        "served_cache_control": served.get("cache_control"),
        "served_x_robots_tag": served.get("x_robots_tag"),
        "served_bytes": served.get("bytes"),
        "foreign_status": foreign.get("status"),
        "absent_status": absent.get("status"),
        "preview_count": len(previews),
        "preview_statuses": ",".join(sorted({str(answer.get("status")) for answer in previews.values()})),
        "preview_bytes": max((int(answer.get("bytes") or 0) for answer in previews.values()), default=0),
        "panel_requests_added_by_previews": (
            sum(int(after.get(pattern) or 0) for pattern in panel_surface.SUBSCRIPTION_ROUTE_PATTERNS)
            - sum(int(before.get(pattern) or 0) for pattern in panel_surface.SUBSCRIPTION_ROUTE_PATTERNS)
        ),
        "panel_requests_added_by_control": added,
    }


def case_subscription_edge_forgery(product: AioProduct) -> Dict[str, Any]:
    """SUB-EDGE-BAD: a target the Panel never sees is closed, and the log says so.

    The rule reads the raw request target, so it is only observable where the
    target still exists: a client library normalises ``/x/../y`` and decodes
    ``%2F`` before sending, and the request would then look like an ordinary
    subscription. Both targets here go on the wire verbatim, and neither may be
    answered with a status.

    Each refusal is bracketed by a separate host-local audit window. The probe
    reports only whether the window was complete and the count of fixed events.
    """
    case = SUB_EDGE_FORGERY_CASE_ID
    edge = _subscription_edge_facts(product, case)

    refused = edge.get("refused") or {}
    for label, description in (
        ("dot_segment", "a dot-segment target"),
        ("encoded_separator", "an encoded separator"),
    ):
        answer = refused.get(label) or {}
        require(case, answer.get("closed") is True and answer.get("bytes") == 0,
                f"{description} was answered with {answer.get('status')!r} and "
                f"{answer.get('bytes')!r} bytes instead of a closed connection")

    for label in ("dot_segment", "encoded_separator"):
        audit = refused.get(label) or {}
        require(case, audit.get("audit_complete") is True and audit.get("audit_events", 0) >= 1,
                f"the {label} refusal has no complete positive audit window")
        require(case, audit.get("audit_identifier_matches") == 0,
                f"the {label} refusal audit contains the subscription identifier or was not inspected")
        require(case, audit.get("audit_target_matches") == 0,
                f"the {label} refusal audit contains the raw target or was not inspected")

    return {
        "refused_dot_segment": "closed" if (refused.get("dot_segment") or {}).get("closed") else "answered",
        "refused_encoded_separator": (
            "closed" if (refused.get("encoded_separator") or {}).get("closed") else "answered"
        ),
        "audit_events": sum(refused[label]["audit_events"] for label in ("dot_segment", "encoded_separator")),
    }


def _subscription_edge_facts(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Run the edge-contract probe once and return the block the two cases read."""
    host = product.require_installed()
    ca_file = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
    facts = panel_probe(
        product, case_id, "edge-contract",
        f"--edge-base https://{host.panel_domain} --ca {ca_file}",
    )
    edge = facts.get("edge") or {}
    require(case_id, int(edge.get("short_uuid_length") or 0) > 0,
            "the Panel served no default client, so there is no subscription to read")
    return edge


NGX_HYGIENE_CASE_ID = "NGX-HYGIENE"
NGX_SCANNER_CASE_ID = "NGX-SCANNER"
HTTP_LOG_CASE_ID = "NGX-LOG-SAFE"
HTTP_LOG_PROBE_SCRIPT = "/repo/tools/podman_e2e/http_log_probe.py"
NGX_HYGIENE_TIMEOUT_SECONDS = 300


def _panel_hygiene_facts(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Run the vhost-hygiene probe once and return the block both cases read."""
    host = product.require_installed()
    ca_file = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
    facts = panel_probe(
        product, case_id, "vhost-hygiene",
        f"--edge-base https://{host.panel_domain} --ca {ca_file} --panel-path {product.dashboard_path()}",
    )
    hygiene = facts.get("hygiene") or {}
    require(case_id, int(hygiene.get("short_uuid_length") or 0) > 0,
            "the Panel served no default client, so no request could be recorded against one")
    return hygiene


def http_log_probe_facts(
    podman: Any,
    container: str,
    name: str,
    cover: str = "",
    vision: str = "",
    path: str = "/",
    verify: bool = True,
    fault_upstream: bool = False,
    case_id: str = HTTP_LOG_CASE_ID,
    timeout: int = NGX_HYGIENE_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Run the log-confidentiality probe in one container and return its facts.

    ``path`` is where that node serves its own web surface: the Panel answers
    404 on the root of a prefixed installation, so the marker has to be sent to
    the path a client opens, or the request never reaches the vhost under test.
    """
    ca_file = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
    arguments = [
        f"--edge-base https://{name}",
        f"--name {name}",
        f"--path {path}",
    ]
    # A Node is never handed the fixture CA, so its handshake is completed
    # without verification: this probe asks what that role wrote down, and the
    # certificate it presents is read by the TLS cases that own that question.
    if verify:
        arguments.append(f"--ca {ca_file}")
    else:
        arguments.append("--insecure")
    if fault_upstream:
        arguments.append("--fault-upstream")
    if cover:
        arguments.append(f"--cover {cover}")
    if vision:
        arguments.append(f"--vision {vision}")
    result = podman.exec_bash(
        container, f"python3 {HTTP_LOG_PROBE_SCRIPT} " + " ".join(arguments),
        check=False, timeout=timeout,
    )
    require(case_id, result.returncode == 0,
            f"the HTTP log probe exited {result.returncode} on {container}: "
            f"{(result.stderr or result.stdout or '').strip()[-2000:]}")
    try:
        return json.loads(result.stdout or "")
    except json.JSONDecodeError:
        require(case_id, False,
                f"the HTTP log probe did not print JSON on {container}: {(result.stdout or '')[:400]}")
        return {}


def require_safe_http_logs(
    case_id: str,
    facts: Dict[str, Any],
    role: str = "",
    vision_exercised: Optional[bool] = None,
) -> Dict[str, Any]:
    """Turn one probe's facts into the case's conditions and its evidence."""
    label = f"{role}: " if role else ""
    requests = facts.get("requests") or {}
    counts = facts.get("counts") or {}
    windows = facts.get("windows") or {}
    journal = facts.get("journal") or {}

    require(case_id, int((requests.get("port_80") or {}).get("status") or 0) in (200, 301, 308),
            f"{label}port 80 answered {requests.get('port_80')!r} for a managed name")
    require(case_id, int((requests.get("primary_https") or {}).get("status") or 0) == 200,
            f"{label}the primary HTTPS vhost answered {requests.get('primary_https')!r}")
    require(case_id, int((requests.get("refusal") or {}).get("status") or 0) == 0,
            f"{label}the refusal target was answered with {requests.get('refusal')!r} "
            f"instead of closing")
    require(case_id, int((requests.get("parser_error") or {}).get("status") or 0) in (400, 414, 494),
            f"{label}a request line past the header buffer answered {requests.get('parser_error')!r}")
    if (requests.get("missing_resource") or {}).get("status") is not None:
        require(case_id, int((requests.get("missing_resource") or {}).get("status") or 0) == 404,
                f"{label}a missing static resource answered {requests.get('missing_resource')!r}")
    upstream = requests.get("upstream_down") or {}
    if upstream.get("status") is not None:
        require(case_id, int(upstream.get("status") or 0) in (502, 503, 504),
                f"{label}a request with its upstream stopped answered {upstream!r} "
                f"instead of a gateway error")
        require(case_id, upstream.get("restored") is True,
                f"{label}the stopped upstream unit did not answer again after the probe: {upstream!r}")

    inspected = 0
    markers = 0
    for name, window in windows.items():
        require(case_id, (window or {}).get("complete") is True,
                f"{label}the {name} window was truncated, so its silence proves nothing")
        inspected += 1
        markers += int((counts.get(name) or {}).get("marker") or 0)
    require(case_id, inspected >= 3,
            f"{label}only {inspected} managed log(s) exist, so the policy was not read where "
            f"it is written")
    require(case_id, journal.get("complete") is True,
            f"{label}the service journal window was truncated: {journal!r}")
    markers += int(journal.get("marker") or 0)
    require(case_id, markers == 0,
            f"{label}{markers} managed record(s) carry the plant marker across {inspected} "
            f"log(s) and the journal")

    refusals = sum(int((counts.get(name) or {}).get("refusal") or 0) for name in counts)
    require(case_id, refusals >= 1,
            f"{label}no fixed refusal event was appended, so the refusal listener wrote nothing")
    cover_lines = int(((counts.get("gowave-cover-access.log") or {}).get("lines")) or 0)
    require(case_id, cover_lines >= 1,
            f"{label}the cover audit did not grow, so its silence about the marker proves nothing")
    edge_lines = int(((counts.get("gowave-edge-access.log") or {}).get("lines")) or 0)
    require(case_id, edge_lines >= 1,
            f"{label}the Stream edge log did not grow, so the connection was not the one it logs")

    return {
        "port_80_status": int((requests.get("port_80") or {}).get("status") or 0),
        "https_status": int((requests.get("primary_https") or {}).get("status") or 0),
        "refusal_closed": True,
        "parser_status": int((requests.get("parser_error") or {}).get("status") or 0),
        "vision_exercised": bool(vision_exercised) if vision_exercised is not None else False,
        "logs_inspected": inspected,
        "marker_occurrences": markers,
        "refusal_events": refusals,
        "cover_records": cover_lines,
        "edge_records": edge_lines,
        "tls_verified": bool(facts.get("tls_verified")),
        "missing_resource_status": (requests.get("missing_resource") or {}).get("status"),
        "upstream_down_status": (requests.get("upstream_down") or {}).get("status"),
        "upstream_restored": (requests.get("upstream_down") or {}).get("restored"),
    }


def case_ngx_log_safe(product: AioProduct) -> Dict[str, Any]:
    """NGX-LOG-SAFE: a managed host records no request text of its own.

    The policy is only observable where the records are written, so the probe
    runs on the installed host, plants one marker through every listener a
    client, a crawler and a scanner can reach — port 80, the primary HTTPS
    vhost, the cover, the Vision fallback when the deployment has one, an
    intentional refusal and a request line the parser rejects — and then counts
    that marker in what each log appended plus the service journal.

    A zero count is only evidence beside a positive control: the refusal record,
    the cover audit and the Stream log must have grown, or the listener wrote
    nothing and its silence says nothing about the served request. The probe
    prints counts and boundaries only; the marker never reaches the artifact tree.
    """
    case = HTTP_LOG_CASE_ID
    host = product.require_installed()
    cover = getattr(host, "reality_domain", "") or ""
    vision = getattr(host, "vision_domain", None) or ""
    facts = http_log_probe_facts(
        product.podman, host.target_name, host.panel_domain, cover=cover, vision=vision,
        path=product.dashboard_path(),
        fault_upstream=True,
    )
    measured = require_safe_http_logs(case, facts, vision_exercised=bool(vision))
    # The catalog reads this case's evidence keys from literal assignments, so
    # each measured fact is named here rather than forwarded as a whole.
    evidence: Dict[str, Any] = {}
    evidence["port_80_status"] = measured["port_80_status"]
    evidence["https_status"] = measured["https_status"]
    evidence["refusal_closed"] = measured["refusal_closed"]
    evidence["parser_status"] = measured["parser_status"]
    evidence["vision_exercised"] = measured["vision_exercised"]
    evidence["tls_verified"] = measured["tls_verified"]
    evidence["logs_inspected"] = measured["logs_inspected"]
    evidence["marker_occurrences"] = measured["marker_occurrences"]
    evidence["refusal_events"] = measured["refusal_events"]
    evidence["cover_records"] = measured["cover_records"]
    evidence["edge_records"] = measured["edge_records"]
    evidence["missing_resource_status"] = measured["missing_resource_status"]
    evidence["upstream_down_status"] = measured["upstream_down_status"]
    evidence["upstream_restored"] = measured["upstream_restored"]
    return evidence


def case_ngx_hygiene(product: AioProduct) -> Dict[str, Any]:
    """NGX-HYGIENE: the edge hides its build and passes on only the peer address.

    Two audiences share one listener: an operator's scanner, which sorts hosts by
    the version they announce, and the Panel, which believes whichever client
    address it is handed and uses it for rate limits, login records and
    notifications. The build therefore has to be absent from every answer NGINX
    writes — including the error page it produces before a request reaches a
    route — and the address the Panel records has to be the peer, whatever header
    the client sends. Each header the Panel prefers over the socket is forged in
    turn, because a listener that clears eight of nine would otherwise read as
    correct; the subscription history is the Panel's own record of that address.
    """
    case = NGX_HYGIENE_CASE_ID
    hygiene = _panel_hygiene_facts(product, case)

    answers = hygiene.get("server") or {}
    answered = answers.get("answered") or {}
    unmatched = answers.get("unmatched") or {}
    require(case, answered.get("status") == 200,
            f"the Panel health route answered {answered.get('status')!r} through the edge")
    # The Panel serves its own frontend for a path no route occupies, so the
    # second reading is a 200 the upstream wrote. A 404 there would be the
    # listener's page, which is what a path that stopped being proxied looks
    # like.
    require(case, unmatched.get("status") == 200,
            f"a path no Panel route occupies answered {unmatched.get('status')!r} through the "
            f"edge; the Panel serves its frontend there, so anything else is the listener "
            f"answering in the product's place")
    for label, entry in (("a served answer", answered), ("the frontend answer", unmatched)):
        build = panel_surface.NGINX_VERSION.search(str(entry.get("server") or ""))
        require(case, build is None,
                f"{label} names the build in Server: {entry.get('server')!r}")

    page = hygiene.get("error_page") or {}
    require(case, page.get("status") == 414,
            f"a request line past the header buffer was answered {page.get('status')!r}, so this "
            f"run read no error page NGINX wrote itself")
    build = panel_surface.NGINX_VERSION.search(str(page.get("server") or ""))
    require(case, build is None,
            f"NGINX's own error page carries its version in Server: {page.get('server')!r}")
    require(case, not page.get("version_in_body"),
            f"NGINX's own error page states its version in the body ({page.get('bytes')!r} bytes)")

    peer = str(hygiene.get("peer_recorded_ip") or "")
    source = str(hygiene.get("probe_source_ip") or "")
    require(case, source,
            "the probe could not read the source address its own request carries, so the "
            "recorded address has nothing to be compared with")
    require(case, peer == source,
            f"the Panel recorded {peer!r} for a request carrying no forged header, not the "
            f"address that request's own connection carried ({source!r})")
    recorded = hygiene.get("client_ip") or {}
    require(case, set(recorded) == set(panel_surface.PANEL_CLIENT_IP_HEADERS),
            f"the probe read {sorted(recorded)} instead of every header the Panel prefers over "
            f"the socket")
    require(case, hygiene.get("peer_attributed"),
            "the Panel's history never showed the control request's own row, so the peer this "
            "case compares every header with was never recorded")
    for header in panel_surface.PANEL_CLIENT_IP_HEADERS:
        entry = recorded.get(header) or {}
        with_header = f"a request carrying {header}: {panel_surface.FORGED_CLIENT_IP}"
        require(case, entry.get("status") == 200,
                f"{with_header} was answered {entry.get('status')!r} rather than served")
        # A row the probe could not match to this request must be named as such:
        # reading the header with an empty address and calling it "not the peer"
        # would hide that the probe never saw this request's row.
        require(case, entry.get("attributed"),
                f"{with_header} never showed its own history row, so the header was read "
                f"against {entry.get('recorded_ip')!r} from an earlier request")
        require(case, not entry.get("forged_was_recorded"),
                f"the Panel recorded the address {with_header} supplied")
        require(case, entry.get("recorded_is_peer"),
                f"{with_header} was recorded against {entry.get('recorded_ip')!r} instead of the "
                f"peer {peer!r}")

    routes = hygiene.get("product_routes") or {}
    require(case, set(routes) == {label for label, _, _ in panel_surface.PANEL_PRODUCT_ROUTE_PROBES}
            | {"subscription"},
            f"the probe read {sorted(routes)} rather than every product surface")
    # The Panel's own refusals on the two API routes: a status it chose proves the
    # request reached it, which is what "still proxied" means for a route behind
    # an authenticated surface.
    for label, expected in (("rest-api", (401, 403)), ("subscription", (200,))):
        entry = routes.get(label) or {}
        require(case, entry.get("status") in expected,
                f"the {label} route answered {entry.get('status')!r} through the edge instead of "
                f"{expected}")
    for label, _, _ in panel_surface.PANEL_PRODUCT_ROUTE_PROBES:
        if label == "rest-api":
            continue
        entry = routes.get(label) or {}
        require(case, entry.get("closed") is False,
                f"the {label} surface was closed instead of proxied")
        require(case, entry.get("status") not in (0, 444),
                f"the {label} surface answered {entry.get('status')!r}, which is the scanner rule "
                f"and not the upstream")

    vhost = hygiene.get("vhost") or {}
    pack = int(vhost.get("protocol_pack") or 1)
    compat = pack in (3, 4)
    require(case, vhost.get("has_xhttp") is True and vhost.get("xhttp_grpc_pass_10001") is True
            and vhost.get("xhttp_body_zero") is True
            and vhost.get("xhttp_forwarded_remote") is True
            and vhost.get("xhttp_real_ip_remote") is True,
            f"Panel XHTTP location is incomplete for pack {pack}: {vhost}")
    require(case, vhost.get("has_ws") == compat and vhost.get("has_trojan_grpc") == compat,
            f"Panel WS/Trojan gRPC locations do not match protocol pack {pack}: {vhost}")
    if compat:
        require(case, vhost.get("trojan_body_zero") is True
                and vhost.get("trojan_forwarded_remote") is True
                and vhost.get("ws_forwarded_remote") is True,
                f"Panel WS/Trojan gRPC headers or body limit are incomplete: {vhost}")

    observed = {label: (entry or {}).get("status") for label, entry in routes.items()}
    return {
        "server_answered": answered.get("server", ""),
        "server_unmatched": unmatched.get("server", ""),
        "error_page_status": page.get("status"),
        "peer_recorded_ip": peer,
        "probe_source_ip": source,
        "headers_forged": " ".join(sorted(recorded)),
        "product_routes": " ".join(f"{label}={observed[label]}" for label in sorted(observed)),
    }


def case_ngx_scanner(product: AioProduct) -> Dict[str, Any]:
    """NGX-SCANNER: a scanner target is closed at the edge, the product is not.

    The refusal is only worth reading next to a control: the same client, on a
    path the Panel answers, has to reach the Panel. Without that half a listener
    that closed every connection would pass, and the rule that made the host
    quieter would have been indistinguishable from one that broke it.
    """
    case = NGX_SCANNER_CASE_ID
    hygiene = _panel_hygiene_facts(product, case)

    scanner = hygiene.get("scanner") or {}
    require(case, set(scanner) == set(panel_surface.PANEL_SCANNER_PATHS),
            f"the probe read {sorted(scanner)} rather than the shipped scanner set")
    for path in panel_surface.PANEL_SCANNER_PATHS:
        entry = scanner.get(path) or {}
        require(case, entry.get("closed") is True,
                f"{path} was answered with status {entry.get('status')!r} instead of a closed "
                f"connection")
        require(case, entry.get("status") == 0 and entry.get("bytes") == 0,
                f"{path} closed after sending {entry.get('bytes')!r} bytes with status "
                f"{entry.get('status')!r}")

    control = hygiene.get("scanner_control") or {}
    require(case, control.get("closed") is False,
            "the control request on a proxied path was closed too, so the refusals prove nothing")
    require(case, control.get("status") in (401, 403),
            f"an anonymous /api/nodes answered {control.get('status')!r} through the edge, not "
            f"the Panel's own refusal")

    return {
        "refused": " ".join(sorted(scanner)),
        "control_status": control.get("status"),
    }


PRE_INPUTS_CASE_ID = "PRE-INPUTS"
PRE_INPUTS_BAD_CASE_ID = "PRE-INPUTS-BAD"
PRE_INPUTS_TIMEOUT_SECONDS = 300


def preflight_inputs_script() -> str:
    """Two install requests that must be refused before the host is touched.

    Both are the operator's own command run against the host this run already
    installed, so the control is the product itself: the first stops short of the
    ACME contact, the second fills every position with a value that is not an
    address. Neither may reach the NGINX stop or a managed path, which is why the
    probe ends by reading the Panel back — an install that refused after stopping
    NGINX would otherwise be indistinguishable from one that refused early.
    """
    quoted = " ".join(shlex.quote(value) for value in (PANEL_DOMAIN, REALITY_DOMAIN))
    return (
        "set -uo pipefail\n"
        "ask() {\n"
        '    local prefix="$1"\n'
        "    shift\n"
        "    bash " + topology.REPO_IN_CONTAINER + "/gowave-auto.sh install \"$@\""
        ' </dev/null >"/tmp/${prefix}.log" 2>&1\n'
        "    local status=$?\n"
        "    printf '%s_rc=%s\\n' \"$prefix\" \"$status\"\n"
        '    sed -n "s/^Error: /${prefix}_message=/p" "/tmp/${prefix}.log" | head -n 1\n'
        "}\n"
        f"ask missing {quoted}\n"
        f"ask malformed {quoted} not-an-email\n"
        + panel_probe_script()
        + "printf 'nginx=%s\\n' \"$(systemctl is-active nginx.service 2>/dev/null | head -n 1)\"\n"
    )


def _preflight_inputs_facts(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Run both refused requests once and return the block both cases read.

    The two refusal sentences are read line by line: the shared token parser
    keeps one word per value, and a message the case has to compare word for word
    would otherwise arrive truncated to ``install``.
    """
    result = product.host_script(preflight_inputs_script(), timeout=PRE_INPUTS_TIMEOUT_SECONDS)
    require(case_id, result.returncode == 0,
            "the input-contract probe failed: "
            f"{(result.stderr or result.stdout or '').strip()[-800:]}")
    facts = _parse_key_values(result.stdout or "")
    for line in (result.stdout or "").splitlines():
        for key in ("missing_message", "malformed_message"):
            prefix = f"{key}="
            if line.startswith(prefix):
                facts[key] = line[len(prefix):].strip()
    require(case_id, bool(facts.get("missing_rc")) and bool(facts.get("malformed_rc")),
            f"the probe reported no refusal for one of the two requests: {sorted(facts)}")
    return facts


def _inventory_changes(before: Dict[str, List[str]],
                       after: Dict[str, List[str]]) -> List[str]:
    """Name every resource area the two inventories disagree about, with its diff."""
    changes: List[str] = []
    for section in sorted(set(before) | set(after)):
        old = before.get(section) or []
        new = after.get(section) or []
        if old == new:
            continue
        if section == "credential-digests":
            changes.append(section)
            continue
        removed = [line for line in old if line not in new]
        added = [line for line in new if line not in old]
        detail = "; ".join(
            [f"added {line}" for line in added[:3]] + [f"removed {line}" for line in removed[:3]]
        )
        changes.append(f"{section} ({detail})")
    return changes


def case_preflight_inputs(product: AioProduct) -> Dict[str, Any]:
    """PRE-INPUTS: an incomplete request is refused and the installed host is untouched.

    The refusal is only worth reading against the state it must not disturb: the
    contract runs before the NGINX stop and before any managed path is written, so
    a request that stops short of a required value has to leave the product
    serving and its inventory byte-identical. The Panel is read back afterwards,
    because a listener left stopped is the failure this ordering exists to avoid.
    """
    case = PRE_INPUTS_CASE_ID
    before = system_inventory(product, case)
    facts = _preflight_inputs_facts(product, case)
    after = system_inventory(product, case)

    message = str(facts.get("missing_message") or "")
    require(case, facts.get("missing_rc") == "2",
            f"an install request that stopped short of the ACME contact exited "
            f"{facts.get('missing_rc')!r} instead of refusing")
    # The positional entry point names the field in its own usage vocabulary
    # ("the acme email"), while the shared input contract names it "the ACME
    # contact email". Both are the product's own words on two different paths,
    # so the case asks that the missing field is named at all, in either.
    lowered = message.lower()
    require(case, "acme" in lowered and "email" in lowered,
            f"the refusal does not name the missing input: {message!r}")

    changes = _inventory_changes(before, after)
    require(case, not changes,
            "the refused request rewrote the host it was supposed to leave alone: "
            + " | ".join(changes))

    require(case, facts.get("nginx") == "active",
            f"NGINX was {facts.get('nginx')!r} after the refusal, not still serving")
    require(case, facts.get("login") == "200" and facts.get("api") == "200",
            f"the Panel answered login={facts.get('login')!r} api={facts.get('api')!r} after the "
            f"refusal")

    return {
        "missing_status": facts.get("missing_rc"),
        "missing_names": message,
        "nginx": facts.get("nginx"),
        "panel_login": facts.get("login"),
        "panel_api": facts.get("api"),
        "inventory_unchanged": not changes,
    }


def case_preflight_inputs_bad(product: AioProduct) -> Dict[str, Any]:
    """PRE-INPUTS-BAD: a value that is present but malformed is refused on its field.

    A contract that only counted arguments would accept this request and fail
    later, inside a step that has already stopped NGINX. The value is quoted back
    in the refusal so the operator can see which input was rejected, and the host
    is inventoried again for the same reason the missing-input case does it.
    """
    case = PRE_INPUTS_BAD_CASE_ID
    before = system_inventory(product, case)
    facts = _preflight_inputs_facts(product, case)
    after = system_inventory(product, case)

    message = str(facts.get("malformed_message") or "")
    require(case, facts.get("malformed_rc") == "2",
            f"an install request carrying a malformed ACME contact exited "
            f"{facts.get('malformed_rc')!r} instead of refusing")
    require(case, "acme contact email" in message.lower(),
            f"the refusal does not name the rejected input: {message!r}")
    require(case, "not-an-email" in message,
            f"the refusal does not quote the rejected value: {message!r}")

    changes = _inventory_changes(before, after)
    require(case, not changes,
            "the refused request rewrote the host it was supposed to leave alone: "
            + " | ".join(changes))

    require(case, facts.get("nginx") == "active",
            f"NGINX was {facts.get('nginx')!r} after the refusal, not still serving")
    require(case, facts.get("login") == "200" and facts.get("api") == "200",
            f"the Panel answered login={facts.get('login')!r} api={facts.get('api')!r} after the "
            f"refusal")

    return {
        "malformed_status": facts.get("malformed_rc"),
        "malformed_names": message,
        "nginx": facts.get("nginx"),
        "panel_login": facts.get("login"),
        "panel_api": facts.get("api"),
        "inventory_unchanged": not changes,
    }


def case_share_links(product: AioProduct) -> Dict[str, Any]:
    """SUB-B64: the base64 list describes exactly the served proxy inventory.

    The link list is decoded and every entry is compared with the outbound the
    Panel publishes in its Xray JSON, so the two representations cannot drift
    apart unnoticed. Xray imports the decoded list; the raw JSON body, offered to
    the same importer, yields nothing.
    """
    product.subscription_payloads("SUB-B64")
    host = product.require_installed()
    facts = product.engine_facts("SUB-B64", "share-links")

    expected_protocols = subscription_protocol_counts(product)
    require("SUB-B64", facts.get("link_count") == product.subscription_inbound_count,
            f"the base64 list carries {facts.get('link_count')!r} links, expected one per inbound "
            f"({product.subscription_inbound_count})")
    require("SUB-B64", facts.get("protocols") == expected_protocols,
            f"the link list carries protocols {facts.get('protocols')!r} instead of the inbound "
            f"set's own {expected_protocols!r}")
    require("SUB-B64", facts.get("ports") == ["443"],
            f"the links point at ports {facts.get('ports')!r} instead of the public 443 listener")
    require("SUB-B64", facts.get("sni_missing") == 0,
            f"{facts.get('sni_missing')!r} links carry no SNI")
    require("SUB-B64", facts.get("fingerprint_missing") == 0,
            f"{facts.get('fingerprint_missing')!r} links carry no uTLS fingerprint")
    require("SUB-B64", facts.get("fingerprints") == [EXPECTED_FINGERPRINT],
            f"the links carry fingerprints {facts.get('fingerprints')!r} instead of "
            f"{EXPECTED_FINGERPRINT!r}")
    require("SUB-B64", facts.get("credential_present"),
            "at least one link carries no client credential, so it could not be imported")
    domains = host.subscription_domains()
    allowed_hosts = set(domains.get("allowed") or set())
    unknown_hosts = sorted(set(facts.get("hosts") or []) - allowed_hosts)
    require("SUB-B64", not unknown_hosts,
            f"the links point at hosts this run never configured: {', '.join(unknown_hosts)}")
    unknown_snis = sorted(set(facts.get("snis") or []) - allowed_hosts)
    require("SUB-B64", not unknown_snis,
            f"the links name SNIs this run never configured: {', '.join(unknown_snis)}")
    # Importing the list proves it is well formed; it does not prove the list is
    # this cluster's. Every node the run configured has to be dialled by name,
    # and has to present the SNI its own inbound was issued for.
    required_hosts = set(domains.get("required_hosts") or set())
    unserved = sorted(required_hosts - set(facts.get("hosts") or []))
    require("SUB-B64", not unserved,
            f"no link dials {', '.join(unserved)}, so the served list omits a node the run "
            "provisioned")
    required_snis = set(domains.get("required_snis") or set())
    unsnid = sorted(required_snis - set(facts.get("snis") or []))
    require("SUB-B64", not unsnid,
            f"no link carries the SNI {', '.join(unsnid)}, so the inbound it was issued for is "
            "unreachable through the list")

    require("SUB-B64", facts.get("xray_outbounds") == product.subscription_inbound_count,
            f"Xray imported {facts.get('xray_outbounds')!r} outbounds from the link list")
    require("SUB-B64", facts.get("cross_representation_issued") == product.subscription_inbound_count,
            f"the Xray JSON publishes {facts.get('cross_representation_issued')!r} proxy outbounds")
    require(
        "SUB-B64",
        facts.get("cross_representation_matches") == facts.get("cross_representation_issued"),
        f"only {facts.get('cross_representation_matches')!r} of "
        f"{facts.get('cross_representation_issued')!r} link entries match the Panel's own JSON "
        "outbounds",
    )
    require("SUB-B64", facts.get("json_body_links") == 0,
            f"the raw Xray JSON body yielded {facts.get('json_body_links')!r} share links, so the "
            "two representations cannot be told apart by an importer")

    return {
        "link_count": facts.get("link_count"),
        "protocols": ",".join(f"{name}={count}" for name, count in sorted((facts.get("protocols") or {}).items())),
        "hosts": ",".join(facts.get("hosts") or []),
        "snis": ",".join(facts.get("snis") or []),
        "fingerprints": ",".join(facts.get("fingerprints") or []),
        "ports": ",".join(facts.get("ports") or []),
        "networks": ",".join(facts.get("networks") or []),
        "xray_outbounds": facts.get("xray_outbounds"),
        "cross_representation_matches": facts.get("cross_representation_matches"),
        "json_body_links": facts.get("json_body_links"),
    }


TROJAN_GRPC_STREAM_SIZES = (512 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024)
TROJAN_GRPC_STREAM_REPEAT = "G"


def _trojan_grpc_stream_facts(
    product: AioProduct, case_id: str, inbound: Dict[str, Any], client: str,
) -> Dict[str, Any]:
    """Carry large bodies both ways over one Trojan gRPC stream via NGINX."""
    import hashlib
    import os

    host = product.require_installed()
    require(case_id, host.echo_dir is not None, "the echo fixture directory is unavailable")
    control_path = host.echo_dir / "control.json"
    original = control_path.read_bytes() if control_path.is_file() else None

    limit_script = r"""python3 - <<'PY'
import json
import re
import subprocess

try:
    with open("/etc/nginx/conf.d/gowave-panel.conf", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
except OSError:
    text = ""
match = re.search(r"location\s+/trojan-grpc\s*\{(.*?)\n\s*\}", text, re.DOTALL)
block = match.group(1) if match else ""
proc = subprocess.run(["nginx", "-v"], capture_output=True, text=True)
version = (proc.stderr or proc.stdout or "").strip()
print(json.dumps({
    "trojan_block_present": bool(match),
    "trojan_body_zero": "client_max_body_size 0;" in block,
    "trojan_grpc_pass_10003": "grpc_pass grpc://127.0.0.1:10003;" in block,
    "nginx_version": version,
}))
PY"""
    limit_proc = product.podman.exec_bash(host.target_name, limit_script, check=False, timeout=30)
    require(case_id, limit_proc.returncode == 0,
            f"NGINX Trojan limit readback failed: {(limit_proc.stderr or limit_proc.stdout or '')[-400:]}")
    limit = json.loads((limit_proc.stdout or "").strip().splitlines()[-1])
    require(case_id, limit.get("trojan_block_present") is True
            and limit.get("trojan_body_zero") is True
            and limit.get("trojan_grpc_pass_10003") is True
            and "nginx/1.30.9" in str(limit.get("nginx_version") or ""),
            f"NGINX /trojan-grpc handler or pinned build mismatch: {limit}")

    results = []
    try:
        for size in TROJAN_GRPC_STREAM_SIZES:
            payload_control = json.dumps({
                "echo_bytes": size,
                "echo_repeat": TROJAN_GRPC_STREAM_REPEAT,
            }).encode("utf-8")
            tmp = control_path.with_name("control.json.tmp")
            tmp.write_bytes(payload_control)
            os.replace(tmp, control_path)
            facts = product.transfer_facts(case_id, str(inbound["id"]), client, body_bytes=size)
            pattern = TROJAN_GRPC_STREAM_REPEAT * (
                (size + len(TROJAN_GRPC_STREAM_REPEAT) - 1) // len(TROJAN_GRPC_STREAM_REPEAT)
            )
            expected_download = hashlib.sha256(pattern[:size].encode()).hexdigest()
            # The response body includes only ASCII repeat bytes, so its digest is the pattern's.
            require(
                case_id,
                facts.get("delivered") is True and facts.get("status") == 200
                and facts.get("request_id_match") is True
                and facts.get("body_match") is True
                and facts.get("received_length_match") is True
                and facts.get("sent_bytes") == size
                and facts.get("received_bytes") == size
                and facts.get("sent_sha256") == facts.get("received_sha256")
                and facts.get("download_bytes") == size
                and facts.get("download_sha256") == expected_download,
                f"Trojan gRPC {size}-byte bidirectional stream failed: {facts}",
            )
            results.append({
                "size": size,
                "sent_bytes": facts.get("sent_bytes"),
                "received_bytes": facts.get("received_bytes"),
                "upload_sha256": facts.get("sent_sha256"),
                "download_bytes": facts.get("download_bytes"),
                "download_sha256": facts.get("download_sha256"),
                "status": facts.get("status"),
                "request_id_match": facts.get("request_id_match"),
            })
    finally:
        try:
            if original is None:
                control_path.unlink(missing_ok=True)
            else:
                tmp = control_path.with_name("control.json.tmp")
                tmp.write_bytes(original)
                os.replace(tmp, control_path)
        except OSError:
            pass
    return {"effective_limit": "client_max_body_size 0", "nginx": limit, "streams": results}


def case_data_plane(
    product: AioProduct, inbound: Dict[str, Any], client: str, node: str = "",
    deployed_core: str = "",
) -> Dict[str, Any]:
    """One matrix tuple carries a payload through the product it belongs to.

    The case id comes from the matrix topology the product names (``AIO-DP-…``
    for one host, ``MN-DP-<node>-…`` for a cluster).

    ``deployed_core`` is the Xray core of the node that serves this tuple, when
    the caller can name it: in a cluster the Panel and the Node each run their
    own, and the client core is compared with the one whose inbound carried the
    payload rather than with whichever host happened to be interrogated.

    The engines run from the Control Machine, so a transfer that shows up at the
    endpoint with the installed host as its source address traversed the product.
    A 200 alone is not proof: the endpoint has to echo the request id and the
    digest of the body it received, and the SNI has to be the domain the inbound
    was issued for, because a served outbound that addresses another host would
    still answer while proving the wrong tuple.

    Exactly one served outbound may match the tuple: the matrix names one inbound
    per transport and security layer, so a second match is a representation the
    matrix does not explain and must not be counted as this case. In a cluster
    the node is part of the tuple for the same reason: both nodes serve the same
    layers, so the outbound, the SNI and the egress address all have to be that
    node's.
    """
    case_id = matrix.case_id(product.matrix, product.case_topology, str(inbound["id"]), client,
                             node=node)
    product.subscription_payloads(case_id)
    expectations = matrix_expectations(product, inbound, node)
    # DP-03: the engine that carries the payload reports its own version, and an
    # Xray client core has to be the build the node deployed. Read before the
    # transfer, so the tuple records the core it ran under rather than the one the
    # image was built with.
    engine = product.engine_version(case_id, client)
    if client == "xray":
        serving_core = deployed_core or product.server_core_version
        require(case_id, bool(serving_core),
                f"the {node or 'local'} node's Xray core version was never read, so the client "
                "core cannot be compared with it")
        require(case_id, engine["engine_version"] == serving_core,
                f"the {client} client core is {engine['engine_version']!r} while the "
                f"{node or 'local'} node deployed {serving_core!r}, so this tuple ran an "
                "unmatched core")
    # The request runs inside a capture on every host that could have taken it,
    # so the endpoint's account of the payload is joined by the hosts' account of
    # the connection: which of them the client's packets reached, from which
    # address, and with nothing persisted to read it back from later.
    measurement = product.bracket_request(
        lambda: product.transfer_facts(case_id, str(inbound["id"]), client, node=node),
        inbound, node,
    )
    facts = measurement.request
    packets = ingress.evaluate(measurement)
    if packets["verdict"] != ingress.PASS:
        # A capture that does not decide in the product's favour is exactly the
        # case whose evidence the runner cannot keep: it attaches evidence only
        # to a passing case, and this one is about to fail on the line below.
        # The measurement is written here instead, so a red tuple is attributable
        # from its own artifacts rather than from a rerun.
        product.context.evidence_text(
            f"{case_id.lower()}-ingress.txt", ingress.account(measurement, packets),
        )

    transport = f"{inbound['transport']}/{inbound['security']}"
    require(case_id, int(facts.get("outbounds") or 0) == 1,
            f"the served {client} representation declares {facts.get('outbounds')!r} {transport} "
            f"outbound(s) for {inbound['id']}, expected exactly one")
    require(case_id, facts.get("delivered"),
            f"the {inbound['id']} payload never reached the controlled endpoint: "
            f"{facts.get('reason', '')}")
    require(case_id, facts.get("status") == 200,
            f"the {inbound['id']} transfer returned {facts.get('status')!r} instead of 200")
    require(case_id, facts.get("request_id_match"),
            f"the endpoint did not echo the {inbound['id']} request id")
    require(case_id, facts.get("body_match"),
            f"the endpoint did not receive the exact {inbound['id']} payload")
    require(case_id, facts.get("server") == expectations["server"],
            f"the served {client} outbound dials {facts.get('server')!r} instead of "
            f"{expectations['server']!r}, so it is not the {inbound['id']} inbound of this node")
    require(case_id, facts.get("source_ip") == expectations["source_ip"],
            f"the {inbound['id']} payload left from {facts.get('source_ip')!r} instead of "
            f"{expectations['source_ip']!r}, so it did not traverse the product")
    require(case_id, facts.get("sni") == expectations["sni"],
            f"the served {client} outbound carries SNI {facts.get('sni')!r} instead of the "
            f"{expectations['sni']!r} the {inbound['id']} inbound was issued for")
    # Two budgets, not one: the handshake may spend half the request's allowance
    # and never less than the floor, so one slow resolver answer costs the
    # handshake rather than the exchange.
    connect_budget = int(facts.get("connect_budget_seconds") or 0)
    transfer_budget = int(facts.get("transfer_budget_seconds") or 0)
    require(case_id, connect_budget >= traffic_probe.MIN_CONNECT_BUDGET_SECONDS,
            f"the {inbound['id']} request gave its handshake {connect_budget}s, below the "
            f"{traffic_probe.MIN_CONNECT_BUDGET_SECONDS}s a resolver stall needs")
    require(case_id, 2 * connect_budget >= transfer_budget,
            f"the {inbound['id']} request gave its handshake {connect_budget}s of a "
            f"{transfer_budget}s transfer budget, less than half of it")
    if client == "mihomo":
        # The config Mihomo was launched with is read back from the file it
        # loaded, so this states what the engine bound rather than what the
        # preparation meant to bind. The scalar is reported as the document
        # spells it: a verdict under this key read as "allow-lan is on".
        require(case_id, facts.get("mihomo_allow_lan") == "false",
                f"the Mihomo config that carried the {inbound['id']} payload declares "
                f"allow-lan {facts.get('mihomo_allow_lan')!r} instead of 'false'")
        require(case_id, str(facts.get("mihomo_controller") or "").startswith("127.0.0.1:"),
                f"the Mihomo controller that served the {inbound['id']} payload is bound to "
                f"{facts.get('mihomo_controller')!r} instead of 127.0.0.1")
        require(case_id, facts.get("mihomo_preserved") is True,
                "the launched Mihomo config does not preserve every served proxy, group and rule")
        listeners = {
            key: facts.get(f"mihomo_{key}_port")
            for key in ("mixed", "socks", "redir")
            if facts.get(f"mihomo_{key}_port") is not None
        }
        require(case_id, len(set(listeners.values())) == len(listeners),
                f"the Mihomo listeners share a port: {listeners}")

    # Last, because a payload the endpoint never accepted has a clearer reason
    # than the capture that bracketed it, and the first failure is the one worth
    # reading. A request that reached the wrong host is a FAIL from here; a
    # capture that could not account for the request is INCOMPLETE, which is not
    # a pass and does not excuse the case.
    ingress.require(case_id, packets)

    evidence = {
        "inbound": inbound["id"],
        "client": client,
        "transport": transport,
        "tag": facts.get("tag"),
        "server": facts.get("server"),
        "sni": facts.get("sni"),
        "status": facts.get("status"),
        "source_ip": facts.get("source_ip"),
        "outbounds": facts.get("outbounds"),
        "connect_budget_seconds": facts.get("connect_budget_seconds"),
        "transfer_budget_seconds": facts.get("transfer_budget_seconds"),
        "engine_version": engine["engine_version"],
        "engine_version_expected": engine["engine_version_expected"],
        "engine_binary": engine["engine_binary"],
    }
    evidence.update(ingress.evidence(packets))
    if client == "mihomo":
        evidence["mihomo_allow_lan"] = facts.get("mihomo_allow_lan")
        evidence["mihomo_controller"] = facts.get("mihomo_controller")
        evidence["mihomo_mixed_port"] = facts.get("mihomo_mixed_port")
        evidence["mihomo_socks_port"] = facts.get("mihomo_socks_port")
        evidence["mihomo_redir_port"] = facts.get("mihomo_redir_port")
        evidence["mihomo_proxies"] = facts.get("mihomo_proxies")
        evidence["mihomo_rules"] = facts.get("mihomo_rules")
    if node:
        evidence["node"] = node
    if inbound.get("id") == "TROJAN-GRPC" and client == "xray" and not node:
        evidence["trojan_grpc_large_stream"] = _trojan_grpc_stream_facts(
            product, case_id, inbound, client
        )
    return evidence


def _data_plane_case(
    product: AioProduct, inbound: Dict[str, Any], client: str, node: str = "",
    deployed_core: str = "",
) -> Dict[str, Any]:
    """Run one matrix tuple and record its own verdict for the count case.

    A capture that could not account for the request is recorded as INCOMPLETE
    rather than FAIL: the case has not shown the product wrong, it has failed to
    show it right, and the count case reports the two separately because only one
    of them is a defect in the deployment.
    """
    case_id = matrix.case_id(product.matrix, product.case_topology, str(inbound["id"]), client,
                             node=node)
    try:
        evidence = case_data_plane(product, inbound, client, node=node,
                                   deployed_core=deployed_core)
    except CaseIncomplete:
        product.record_data_plane(case_id, "INCOMPLETE")
        raise
    except AssertionError:
        product.record_data_plane(case_id, "FAIL")
        raise
    product.record_data_plane(case_id, "PASS")
    return evidence


def case_matrix(product: AioProduct) -> Dict[str, Any]:
    """AIO-MATRIX: the positive data-plane cases are exactly the matrix tuples.

    The count is an acceptance invariant, not an estimate: the selected Vision
    configuration owes 8 tuples without the optional inbound and 10 with it, and
    every one of them is one inbound through one client. The three ways a count
    can drift are each a failure here — the matrix declaring a number its own
    inbound/client list does not produce, the suite declaring cases the matrix
    does not enumerate, and a declared case that produced no result or did not
    pass.
    """
    product.require_installed()
    data = product.matrix
    expected_ids = [
        matrix.case_id(data, "aio", str(inbound["id"]), client)
        for inbound, client in matrix.tuples(data, product.protocol_pack)
    ]
    declared = product.declared_data_plane
    executed = product.data_plane_results
    declared_count = matrix.positive_count(data, "aio", product.protocol_pack)

    require("AIO-MATRIX", declared_count == len(expected_ids),
            f"the matrix declares {declared_count} positive case(s) for "
            f"protocol pack {matrix.combination('aio', product.protocol_pack)} but enumerates "
            f"{len(expected_ids)} inbound/client tuple(s), so one of the two is unexplained")
    missing = [case_id for case_id in expected_ids if case_id not in declared]
    extra = [case_id for case_id in declared if case_id not in expected_ids]
    require("AIO-MATRIX", not missing and not extra,
            f"the suite declares {len(declared)} data-plane case(s) that are not the matrix's "
            f"{len(expected_ids)}: missing {missing}, unexplained {extra}")
    not_run = [case_id for case_id in expected_ids if case_id not in executed]
    require("AIO-MATRIX", not not_run,
            f"{len(not_run)} matrix case(s) produced no result: {', '.join(not_run)}")
    incomplete = sorted(case_id for case_id, status in executed.items()
                        if status == "INCOMPLETE")
    require("AIO-MATRIX", not incomplete,
            f"{len(incomplete)} matrix case(s) could not account for the request they measured: "
            f"{', '.join(incomplete)}")
    failed = sorted(case_id for case_id, status in executed.items()
                    if status not in ("PASS", "INCOMPLETE"))
    require("AIO-MATRIX", not failed,
            f"{len(failed)} matrix case(s) did not pass: {', '.join(failed)}")
    require("AIO-MATRIX", len(executed) == declared_count,
            f"{len(executed)} data-plane case(s) ran, but the matrix declares {declared_count} for "
            f"protocol pack {matrix.combination('aio', product.protocol_pack)}")

    return {
        "protocol_pack": matrix.combination("aio", product.protocol_pack),
        "inbounds": product.inbound_count,
        # The clients the matrix makes traverse an inbound; sing-box reads the
        # whole `/singbox` document and owes no per-inbound case.
        "clients": len(matrix.clients(data, data_plane_only=True)),
        "expected_positive_cases": declared_count,
        "declared_cases": len(declared),
        "executed_cases": len(executed),
        "passed_cases": sum(1 for status in executed.values() if status == "PASS"),
        "incomplete_cases": len(incomplete),
    }


PKT_INCOMPLETE_CASE_ID = "AIO-PKT-02"
# A port every host leaves closed, so the identity connection is refused rather
# than answered: the live requirement's "no target-reported source-IP identity".
PKT_SILENT_PORT = 9
# A path the repository mount does not carry: `podman exec` starts, python3
# exits, and no capture is ever armed. The live analogue is tcpdump missing.
PKT_MISSING_PROBE = "/repo/tools/podman_e2e/absent_ingress_probe.py"
# A window shorter than the request it brackets, so the capture ends on its own
# instead of being stopped by the harness, and the wait that lets it close.
PKT_SHORT_WINDOW_SECONDS = 1
PKT_SLOW_REQUEST_SECONDS = 3
PKT_INCOMPLETE_TIMEOUT_SECONDS = DATA_PLANE_TIMEOUT_SECONDS + 300


def wait_past_capture_window(seconds: float) -> None:
    """Outlast a deliberately short capture window before the request is issued.

    The window branch is a case only if nothing is armed when the payload moves:
    a probe still capturing would make the run a race the transfer happens to
    lose, and the summary would be a valid one the harness stopped. The wait is
    the degradation, and ``PKT_SHORT_WINDOW_SECONDS`` is the bound it clears.
    """
    time.sleep(seconds)


def _hide_edge_log(host: Any) -> List[Any]:
    """Move the stream router's access log aside on every ingress host.

    The capture is the fallback witness, so a case about a capture that cannot
    account for a request has to measure a host that keeps no edge log. The file
    is renamed rather than truncated: NGINX keeps writing to the descriptor it
    already holds, and the restore returns the same lines under the same name.
    """
    moved = []
    for entry in host.ingress_hosts():
        hidden = f"{ingress.EDGE_LOG}.pkt-02"
        result = host.podman.exec_bash(
            entry.container,
            f"if [ -f {ingress.EDGE_LOG} ]; then mv {ingress.EDGE_LOG} {hidden}; fi",
            check=False, timeout=60,
        )
        if result.returncode != 0:
            _restore_edge_log(host, moved)
            raise AssertionError(
                f"{PKT_INCOMPLETE_CASE_ID}: could not set the fallback state on "
                f"{entry.container}: {(result.stderr or result.stdout or '')[-300:]}"
            )
        moved.append((entry.container, hidden))
    return moved


def _restore_edge_log(host: Any, moved: Any) -> None:
    """Put every renamed log back, whatever happened to the request."""
    for container, hidden in moved or []:
        host.podman.exec_bash(
            container,
            f"if [ -f {hidden} ]; then mv {hidden} {ingress.EDGE_LOG}; fi",
            check=False, timeout=60,
        )


def case_packet_evidence_incomplete(product: AioProduct) -> Dict[str, Any]:
    """PKT-02: evidence that is unavailable makes the case INCOMPLETE, not a pass.

    The live sentence lists four ways a packet capture can fail to account for a
    request, and this case produces each of them against a real transfer rather
    than restating them: a capture tool that is not there, a host that cannot say
    who the client is, a capture that ran out its own window, and a client whose
    identity connection does not travel the path the request takes — the container
    analogue of a NAT or a split tunnel, which is what makes an address the target
    reports differ from the address its capture saw.

    Every one of them has to come back INCOMPLETE. A PASS would mean the evidence
    that is missing was not needed, and a FAIL would mean the product was blamed
    for the runner's own blindness. The aggregate counters are the trap this
    closes: the tool-missing run counts nothing, and the window run may count
    plenty, and neither may be read as an answer. Finally the hosts are searched
    for a capture file or a saved payload, because a summary that only exists in a
    process's memory cannot leave one behind.
    """
    host = product.require_installed()
    inbound = matrix.inbound(product.matrix, "REALITY")

    def request() -> Dict[str, Any]:
        return product.transfer_facts(PKT_INCOMPLETE_CASE_ID, str(inbound["id"]), "xray")

    def slow_request() -> Dict[str, Any]:
        # The capture has to end before the request it was armed for starts, or
        # the window branch is a race with the transfer instead of a case.
        wait_past_capture_window(PKT_SLOW_REQUEST_SECONDS)
        return request()

    # The four degradations are about the packet capture, which is the fallback
    # witness: since the stream router writes its own access log, a host that
    # logs every connection would answer PASS for a capture that saw nothing.
    # The case therefore measures the state the fallback exists for — a host
    # that predates the log — by moving the file aside for the duration and
    # putting it back in the same order NGINX had it.
    hidden = _hide_edge_log(host)
    try:
        degradations = {
            "no_capture_tool": product.bracket_request(
                request, inbound, probe_script=PKT_MISSING_PROBE,
            ),
            "no_identity": product.bracket_request(
                request, inbound, identity_port=PKT_SILENT_PORT,
            ),
            "window_expired": product.bracket_request(
                slow_request, inbound, window=PKT_SHORT_WINDOW_SECONDS,
            ),
            "foreign_source_only": product.bracket_request(
                request, inbound, identity_engine=host.client_name,
            ),
        }
    finally:
        _restore_edge_log(host, hidden)

    verdicts = {}
    reasons = {}
    for name, measurement in degradations.items():
        facts = ingress.evaluate(measurement)
        verdicts[name] = facts["verdict"]
        reasons[name] = facts["reason"]
        require(PKT_INCOMPLETE_CASE_ID, measurement.request is not None,
                f"the {name} run never completed its request, so it measured no traffic at all")
        require(PKT_INCOMPLETE_CASE_ID, facts["verdict"] == ingress.INCOMPLETE,
                f"the {name} run came back {facts['verdict']} instead of INCOMPLETE: "
                f"{facts['reason'] or 'no reason was given'}")
        require(PKT_INCOMPLETE_CASE_ID, bool(facts["reason"]),
                f"the {name} run is INCOMPLETE without naming what was missing")

    # The two degradations whose verdict depends on a count that exists: the one
    # where no counter moved at all, and the one where the only counted address is
    # not the client's. Both are still INCOMPLETE, which is the sentence.
    tool_less = ingress.evaluate(degradations["no_capture_tool"])
    require(PKT_INCOMPLETE_CASE_ID, tool_less["intended_captured"] == 0,
            f"the tool-missing run counted {tool_less['intended_captured']} segment(s), so it was "
            "not the case it claims to be")
    foreign = ingress.evaluate(degradations["foreign_source_only"])
    require(PKT_INCOMPLETE_CASE_ID, not degradations["foreign_source_only"].identity_error,
            "the wrong-vantage run could not identify the client at all, so a differing address "
            f"was never the reason: {degradations['foreign_source_only'].identity_detail}")
    # The address the target reports differently from the one the capture saw is
    # only reproducible where the fallback capture actually sees segments. On a
    # host whose own datapath keeps them away it answers INCOMPLETE for that
    # reason instead, which is still the sentence this case is about — an
    # invented PASS is what it refuses, and the routing failure the address
    # attribution guards is asserted through the edge log by MN-PKT-03.
    if foreign["intended_captured"]:
        require(PKT_INCOMPLETE_CASE_ID, bool(foreign["foreign"]),
                "the foreign-source run captured "
                f"{foreign['intended_captured']} segment(s) and none of them came from an address "
                "other than the client's, so it did not reproduce a differing address")

    persisted = host.podman.exec(
        host.target_name,
        ["bash", "-lc",
         "find /run /tmp /var/tmp -maxdepth 3 "
         "\\( -name '*.pcap' -o -name '*.pcapng' -o -name 'gowave-e2e-ingress*' \\) -print "
         "2>/dev/null"],
        check=False,
        timeout=60,
    )
    strays = persisted.stdout.strip()
    require(PKT_INCOMPLETE_CASE_ID, not strays,
            f"the capture left {strays!r} on {host.target_name}; packet evidence is reported, "
            "never persisted")

    return {
        "degradations": ",".join(sorted(degradations)),
        "verdicts": ",".join(verdicts[name] for name in sorted(verdicts)),
        "tool_less_captured": tool_less["intended_captured"],
        "foreign_sources": foreign["foreign"],
        "persisted_files": strays,
        "no_capture_tool_reason": reasons["no_capture_tool"],
        "no_identity_reason": reasons["no_identity"],
        "window_expired_reason": reasons["window_expired"],
        "foreign_source_reason": reasons["foreign_source_only"],
    }


def case_json_shapes(product: AioProduct) -> Dict[str, Any]:
    """SUB-JSON-SHAPES: the served and the alternate `/v2ray-json` shape both load.

    Only one shape is served per request, so the other is formed from the Panel's
    own outbound — the outbound, not all of them: a config object is one host and
    the Panel tags every host outbound ``proxy``, so merging profiles into a
    single object would collide on the tag instead of testing a shape. The
    wrapper count is the assertion that matters: whatever the Panel serves is a
    complete config and is never wrapped, while the bare outbound object that is
    not a core config needs exactly one listener added.
    """
    product.subscription_payloads("SUB-JSON-SHAPES")
    facts = product.engine_facts("SUB-JSON-SHAPES", "json-shapes")

    served = facts.get("served_shape")
    require("SUB-JSON-SHAPES", served in ("list", "object"),
            f"the Panel served a {served!r} shape, which is neither documented shape")
    require("SUB-JSON-SHAPES", int(facts.get("served_entries") or 0) > 0,
            "the served Xray JSON carries no profile")
    require("SUB-JSON-SHAPES", facts.get("served_wrapped") == 0,
            f"a served {served} profile was wrapped {facts.get('served_wrapped')!r} time(s) before "
            "Xray accepted it; a served profile is a complete config and needs no wrapper")

    alternate = facts.get("alternate_shape")
    require("SUB-JSON-SHAPES", alternate == ("object" if served == "list" else "list"),
            f"the alternate shape is {alternate!r} instead of the one the served {served} shape omits")
    expected_alternate_wrapped = 1 if alternate == "object" else 0
    require("SUB-JSON-SHAPES", facts.get("alternate_wrapped") == expected_alternate_wrapped,
            f"the alternate {alternate} shape needed {facts.get('alternate_wrapped')!r} wrapper(s), "
            f"expected {expected_alternate_wrapped}")
    require("SUB-JSON-SHAPES", facts.get("alternate_outbounds") == 1,
            f"the alternate shape carries {facts.get('alternate_outbounds')!r} Panel outbounds; a "
            "config object is one host, and the Panel tags every host outbound 'proxy', so it "
            "carries exactly one")
    return {
        "served_shape": served,
        "served_entries": facts.get("served_entries"),
        "served_wrapped": facts.get("served_wrapped"),
        "alternate_shape": alternate,
        "alternate_outbounds": facts.get("alternate_outbounds"),
        "alternate_wrapped": facts.get("alternate_wrapped"),
    }


COVER_CASE_ID = "COVER-01"
# Every path the panel vhost is generated with, plus the two a scanner tries
# first, plus the closed scanner set the panel vhost refuses outright. Each one
# is answered by a management process on the panel's own name, so a cover
# listener that answers any of them has published what the deployment really is.
# ``/`` is deliberately absent: the cover site's own front page is served there,
# and the case measures that separately.
COVER_MANAGEMENT_PATHS: Sequence[str] = (
    "/api/",
    "/api/sub/",
    "/api/nodes",
    "/api/auth/login",
    "/xhttp-down/",
    "/ws",
    "/trojan-grpc",
    "/metrics",
    "/server-status",
    "/.env",
    "/.git/config",
    "/.ds_store",
    "/wp-login.php",
    "/wp-admin/",
    "/phpmyadmin/",
    "/actuator/health",
)
# A path no cover site ships, so the answer to it is the site's own 404 page.
COVER_MISSING_PATH = "/e2e-no-such-cover-page"
COVER_UNMAPPED_SNI = topology.PROBE_UNMAPPED_SNI
# Four routes times thirteen fetches, each one a process in the client container;
# the ceiling is a hang guard, not an expectation.
COVER_PROBE_TIMEOUT_SECONDS = 30
COVER_TIMEOUT_SECONDS = 300


def cover_routes() -> List[Dict[str, Any]]:
    """The four ways a prober reaches the cover listener.

    Every route is dialled by name because the stream map keys on the SNI rather
    than on the address, and the two REALITY routes are dialled without REALITY
    authentication: that is what a scan looks like, and it is the path the product
    documents as its fallback for a client the inbound does not recognise. Only
    the two cover names are served by the cover listener directly.
    """
    cover = topology.COVER_DOMAIN
    return [
        {"name": "the cover domain", "sni": cover, "url": f"https://{cover}",
         "verified": True, "expect_san": [cover]},
        # The alias is in the certificate and answers with a redirect to the
        # apex; serving a second copy of the site would split the cover.
        {"name": f"www.{cover}", "sni": f"www.{cover}", "url": f"https://www.{cover}",
         "verified": True, "expect_san": [f"www.{cover}"],
         "redirect_to": f"https://{cover}/"},
        {"name": "the REALITY name without REALITY authentication",
         "sni": REALITY_DOMAIN, "url": f"https://{REALITY_DOMAIN}",
         "verified": True, "expect_san": [REALITY_DOMAIN]},
        # The fallback certificate is the REALITY lineage, which cannot name a
        # hostname the product was never configured with; what this route proves
        # is where the request lands, so the handshake is read without a name pin.
        {"name": "an SNI the stream map does not list",
         "sni": COVER_UNMAPPED_SNI, "url": f"https://{COVER_UNMAPPED_SNI}",
         "verified": False, "expect_san": []},
    ]


def cover_route_facts(product: AioProduct, route: Dict[str, Any]) -> Dict[str, Any]:
    """Everything one route can be asked: the site, its 404 page, and the probes."""
    host = product.require_installed()

    def fetch(path: str, **expectations: Any) -> Dict[str, Any]:
        return host.client_http(
            f"{route['url']}{path}",
            insecure=not route["verified"],
            timeout=COVER_PROBE_TIMEOUT_SECONDS,
            **expectations,
        )

    if route.get("redirect_to"):
        # The alias answers one redirect; asking it for the site documents
        # would test a page it deliberately does not serve.
        return {"site": fetch("/", expect_status=301)}
    return {
        "site": fetch("/", expect_status=200),
        "index": fetch("/index.html", expect_status=200),
        "missing": fetch(COVER_MISSING_PATH, expect_status=404),
        "not_found": fetch("/404.html", expect_status=200),
        "management": {path: fetch(path, expect_status=404) for path in COVER_MANAGEMENT_PATHS},
    }


def _cover_probe(
    case_id: str, route: Dict[str, Any], label: str, report: Dict[str, Any],
) -> Dict[str, Any]:
    """A fetch whose expectation did not hold names the route, the request and the cause."""
    probe = report.get("probe") or {}
    require(
        case_id,
        report.get("returncode") == 0,
        f"{route['name']}: {label} did not answer as the cover site does: "
        f"{probe.get('error') or report.get('stderr') or 'the probe printed no report'}",
    )
    return probe


def require_cover_site_served(
    case_id: str, route: Dict[str, Any], facts: Dict[str, Any],
) -> Dict[str, Any]:
    """The listener hands out the site the product rendered, and 404s the rest.

    Three facts make that one conclusion: the front page is byte for byte the
    site's own ``index.html``, an unknown path is refused with the site's own
    ``404.html``, and those two documents are not the same one — a missing
    ``404.html`` would otherwise let every refusal below be satisfied by the
    front page.
    """
    site = _cover_probe(case_id, route, f"GET {route['url']}/", facts["site"])
    if route.get("redirect_to"):
        headers = site.get("headers") or {}
        require(case_id, site.get("status") in (301, 308),
                f"{route['name']}: answered {site.get('status')!r} instead of redirecting to the apex")
        require(case_id, str(headers.get("location") or "").rstrip("/") ==
                route["redirect_to"].rstrip("/"),
                f"{route['name']}: redirected to {headers.get('location')!r} instead of "
                f"{route['redirect_to']!r}")
        peer = site.get("peer") or {}
        san = sorted(str(name) for name in peer.get("san") or [])
        require(case_id, not [n for n in route["expect_san"] if n not in san],
                f"{route['name']}: the certificate covers {san}, which does not name "
                f"{route['expect_san']}")
        return {"url": route["url"], "sni": route["sni"], "redirect_to":
                route["redirect_to"], "status": site.get("status"),
                "location": headers.get("location"),
                "san": san}
    index = _cover_probe(case_id, route, f"GET {route['url']}/index.html", facts["index"])
    not_found = _cover_probe(case_id, route, f"GET {route['url']}/404.html", facts["not_found"])
    missing = _cover_probe(
        case_id, route, f"GET {route['url']}{COVER_MISSING_PATH}", facts["missing"],
    )
    require(case_id, int(site.get("body_length") or 0) > 0,
            f"{route['name']}: the front page is empty, so the listener serves no site at all")
    require(case_id, site.get("body_sha256") == index.get("body_sha256"),
            f"{route['name']}: GET / served a document that is not the cover site's index.html "
            f"({site.get('body_sha256')} vs {index.get('body_sha256')})")
    require(case_id, not_found.get("body_sha256") != index.get("body_sha256"),
            f"{route['name']}: the cover site's 404.html and its index.html are the same document, "
            "so its refusals could not be told apart from its front page")
    require(case_id, missing.get("body_sha256") == not_found.get("body_sha256"),
            f"{route['name']}: an unknown path was refused with a body that is not the cover site's "
            f"404.html ({missing.get('body_sha256')} vs {not_found.get('body_sha256')}), so the "
            f"refusal is a server default rather than the site: "
            f"{(missing.get('body_snippet') or '')[:200]}")
    if route["expect_san"]:
        peer = site.get("peer") or {}
        san = sorted(str(name) for name in peer.get("san") or [])
        unnamed = [name for name in route["expect_san"] if name not in san]
        require(case_id, not unnamed,
                f"{route['name']}: the cover listener presented a certificate covering {san}, "
                f"which does not name {unnamed}")
        require(case_id, str(peer.get("tls_version", "")).startswith("TLSv1.3"),
                f"{route['name']}: the cover listener negotiated "
                f"{peer.get('tls_version')!r} instead of TLSv1.3")
    return {
        "url": route["url"],
        "sni": route["sni"],
        "verified_certificate": bool(route["expect_san"]),
        "status": site.get("status"),
        "site_sha256": site.get("body_sha256"),
        "site_bytes": site.get("body_length"),
        "not_found_sha256": not_found.get("body_sha256"),
        "tls_version": (site.get("peer") or {}).get("tls_version"),
        "san": sorted(str(name) for name in (site.get("peer") or {}).get("san") or []),
    }


def require_cover_denies_management(
    case_id: str, route: Dict[str, Any], facts: Dict[str, Any], not_found_sha: str,
) -> Dict[str, Any]:
    """Every management path on this route is refused with the site's own 404 page.

    A status alone would pass a bare NGINX error page, which is a fingerprint of
    its own, and a matching body alone would pass any path that served nothing:
    the refusal and the document have to be the cover site's together.
    """
    observed: Dict[str, Any] = {}
    for path, report in facts["management"].items():
        probe = report.get("probe") or {}
        status = probe.get("status")
        observed[path] = {"status": status, "sha256": probe.get("body_sha256")}
        require(case_id, status == 404,
                f"{route['name']}: {path} answered {status!r} instead of being refused, so this "
                f"route published a management interface "
                f"({probe.get('error') or 'the probe reported no failure'})")
        require(case_id, probe.get("body_sha256") == not_found_sha,
                f"{route['name']}: {path} was refused with a body that is not the cover site's own "
                f"404.html ({probe.get('body_sha256')} vs {not_found_sha}), so the answer came from "
                f"another listener: {(probe.get('body_snippet') or '')[:200]}")
    return observed


def management_control_facts(
    product: AioProduct, case_id: str, cover_404_sha: str,
) -> Dict[str, Any]:
    """The management surface works, and only on its own name.

    Without this pair every refusal above would be vacuous: the loopback call is
    the operator's own path, and the anonymous call on the panel's name is the
    same route a prober would try, answered by the Panel instead of the cover.
    """
    host = product.require_installed()
    loopback = product.host_script(panel_probe_script())
    require(case_id, loopback.returncode == 0,
            f"the loopback management probe failed: {(loopback.stderr or loopback.stdout).strip()[-800:]}")
    values = _parse_key_values(loopback.stdout or "")
    require(case_id, values.get("login") == "200",
            f"the Panel login answered {values.get('login')!r}")
    require(case_id, values.get("api") == "200",
            f"an authenticated /api/nodes call answered {values.get('api')!r}")
    require(case_id, int(values.get("token_length") or 0) > 0,
            "the Panel login returned an empty access token")

    anonymous = host.client_http(f"{PUBLIC_PANEL}/api/nodes", timeout=COVER_PROBE_TIMEOUT_SECONDS)
    probe = anonymous.get("probe") or {}
    require(case_id, anonymous.get("returncode") == 0,
            f"https://{PANEL_DOMAIN}/api/nodes could not be asked from the client: "
            f"{probe.get('error') or anonymous.get('stderr')}")
    require(case_id, probe.get("status") in (401, 403),
            f"an anonymous /api/nodes call through the panel name answered "
            f"{probe.get('status')!r} instead of being refused")
    require(case_id, probe.get("body_sha256") != cover_404_sha,
            "the anonymous management read on the panel name returned the cover site's 404 "
            "page, so the panel name is answered by the cover rather than by the Panel")
    return {
        "loopback_login": values.get("login"),
        "loopback_api": values.get("api"),
        "token_length": values.get("token_length"),
        "anonymous_api_status": probe.get("status"),
        "anonymous_api_sha256": probe.get("body_sha256"),
    }


def cover_isolation_contract(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Every route serves one site, and none of them serves a management path.

    The documents are compared across routes as well as within one: one cover
    vhost on one root is what makes them identical, so a route that answers with
    something else is a second surface standing in for the fallback.
    """
    observed: Dict[str, Any] = {}
    site_sha = not_found_sha = ""
    first_route = ""
    for route in cover_routes():
        facts = cover_route_facts(product, route)
        served = require_cover_site_served(case_id, route, facts)
        if route.get("redirect_to"):
            # The alias is one certificate and one redirect, not a second cover
            # root: comparing its documents or management answers would test a
            # site it deliberately does not serve.
            observed[route["name"]] = served
            continue
        if not site_sha:
            site_sha, not_found_sha, first_route = (
                served["site_sha256"], served["not_found_sha256"], route["name"],
            )
        else:
            require(case_id, served["site_sha256"] == site_sha,
                    f"{route['name']}: GET {route['url']}/ served a different document than "
                    f"{first_route} did ({served['site_sha256']} vs {site_sha}), so this route does "
                    "not terminate on the cover site the product rendered")
            require(case_id, served["not_found_sha256"] == not_found_sha,
                    f"{route['name']}: the 404 page differs from the one {first_route} serves "
                    f"({served['not_found_sha256']} vs {not_found_sha}), so the two routes do not "
                    "share the cover site's root")
        observed[route["name"]] = {
            **served,
            "management": require_cover_denies_management(case_id, route, facts, not_found_sha),
        }
    control = management_control_facts(product, case_id, not_found_sha)
    return {
        "routes": observed,
        "management_paths": list(COVER_MANAGEMENT_PATHS),
        "missing_path": COVER_MISSING_PATH,
        "management": control,
    }


def require_http01_answers_without_redirect(product: AioProduct, case_id: str) -> Dict[str, Any]:
    """Port 80 must serve the challenge, never redirect it to HTTPS.

    A redirect here sends the CA to a listener that answers the challenge only
    after a certificate the challenge is trying to obtain, which is the loop the
    ACME webroot exists to avoid. The token is written by the run and removed
    afterwards; its content is the only thing the check needs.
    """
    cover = topology.COVER_DOMAIN
    token = f"e2e-http01-{os.getpid()}"
    path = f"/var/www/gowave-acme/.well-known/acme-challenge/{token}"
    written = product.host_script(
        f"install -d -m 0755 /var/www/gowave-acme/.well-known/acme-challenge && "
        f"printf '%s' {shlex.quote(token)} > {shlex.quote(path)} && chmod 0644 {shlex.quote(path)}",
        timeout=60,
    )
    require(case_id, written.returncode == 0,
            f"the run could not place an HTTP-01 token: {(written.stderr or '')[-300:]}")
    facts = {}
    try:
        for name in (cover, f"www.{cover}"):
            report = product.require_installed().client_http(
                f"http://{name}/.well-known/acme-challenge/{token}",
                timeout=COVER_PROBE_TIMEOUT_SECONDS,
            )
            probe = report.get("probe") or {}
            require(case_id, report.get("returncode") == 0,
                    f"http://{name}/.well-known/acme-challenge/ did not answer: "
                    f"{probe.get('error') or report.get('stderr') or ''}")
            require(case_id, probe.get("status") == 200,
                    f"http://{name}/.well-known/acme-challenge/{token} answered "
                    f"{probe.get('status')!r} instead of serving the token")
            require(case_id, token in str(probe.get("body_snippet") or ""),
                    f"http://{name}/.well-known/acme-challenge/{token} did not return the token")
            facts[name] = {"status": probe.get("status"), "served": True}
    finally:
        product.host_script(f"rm -f {shlex.quote(path)}", timeout=60)
    return facts


def case_cover(product: AioProduct) -> Dict[str, Any]:
    """COVER-01: the cover listener hands out a site, never a management interface.

    A REALITY deployment is found by scanning its address: the probe asks for a
    name, gets a certificate and then asks it for ``/api/``. The product answers
    that scan with a cover site and, for everything the site does not have,
    with the site's own 404 page — the panel, the subscription API and the
    transport paths only exist behind the panel's own name.

    The case reads every one of those paths on the cover domain, on its ``www``, on
    the REALITY name without REALITY authentication, and on a name the stream map
    does not list, from the Control Machine; and it proves the paths are real
    management routes by calling them on the host and on the panel's name, where
    they do answer. The alias is read as a redirect, and an HTTP-01 token is
    served by both cover names over port 80 without a redirect.
    """
    facts = cover_isolation_contract(product, COVER_CASE_ID)
    facts["http01"] = require_http01_answers_without_redirect(product, COVER_CASE_ID)
    return facts


VISION_ROUTE_CASE_ID = "NGX-04"
VISION_BACKEND_PORT = 8444
VISION_FALLBACK_PORT = 9444
# Where the install sends the delegated name, and the listener its fallback vhost
# is generated with. Both are read out of the running configuration: the map the
# stream module loaded decides where a ClientHello goes, and the `listen` line
# decides whether the fallback accepts anything but a PROXY-aware sender.
VISION_MAP_TARGET = f"127.0.0.1:{VISION_BACKEND_PORT}"
VISION_FALLBACK_LISTEN = f"127.0.0.1:{VISION_FALLBACK_PORT} proxy_protocol"
# One `nginx -T` dump and one socket table; the ceiling guards a stalled NGINX.
VISION_CONTOUR_TIMEOUT_SECONDS = 60
# One page, one management read and two loopback attempts, each one a separate
# process in another container: the ceiling is a hang guard, not an expectation.
VISION_PROBE_TIMEOUT_SECONDS = 30
VISION_ROUTE_TIMEOUT_SECONDS = 300

VISION_CONTOUR_SCRIPT = r"""python3 - VISION_DOMAIN_PLACEHOLDER <<'PY'
import json, subprocess, sys

domain = sys.argv[1]


def run(argv):
    done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    return (done.stdout or "") + (done.stderr or ""), done.returncode


dump, dump_status = run(["nginx", "-T"])

# The server-name map is the routing rule itself. Reading it out of the dump
# rather than out of the file that generated it is what makes the answer about
# the configuration in force, reloaded or not.
routes = {}
maps = 0
inside = False
for line in dump.splitlines():
    stripped = line.strip()
    if not inside:
        if stripped.startswith("map ") and "$ssl_preread_server_name" in stripped:
            inside = True
            maps += 1
        continue
    if stripped == "}":
        inside = False
        continue
    parts = stripped.split()
    if len(parts) == 2 and not stripped.startswith("#"):
        # The terminating semicolon is the directive's punctuation, not part of
        # the backend it names; keeping it would make every target a string no
        # contract could compare an address against.
        routes[parts[0]] = parts[1].rstrip(";")

# The fallback vhost is the server block that owns the PROXY-protocol listener,
# and its root is the document tree that listener hands out. The dump prints the
# directive as the file writes it, `listen` keyword included.
lines = dump.splitlines()
fallback_listen = 0
fallback_root = ""
listen_line = "listen FALLBACK_LISTEN_PLACEHOLDER;"
for index, line in enumerate(lines):
    if line.strip() != listen_line:
        continue
    fallback_listen += 1
    for following in lines[index + 1:]:
        if following.strip() == "}":
            break
        if following.strip().startswith("root "):
            fallback_root = following.strip().split(None, 1)[1].rstrip(";")
            break

# The socket table says whether the two ports exist and what they are bound to:
# a loopback-only endpoint is a target, a wildcard one is a public surface.
sockets, _ = run(["ss", "-Hltn"])
bound = {"8444": [], "9444": []}
for line in sockets.splitlines():
    fields = line.split()
    if len(fields) >= 4 and fields[3].rsplit(":", 1)[-1] in bound:
        bound[fields[3].rsplit(":", 1)[-1]].append(fields[3])

print(json.dumps({
    "dump_returncode": dump_status,
    "dump_bytes": len(dump),
    "stream_maps": maps,
    "routes": routes,
    "fallback_listen": fallback_listen,
    "fallback_root": fallback_root,
    "bound": bound,
}, sort_keys=True))
PY
"""

# A raw HTTP request, sent with and without the PROXY v1 line the Vision inbound
# writes. The bare form is the control: the vhost is generated with
# `proxy_protocol`, so a request that carries no header must not be served.
VISION_FALLBACK_PROBE = r"""python3 - VISION_DOMAIN_PLACEHOLDER VISION_PROXIED_PLACEHOLDER <<'PY'
import hashlib, json, socket, sys

domain, proxied = sys.argv[1], sys.argv[2] == "1"
prefix = "PROXY TCP4 198.51.100.7 127.0.0.1 45678 VISION_PORT_PLACEHOLDER\r\n" if proxied else ""
request = (prefix + f"GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n").encode()
raw = b""
error = ""
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(10)
try:
    sock.connect(("127.0.0.1", VISION_PORT_PLACEHOLDER))
    sock.sendall(request)
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        raw += chunk
except Exception as caught:  # noqa: BLE001 - the probe reports, the case decides
    error = type(caught).__name__ + ": " + str(caught)
finally:
    sock.close()

head, _, body = raw.partition(b"\r\n\r\n")
lines = head.split(b"\r\n")
print(json.dumps({
    "status": lines[0].decode("latin-1") if lines and lines[0] else "",
    "bytes": len(body),
    "sha256": hashlib.sha256(body).hexdigest() if body else "",
    "error": error,
}, sort_keys=True))
PY
"""


def vision_contour_script(domain: str) -> str:
    return (
        VISION_CONTOUR_SCRIPT
        .replace("VISION_DOMAIN_PLACEHOLDER", shlex.quote(domain))
        .replace("FALLBACK_LISTEN_PLACEHOLDER", VISION_FALLBACK_LISTEN)
    )


def vision_fallback_script(domain: str, proxied: bool) -> str:
    return (
        VISION_FALLBACK_PROBE
        .replace("VISION_DOMAIN_PLACEHOLDER", shlex.quote(domain))
        .replace("VISION_PROXIED_PLACEHOLDER", "1" if proxied else "0")
        .replace("VISION_PORT_PLACEHOLDER", str(VISION_FALLBACK_PORT))
    )


def _vision_fetch(
    case_id: str, label: str, client_http: Any, name: str, path: str, status: int,
) -> Dict[str, Any]:
    """One fetch from the independent client, or a failure naming what it asked."""
    report = client_http(
        f"https://{name}{path}", expect_status=status, timeout=VISION_PROBE_TIMEOUT_SECONDS,
    )
    probe = report.get("probe") or {}
    require(
        case_id,
        report.get("returncode") == 0,
        f"{label}: GET https://{name}{path} did not answer as the Vision contour should: "
        f"{probe.get('error') or report.get('stderr') or 'the probe printed no report'}",
    )
    return probe


def vision_route_contract(
    case_id: str, label: str, domain: str, enabled: bool, run: Any, client_http: Any,
) -> Dict[str, Any]:
    """What one host owes the delegated name, in the configuration it is running.

    Three layers make the Vision contour one route rather than a second public
    surface. The stream map gives the name its own backend; that backend and the
    fallback it falls back to are loopback-only sockets, so neither port is
    reachable from a client network; and the fallback is a vhost generated with
    `proxy_protocol`, so only a sender that writes the PROXY v1 line — the
    inbound — is served, while a bare HTTP request is not.

    The traffic legs are what tell the contour from a plausible dump. A client
    that trusts only the run's CA fetches the delegated name over 443: the
    certificate it receives has to name the domain, because the stream sends that
    name to the inbound, which terminates TLS with its own lineage — the cover
    and the REALITY listeners hold the other lineups. The same page is then asked
    for directly on the fallback port twice: with the PROXY v1 line it must be
    the document the routed leg served, and without it must not be served at all.

    A host installed without a delegated name owes the opposite, and it is read
    the same way: no route for the name, no listener on either port, no
    PROXY-protocol vhost in the dump.
    """
    contour = probe_json(
        case_id, f"{label}'s Vision contour", run(vision_contour_script(domain)),
    )
    require(
        case_id,
        contour.get("dump_returncode") == 0 and int(contour.get("dump_bytes") or 0) > 0,
        f"{label}: `nginx -T` produced no configuration dump",
    )
    require(
        case_id,
        contour.get("stream_maps") == 1,
        f"{label}'s running configuration carries {contour.get('stream_maps')!r} ssl_preread "
        "server-name maps, not one, so the route below could be read from a map that is not "
        "the one deciding the traffic",
    )
    routes = dict(contour.get("routes") or {})
    bound = contour.get("bound") or {}
    evidence = {
        "combination": "enabled" if enabled else "disabled",
        "vision_domain": domain,
        "routes": routes,
        "bound": bound,
        "fallback_listen": contour.get("fallback_listen"),
        "fallback_root": contour.get("fallback_root"),
    }

    if not enabled:
        require(
            case_id,
            domain not in routes,
            f"{label} is installed without a Vision domain and still routes {domain} to "
            f"{routes.get(domain)!r}",
        )
        for port in (VISION_BACKEND_PORT, VISION_FALLBACK_PORT):
            listeners = bound.get(str(port)) or []
            require(
                case_id,
                not listeners,
                f"{label} is installed without a Vision domain and still listens on {port}: "
                f"{listeners}",
            )
        require(
            case_id,
            contour.get("fallback_listen") == 0,
            f"{label} is installed without a Vision domain and its running configuration still "
            f"carries {contour.get('fallback_listen')!r} {VISION_FALLBACK_LISTEN}; listeners",
        )
        return evidence

    require(
        case_id,
        routes.get(domain) == VISION_MAP_TARGET,
        f"{label} routes {domain} to {routes.get(domain)!r} instead of {VISION_MAP_TARGET}, so "
        "the delegated name does not reach the Vision inbound (map: "
        f"{sorted(routes.items())})",
    )
    for port, wanted in (
        (VISION_BACKEND_PORT, VISION_MAP_TARGET),
        (VISION_FALLBACK_PORT, f"127.0.0.1:{VISION_FALLBACK_PORT}"),
    ):
        listeners = bound.get(str(port)) or []
        require(
            case_id,
            listeners == [wanted],
            f"{label}'s Vision contour listens on {listeners or 'nothing'} for port {port} "
            f"instead of exactly {wanted}, so that port is not the loopback endpoint the "
            "contour names",
        )
    require(
        case_id,
        contour.get("fallback_listen") == 1,
        f"{label}'s running configuration carries {contour.get('fallback_listen')!r} listeners "
        f"on {VISION_FALLBACK_LISTEN}, not one, so the fallback is not the PROXY-protocol vhost "
        "the inbound hands over to",
    )
    require(
        case_id,
        contour.get("fallback_root"),
        f"{label}'s {VISION_FALLBACK_PORT} vhost serves no document root, so it has no site to "
        "hand out",
    )

    route = _vision_fetch(case_id, label, client_http, domain, "/", 200)
    sans = list((route.get("peer") or {}).get("san") or [])
    require(
        case_id,
        domain in sans,
        f"https://{domain}/ was served a certificate that does not name {domain}: {sans}. The "
        "stream sends that name to the Vision inbound, which terminates TLS with its own "
        "lineage; any other certificate means the request never reached it",
    )
    routed_sha = route.get("body_sha256") or ""
    require(
        case_id,
        int(route.get("body_length") or 0) > 0,
        f"https://{domain}/ answered {route.get('status')!r} with an empty body, so the routed "
        "leg served no site",
    )

    proxied = probe_json(
        case_id, f"the {VISION_FALLBACK_PORT} vhost with a PROXY header",
        run(vision_fallback_script(domain, True)),
    )
    bare = probe_json(
        case_id, f"the {VISION_FALLBACK_PORT} vhost without one",
        run(vision_fallback_script(domain, False)),
    )
    proxied_status = str(proxied.get("status") or "")
    bare_status = str(bare.get("status") or "")
    require(
        case_id,
        proxied_status.startswith("HTTP/1.1 200"),
        f"{label}'s {VISION_FALLBACK_PORT} vhost refused a request carrying a PROXY v1 header "
        f"with {proxied_status!r}: {proxied.get('error') or 'no error reported'}",
    )
    require(
        case_id,
        proxied.get("sha256") == routed_sha,
        f"the fallback leg served {proxied.get('sha256')} and the routed leg {routed_sha}, so "
        "the delegated name and the fallback do not hand out one document",
    )
    require(
        case_id,
        not bare_status.startswith("HTTP/1.1 200"),
        f"{label}'s {VISION_FALLBACK_PORT} vhost answered {bare_status!r} to a request that "
        "carried no PROXY header, so the listener accepts a plain HTTP client and the PROXY "
        "protocol the contour documents is not enforced",
    )
    require(
        case_id,
        bare.get("sha256") != routed_sha,
        f"the bare request received the routed leg's document ({bare.get('sha256')}), so the "
        "fallback served a plain HTTP client as if the inbound had spoken for it",
    )

    cover = topology.COVER_DOMAIN
    cover = _vision_fetch(case_id, label, client_http, cover, "/", 200)
    require(
        case_id,
        cover.get("body_sha256") == routed_sha,
        f"https://{cover}/ serves {cover.get('body_sha256')} while the Vision route serves "
        f"{routed_sha}, so the fallback does not hand out the cover site the cover renders",
    )

    management = _vision_fetch(case_id, label, client_http, domain, "/api/nodes", 404)
    evidence["route_status"] = route.get("status")
    evidence["route_san"] = sans
    evidence["route_sha256"] = routed_sha
    evidence["proxied_status"] = proxied_status
    evidence["proxied_sha256"] = proxied.get("sha256")
    evidence["bare_status"] = bare_status
    evidence["bare_sha256"] = bare.get("sha256")
    evidence["cover_sha256"] = cover.get("body_sha256")
    evidence["management_status"] = management.get("status")
    return evidence


def case_vision_route(product: AioProduct) -> Dict[str, Any]:
    """NGX-04: the delegated name reaches its inbound, and its fallback is PROXY-only.

    The Vision route is the optional third contour of the deployment: the stream
    hands the delegated name to a fifth inbound on ``127.0.0.1:8444``, and a
    client the inbound does not authenticate is handed to a cleartext vhost on
    ``127.0.0.1:9444`` that accepts only the PROXY v1 line Xray writes.

    The case asks the shipped host both halves of that — the contour, when the
    install was given the domain, and its absence when it was not — because a run
    without the domain is a configured deployment too, and a listener left behind
    on either port would be a public surface nothing declares.
    """
    host = product.require_installed()
    evidence = vision_route_contract(
        VISION_ROUTE_CASE_ID, "the Panel", topology.VISION_DOMAIN, bool(product.vision),
        product.host_script, host.client_http,
    )
    # The route's other half is the count it belongs to: a contour that reached
    # the stream without the Panel declaring the inbound it fronts, or a Panel
    # declaring one the host does not run, is two records disagreeing about the
    # same endpoint. The matrix's own case count is read here for the same reason.
    evidence.update(vision_policy.endpoint_contract(
        VISION_ROUTE_CASE_ID,
        vision_policy.cluster_document(
            VISION_ROUTE_CASE_ID,
            panel_probe(product, VISION_ROUTE_CASE_ID, "cluster"),
        ),
        (("panel", None, product.inbound_count),),
        # Only a data-plane client owes a runtime case per endpoint: sing-box
        # reads the whole `/singbox` document instead of traversing an inbound.
        len(matrix.clients(product.matrix, data_plane_only=True)),
        matrix.positive_count(product.matrix, matrix.AIO, product.protocol_pack),
    ))
    return evidence


CHANNEL_NOOP_CASE_ID = "AIO-CHANNEL-NOOP"
CHANNEL_DEV_CASE_ID = "AIO-CHANNEL-DEV"
CHANNEL_ROLLBACK_CASE_ID = "AIO-CHANNEL-ROLLBACK"
CHANNEL_INTERRUPT_CASE_ID = "AIO-INTERRUPT"

# One switch captures a snapshot, rewrites the channel, restarts the panel and
# polls its health for thirty seconds before it commits or restores the whole
# tree, so the ceiling covers the failure path and not the happy one.
CHANNEL_TIMEOUT_SECONDS = 1200
CHANNEL_RECOVERY_ROOT = "/var/lib/gowave-auto-nginx/recovery"
CHANNEL_ONCE_FAIL_UNIT = "/etc/systemd/system/gowave.service.d/99-e2e-once-fail.conf"
CHANNEL_ONCE_FAIL_EXEC = "/usr/local/sbin/gowave-e2e-once-fail"
CHANNEL_ONCE_FAIL_MARKER = "/root/gowave-e2e-once.marker"
# systemd gives a unit's ExecStartPre /dev/null on standard input, so the damage
# is done by a file the hook executes rather than by a program streamed into
# `python3 -` from the hook's own body.
CHANNEL_SABOTAGE_EXEC = "/usr/local/sbin/gowave-e2e-sabotage.py"
# The interruption case holds the restarted Panel at a one-shot ExecStartPre hook,
# so the kill lands inside the product's APPLYING state instead of racing the few
# hundred milliseconds between the environment rewrite and the commit.
CHANNEL_HOLD_UNIT = "/etc/systemd/system/gowave.service.d/99-e2e-hold.conf"
CHANNEL_HOLD_EXEC = "/usr/local/sbin/gowave-e2e-hold"
CHANNEL_HOLD_MARKER = "/root/gowave-e2e-hold.started"
CHANNEL_INTERRUPT_PID = "/tmp/gowave-e2e-interrupt.pid"


def channel_state_paths(base: str = "") -> Dict[str, str]:
    """The files a channel switch snapshots, read from the live tree or a snapshot.

    A snapshot is laid out as ``<root>/.env``, ``<root>/gowave.db``, ... while the
    live product keeps them under ``/opt/gowave`` and the state directory, so the
    same probe can compare both without knowing which one it was handed.
    """
    if base:
        return {
            "env": f"{base}/.env",
            "db": f"{base}/gowave.db",
            "binary": f"{base}/gowave-server",
            "frontend": f"{base}/frontend",
            "state": f"{base}/state.json",
            "nginx": f"{base}/etc/nginx",
            "letsencrypt": f"{base}/etc/letsencrypt",
            "journal": "",
            "recovery_root": "",
        }
    return {
        "env": "/opt/gowave/.env",
        "db": "/opt/gowave/gowave.db",
        "binary": "/opt/gowave/gowave-server",
        "frontend": "/opt/gowave/frontend",
        "state": "/var/lib/gowave-auto-nginx/state.json",
        "nginx": "/etc/nginx",
        "letsencrypt": "/etc/letsencrypt",
        "journal": f"{CHANNEL_RECOVERY_ROOT}/journal.json",
        "recovery_root": CHANNEL_RECOVERY_ROOT,
    }


CHANNEL_STATE_PROBE = r"""
import hashlib, json, os, sqlite3, subprocess, sys, urllib.request

paths = json.loads(sys.argv[1])


def digest_file(path):
    if not path or not os.path.isfile(path):
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def digest_tree(root):
    if not root or not os.path.isdir(root):
        return None
    digest = hashlib.sha256()
    for base, directories, files in os.walk(root):
        directories.sort()
        for name in sorted(files):
            path = os.path.join(base, name)
            relative = os.path.relpath(path, root)
            digest.update(b"f\0" + relative.encode() + b"\0")
            if os.path.islink(path):
                digest.update(b"L" + os.readlink(path).encode())
            else:
                digest.update((digest_file(path) or "").encode())
        for name in directories:
            relative = os.path.relpath(os.path.join(base, name), root)
            digest.update(b"d\0" + relative.encode() + b"\0")
    return digest.hexdigest()


def database(path):
    if not path or not os.path.isfile(path):
        return {}
    record = {"bytes": digest_file(path)}
    try:
        connection = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
        try:
            record["integrity"] = connection.execute("PRAGMA integrity_check").fetchone()[0]
            names = [
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                )
            ]
            record["tables"] = names
            record["rows"] = {}
            for name in names:
                quoted = '"' + name.replace('"', '""') + '"'
                try:
                    record["rows"][name] = connection.execute(
                        "SELECT COUNT(*) FROM " + quoted
                    ).fetchone()[0]
                except sqlite3.Error as error:
                    record["rows"][name] = "error: " + str(error)
            dump = "\n".join(connection.iterdump())
        finally:
            connection.close()
    except sqlite3.Error as error:
        record["integrity"] = "error: " + str(error)
        return record
    record["logical"] = hashlib.sha256(dump.encode()).hexdigest()
    return record


def environment(path):
    values = {}
    if not path or not os.path.isfile(path):
        return values
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.rstrip("\n").split("=", 1)
                values[key] = value
    return {
        key: values.get(key)
        for key in ("GOWAVE_CHANNEL", "APP_HOST", "APP_PORT", "E2E_CHANNEL_SABOTAGE")
    }


def first_chain(root):
    live = os.path.join(root or "", "live")
    if not root or not os.path.isdir(live):
        return ""
    for name in sorted(os.listdir(live)):
        candidate = os.path.join(live, name, "fullchain.pem")
        if os.path.exists(candidate):
            return candidate
    return ""


journal = {}
if paths.get("journal") and os.path.isfile(paths["journal"]):
    try:
        with open(paths["journal"], encoding="utf-8") as handle:
            journal = json.load(handle)
    except ValueError:
        journal = {"invalid": True}

snapshots = []
root = paths.get("recovery_root") or ""
if root and os.path.isdir(root):
    snapshots = sorted(name for name in os.listdir(root) if name.startswith("update-"))

unit = {}
show = subprocess.run(
    ["systemctl", "show", "gowave.service", "-p", "ActiveState", "-p", "SubState",
     "-p", "MainPID", "-p", "ActiveEnterTimestamp"],
    capture_output=True, text=True,
)
for line in show.stdout.splitlines():
    key, _, value = line.partition("=")
    unit[key] = value

health = None
try:
    with urllib.request.urlopen(
        "http://127.0.0.1:3000/api/system/health", timeout=5
    ) as response:
        health = response.status
except Exception as error:  # noqa: BLE001 - the probe reports, the case decides
    health = type(error).__name__ + ": " + str(error)

print(json.dumps({
    "environment": environment(paths.get("env")),
    "env_digest": digest_file(paths.get("env")),
    "binary": digest_file(paths.get("binary")),
    "database": database(paths.get("db")),
    "frontend": digest_tree(paths.get("frontend")),
    # The Panel resolves ./frontend/dist before ./dist, so the document the tree
    # above holds sits one level below it.
    "frontend_index": digest_file(
        os.path.join(paths.get("frontend") or "", "dist", "index.html")
    ),
    "state": digest_file(paths.get("state")),
    "nginx": digest_tree(paths.get("nginx")),
    "nginx_conf": digest_file(os.path.join(paths.get("nginx") or "", "nginx.conf")),
    "letsencrypt": digest_tree(paths.get("letsencrypt")),
    "lineage_chain": digest_file(first_chain(paths.get("letsencrypt"))),
    "journal": journal,
    "snapshots": snapshots,
    "unit": unit,
    "health": health,
}, sort_keys=True))
"""


def channel_state(product: AioProduct, case_id: str, base: str = "") -> Dict[str, Any]:
    """Read the files a switch snapshots and restores, plus the unit and API that use them."""
    payload = shlex.quote(json.dumps(channel_state_paths(base), sort_keys=True))
    script = f"python3 - {payload} <<'PY'\n{CHANNEL_STATE_PROBE}\nPY"
    return probe_json(case_id, "the channel state probe", product.host_script(script))


def channel_command(action: str) -> str:
    return f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh channel {action}"


def channel_health(product: AioProduct) -> str:
    """The Panel's own health route, as the switch's post-restart probe reads it."""
    result = product.host_script(
        "curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "
        "http://127.0.0.1:3000/api/system/health || true"
    )
    return (result.stdout or "").strip()


def wait_for_channel_health(product: AioProduct, case_id: str, timeout: int = 180) -> str:
    observed = {"health": ""}

    def answers() -> bool:
        observed["health"] = channel_health(product)
        return observed["health"] == "200"

    wait_until(answers, timeout, f"{case_id} Panel health", interval_seconds=2)
    return observed["health"]


def channel_client_surface(product: AioProduct, case_id: str, step: str) -> Dict[str, Any]:
    """Read what the Panel serves its client, before a switch and after it.

    What a switch or a rollback did to the database is read through this surface
    rather than from the file: the Panel keeps writing to SQLite while it runs, so
    a byte or dump comparison would be measuring its write log. The client list and
    the bytes each representation serves are what a client can actually observe.
    """
    return panel_probe(
        product, case_id, "channel", f"--step {step} --payload-dir {topology.PAYLOAD_MOUNT}",
    ).get("channel") or {}


def require_panel_login(product: AioProduct, case_id: str, label: str) -> None:
    result = product.host_script(panel_probe_script())
    values = _parse_key_values(result.stdout or "")
    require(
        case_id, values.get("login") == "200",
        f"the Panel refused administrative login {label}: {values!r}",
    )


def require_channel_snapshot(
    case_id: str, before: Dict[str, Any], snapshot: Dict[str, Any], snapshot_path: str,
) -> None:
    """The snapshot must hold the pre-switch state, not what the switch wrote over it.

    The database is compared by its integrity and by having a logical dump at
    all, never by its bytes against the live file: the product takes the snapshot
    through the SQLite online backup API, which writes the same content in a
    different page layout. That the content really is the pre-switch content is
    established by the caller, which reads the client surface the Panel serves
    before the switch and again after the rollback restored this very file.
    """
    require(
        case_id, snapshot.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
        f"the snapshot in {snapshot_path} records channel "
        f"{snapshot.get('environment', {}).get('GOWAVE_CHANNEL')!r} instead of the stable channel "
        "the host was on before the switch",
    )
    require(
        case_id, snapshot.get("database", {}).get("integrity") == "ok",
        f"the snapshot database in {snapshot_path} does not pass integrity_check: "
        f"{snapshot.get('database', {}).get('integrity')!r}",
    )
    require(
        case_id, bool(snapshot.get("database", {}).get("logical")),
        f"the snapshot database in {snapshot_path} has no readable schema, so it is not a "
        "database the Panel can be started on",
    )
    for field, label in (
        ("env_digest", "the environment file"),
        ("binary", "the Panel binary"),
        ("frontend", "the frontend tree"),
        ("frontend_index", "the frontend document"),
        ("state", "state.json"),
        ("nginx", "the NGINX tree"),
        ("nginx_conf", "the NGINX configuration"),
        ("letsencrypt", "the ACME tree"),
        ("lineage_chain", "the ACME lineage chain"),
    ):
        require(
            case_id, snapshot.get(field) == before.get(field) and before.get(field),
            f"the snapshot in {snapshot_path} does not preserve {label}: "
            f"{snapshot.get(field)!r} vs {before.get(field)!r}",
        )


def require_channel_traffic(
    product: AioProduct, case_id: str, host: topology.AioTopology,
) -> Dict[str, Any]:
    """Both engines must still carry a payload through every served outbound afterwards.

    The restart the switch performs makes the node apply its users again, so the
    readiness wait runs first: a transport that is still warming up must not be
    read as a switch that broke the data plane.
    """
    tunnel = product.wait_tunnel_ready(case_id)
    facts = product.traffic_facts(case_id, "traffic")
    facts["tunnel_network"] = tunnel.get("network")
    expected = product.inbound_count * len(TRAFFIC_ENGINES)
    require(
        case_id, int(facts.get("transfer_count") or 0) == expected,
        f"{facts.get('transfer_count')!r} transports carried a payload after the switch, "
        f"expected {expected}",
    )
    require(
        case_id, int(facts.get("missing_request_ids") or 0) == 0,
        f"the endpoint never saw {facts.get('missing_request_ids')!r} requests after the switch",
    )
    unverified = [
        item["tag"] for item in facts.get("transfers") or []
        if not (item.get("request_id_match") and item.get("body_match"))
    ]
    require(
        case_id, not unverified,
        f"the endpoint did not echo the payload after the switch for: {', '.join(unverified)}",
    )
    require(
        case_id, facts.get("source_ips") == [host.plan.data_target_ip],
        f"the recovered payload left from {facts.get('source_ips')!r} instead of the installed "
        f"host {host.plan.data_target_ip}",
    )
    return facts


def case_channel_noop(product: AioProduct) -> Dict[str, Any]:
    """AIO-CHANNEL-NOOP: asking for the channel already configured is not a switch.

    The command returns before it snapshots or restarts anything, so the proof is
    an unchanged host: no new snapshot directory, the same journal, the same
    environment, and the same running Panel process. A no-op that restarted the
    service would still be a mutation the operator did not ask for.
    """
    product.require_installed()
    before = channel_state(product, CHANNEL_NOOP_CASE_ID)
    require(
        CHANNEL_NOOP_CASE_ID,
        before.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
        f"the host is on channel {before.get('environment', {}).get('GOWAVE_CHANNEL')!r}, so "
        "the same-channel no-op has nothing to compare",
    )
    require(
        CHANNEL_NOOP_CASE_ID, before.get("unit", {}).get("ActiveState") == "active",
        f"gowave.service is {before.get('unit', {}).get('ActiveState')!r} before the no-op",
    )

    repeat = product.host_script(channel_command("stable"), timeout=300)
    require(
        CHANNEL_NOOP_CASE_ID, repeat.returncode == 0,
        f"`gowave-auto.sh channel stable` on the stable channel exited "
        f"{repeat.returncode}: {(repeat.stderr or repeat.stdout or '').strip()[-600:]}",
    )
    require(
        CHANNEL_NOOP_CASE_ID, "already on channel 'stable'" in (repeat.stdout or ""),
        "the same-channel invocation did not report that the host was already on the channel: "
        f"{(repeat.stdout or repeat.stderr or '').strip()[-600:]}",
    )

    after = channel_state(product, CHANNEL_NOOP_CASE_ID)
    require(
        CHANNEL_NOOP_CASE_ID, after.get("snapshots") == before.get("snapshots"),
        f"the same-channel invocation took a snapshot: {after.get('snapshots')!r} vs "
        f"{before.get('snapshots')!r}",
    )
    require(
        CHANNEL_NOOP_CASE_ID, after.get("journal") == before.get("journal"),
        "the same-channel invocation rewrote the recovery journal",
    )
    require(
        CHANNEL_NOOP_CASE_ID, after.get("env_digest") == before.get("env_digest"),
        "the same-channel invocation rewrote /opt/gowave/.env",
    )
    for field in ("MainPID", "ActiveEnterTimestamp"):
        require(
            CHANNEL_NOOP_CASE_ID,
            after.get("unit", {}).get(field) == before.get("unit", {}).get(field),
            f"the same-channel invocation changed gowave.service {field}: "
            f"{after.get('unit', {}).get(field)!r} vs {before.get('unit', {}).get(field)!r}",
        )
    return {
        "channel": before.get("environment", {}).get("GOWAVE_CHANNEL"),
        "snapshots_before": len(before.get("snapshots") or []),
        "snapshots_after": len(after.get("snapshots") or []),
        "journal_state": (before.get("journal") or {}).get("state"),
        "main_pid": before.get("unit", {}).get("MainPID"),
        "message": (repeat.stdout or "").strip()[-200:],
    }


CHANNEL_ROLLBACK_BODY = r"""
rm -f /root/gowave-e2e-once.marker /tmp/gowave-e2e-sabotage.json \
      /tmp/gowave-e2e-hook.err /tmp/gowave-e2e-sabotage.err
install -d -m 0755 /usr/local/sbin
cat > /usr/local/sbin/gowave-e2e-sabotage.py <<'PY'
import hashlib, json, os

root = "/var/lib/gowave-auto-nginx/recovery"
snapshots = sorted(
    os.path.join(root, name) for name in os.listdir(root) if name.startswith("update-")
)
if not snapshots:
    raise SystemExit("the channel switch restarted without taking a snapshot")
snapshot = snapshots[-1]


def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def replace(path, data, mode=0o644):
    # A file the running Panel owns may refuse an in-place rewrite even to root,
    # while the directory it sits in still allows a rename, so the staging route
    # is the second attempt rather than a separate branch of the case.
    try:
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, mode)
    except OSError:
        staging = path + ".e2e-sabotage"
        with open(staging, "wb") as handle:
            handle.write(data)
        os.chmod(staging, mode)
        os.replace(staging, path)


# Every lineage on the host is damaged, because the probe that reports this
# digest takes the first fullchain.pem it finds under live/ and the rollback
# restores the whole tree; picking one name here would leave the case's
# reading of "was the chain restored" hinging on the sort order.
chains = []
live = "/etc/letsencrypt/live"
if os.path.isdir(live):
    for name in sorted(os.listdir(live)):
        candidate = os.path.join(live, name, "fullchain.pem")
        if os.path.isfile(candidate):
            chains.append(candidate)
lineage = chains[0] if chains else ""

replace("/opt/gowave/gowave-server", b"#!/bin/sh\nexit 1\n", 0o755)
replace("/opt/gowave/gowave.db", b"this is not a sqlite database\n")
if os.path.isfile("/opt/gowave/frontend/dist/index.html"):
    replace("/opt/gowave/frontend/dist/index.html", b"<html>e2e sabotage</html>\n")
with open("/opt/gowave/.env", "rb") as handle:
    environment = handle.read()
replace("/opt/gowave/.env", environment + b"E2E_CHANNEL_SABOTAGE=1\n", 0o640)
replace("/var/lib/gowave-auto-nginx/state.json", b"{}\n")
replace("/etc/nginx/nginx.conf", b"# e2e sabotage\n")
for chain_path in chains:
    with open(chain_path, "rb") as handle:
        chain = handle.read()
    replace(chain_path, chain + b"\n# e2e sabotage\n")

targets = {
    "binary": "/opt/gowave/gowave-server",
    "database": "/opt/gowave/gowave.db",
    "frontend_index": "/opt/gowave/frontend/dist/index.html",
    "environment": "/opt/gowave/.env",
    "state": "/var/lib/gowave-auto-nginx/state.json",
    "nginx_conf": "/etc/nginx/nginx.conf",
    "lineage_chain": lineage,
}
record = {
    "snapshot": snapshot,
    "targets": {
        name: digest(path) for name, path in targets.items() if path and os.path.isfile(path)
    },
}
with open("/tmp/gowave-e2e-sabotage.json", "w", encoding="utf-8") as handle:
    json.dump(record, handle, sort_keys=True)
PY
chmod 0755 /usr/local/sbin/gowave-e2e-sabotage.py
cat > /usr/local/sbin/gowave-e2e-once-fail <<'ONCE'
#!/usr/bin/env bash
set -Eeuo pipefail
exec 2>>/tmp/gowave-e2e-hook.err
echo "hook started in uid $(id -u)" >&2
marker=/root/gowave-e2e-once.marker
if [[ -e "$marker" ]]; then
    exit 0
fi
touch "$marker"
# The gowave unit's sandbox reaches this hook even with the '+' prefix: measured
# in the testbed, root inside it cannot rewrite a gowave-owned database. The
# damage therefore runs as a transient unit, which systemd starts with the
# manager's own privileges, and only falls back to the hook's sandbox if that
# unit cannot be created at all.
if ! systemd-run --wait --collect --quiet --unit=gowave-e2e-sabotage \
        /bin/bash -c 'python3 /usr/local/sbin/gowave-e2e-sabotage.py 2>>/tmp/gowave-e2e-sabotage.err' \
        2>>/tmp/gowave-e2e-hook.err; then
    echo "the transient sabotage unit failed; retrying inside the hook" >&2
    python3 /usr/local/sbin/gowave-e2e-sabotage.py 2>>/tmp/gowave-e2e-sabotage.err || true
fi
exit 1
ONCE
chmod 0755 /usr/local/sbin/gowave-e2e-once-fail
install -d -m 0755 /etc/systemd/system/gowave.service.d
cat > /etc/systemd/system/gowave.service.d/99-e2e-once-fail.conf <<'UNIT'
[Service]
# `+` runs the hook with full privileges: gowave.service is User=gowave, and the
# files the rollback has to restore are root-owned.
ExecStartPre=+/usr/local/sbin/gowave-e2e-once-fail
UNIT
systemctl daemon-reload
# Read the unit as systemd parsed it, before the fault is disarmed: a drop-in that
# never reached the unit is why a hook would not run at all.
configured=$(systemctl show gowave.service -p ExecStartPre -p ActiveState)
sandbox=$(systemctl show gowave.service -p CapabilityBoundingSet -p ProtectSystem -p ReadWritePaths -p PrivateTmp -p NoNewPrivileges)

rc=0
bash "$repo/gowave-auto.sh" channel dev >/tmp/gowave-e2e-channel.out 2>/tmp/gowave-e2e-channel.err || rc=$?

rm -f /etc/systemd/system/gowave.service.d/99-e2e-once-fail.conf
systemctl daemon-reload

CONFIGURED="$configured" SANDBOX="$sandbox" RC="$rc" python3 - <<'PY'
import json, os, subprocess, urllib.request


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()[-4000:]
    except OSError:
        return ""


def journal():
    try:
        with open("/var/lib/gowave-auto-nginx/recovery/journal.json", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


unit = {}
show = subprocess.run(
    ["systemctl", "show", "gowave.service", "-p", "ActiveState", "-p", "SubState",
     "-p", "MainPID"],
    capture_output=True, text=True,
)
for line in show.stdout.splitlines():
    key, _, value = line.partition("=")
    unit[key] = value

health = None
try:
    with urllib.request.urlopen(
        "http://127.0.0.1:3000/api/system/health", timeout=5
    ) as response:
        health = response.status
except Exception as error:  # noqa: BLE001 - reported, the case decides
    health = type(error).__name__ + ": " + str(error)

sabotage = {}
try:
    with open("/tmp/gowave-e2e-sabotage.json", encoding="utf-8") as handle:
        sabotage = json.load(handle)
except (OSError, ValueError):
    sabotage = {}

print(json.dumps({
    "returncode": int(os.environ["RC"]),
    "stdout": read("/tmp/gowave-e2e-channel.out"),
    "stderr": read("/tmp/gowave-e2e-channel.err"),
    "sabotage": sabotage,
    "journal": journal(),
    "unit": unit,
    "health": health,
    # The injected fault leaves three traces that tell its own story: the unit
    # as systemd parsed it, whether the hook was ever entered, and whether the
    # sabotage record it writes came out.
    "configured": os.environ.get("CONFIGURED", ""),
    "sandbox": os.environ.get("SANDBOX", ""),
    "hook_log": read("/tmp/gowave-e2e-hook.err"),
    "sabotage_log": read("/tmp/gowave-e2e-sabotage.err"),
    "sabotage_present": os.path.isfile("/tmp/gowave-e2e-sabotage.json"),
}, sort_keys=True))
PY
"""


def channel_rollback_script() -> str:
    """Run the real switch with a one-shot start failure that fires after the snapshot.

    The injected fault is the documented trigger — a release that cannot start —
    and it is also the only fault that can carry sabotage: an ``ExecStartPre``
    hook runs after the snapshot and after the environment rewrite, so everything
    it damages is restored from the snapshot rather than from the state it left.
    The hook fails once and succeeds afterwards, which lets the rollback's own
    restart bring the Panel back; the sabotage record tells the case which bytes
    the rollback had to undo. The damage itself is handed to a transient unit,
    because the started unit's sandbox also covers its own ``ExecStartPre``.
    """
    return (
        "set -Eeuo pipefail\n"
        "umask 077\n"
        f"repo={shlex.quote(topology.REPO_IN_CONTAINER)}\n"
        f"{CHANNEL_ROLLBACK_BODY.strip()}\n"
    )


def channel_rollback_cleanup_script() -> str:
    """Remove the injected fault and let the product recover if its switch did not.

    Cleanup runs even when the case has already failed, so an unfixed abort cannot
    leave every later case measuring a broken panel. The product's own boot
    recovery command is the healer, not a harness restore.
    """
    return f"""set -Eeuo pipefail
rm -f {shlex.quote(CHANNEL_ONCE_FAIL_UNIT)} {shlex.quote(CHANNEL_ONCE_FAIL_EXEC)} \
{shlex.quote(CHANNEL_SABOTAGE_EXEC)} {shlex.quote(CHANNEL_ONCE_FAIL_MARKER)}
systemctl reset-failed gowave-e2e-sabotage.service >/dev/null 2>&1 || true
systemctl daemon-reload
state=$(python3 - <<'PY' || true
import json
try:
    with open("/var/lib/gowave-auto-nginx/recovery/journal.json", encoding="utf-8") as handle:
        print(json.load(handle).get("state", ""))
except (OSError, ValueError):
    print("")
PY
)
if [[ -n "$state" && "$state" != "ROLLED_BACK" && "$state" != "COMMITTED" ]]; then
    bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh recover --boot-files || true
fi
systemctl start gowave.service || true
systemctl is-active gowave.service || true
"""


def case_channel_dev(product: AioProduct) -> Dict[str, Any]:
    """AIO-CHANNEL-DEV: the supported stable-to-dev transition is a snapshot and a restart.

    The shipped command does not download a release; it records the channel,
    restarts the Panel under it and commits only after the service answers. The
    case therefore asserts exactly that contract: the snapshot holds the
    pre-switch tree, the journal ends COMMITTED, the unit is active, both engines
    still carry a payload, and the guarded dev-to-stable direction stays refused
    without ``--force`` because no safe downgrade contract exists.
    """
    host = product.require_installed()
    before = channel_state(product, CHANNEL_DEV_CASE_ID)
    require(
        CHANNEL_DEV_CASE_ID,
        before.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
        f"the host is on channel {before.get('environment', {}).get('GOWAVE_CHANNEL')!r}, so "
        "a stable-to-dev transition has nothing to switch",
    )
    product.subscription_payloads(CHANNEL_DEV_CASE_ID)
    captured = channel_client_surface(product, CHANNEL_DEV_CASE_ID, "capture")
    require(
        CHANNEL_DEV_CASE_ID,
        captured.get("readback_status") == 200 and captured.get("short_uuid_length"),
        "the Panel served no default client before the switch, so there is nothing for it to keep: "
        f"{captured!r}",
    )

    switch = product.host_script(channel_command("dev"), timeout=CHANNEL_TIMEOUT_SECONDS)
    require(
        CHANNEL_DEV_CASE_ID, switch.returncode == 0,
        f"`gowave-auto.sh channel dev` exited {switch.returncode}:\n"
        f"{(switch.stderr or switch.stdout or '').strip()[-2000:]}",
    )
    require(
        CHANNEL_DEV_CASE_ID, "Switched to channel 'dev' successfully." in (switch.stdout or ""),
        "the switch did not report the committed transition: "
        f"{(switch.stdout or switch.stderr or '').strip()[-600:]}",
    )

    after = channel_state(product, CHANNEL_DEV_CASE_ID)
    require(
        CHANNEL_DEV_CASE_ID,
        after.get("environment", {}).get("GOWAVE_CHANNEL") == "dev",
        f"/opt/gowave/.env records channel "
        f"{after.get('environment', {}).get('GOWAVE_CHANNEL')!r} after switching to dev",
    )
    created = sorted(set(after.get("snapshots") or []) - set(before.get("snapshots") or []))
    require(
        CHANNEL_DEV_CASE_ID, len(created) == 1,
        f"the switch left {len(created)} new snapshots ({created!r}) instead of one",
    )
    snapshot_path = f"{CHANNEL_RECOVERY_ROOT}/{created[0]}"
    journal = after.get("journal") or {}
    require(
        CHANNEL_DEV_CASE_ID,
        journal.get("state") == "COMMITTED"
        and journal.get("snapshot_dir") == snapshot_path
        and journal.get("target_version") == "dev",
        f"the journal after the switch is {journal!r} instead of a COMMITTED dev transition "
        f"naming {snapshot_path}",
    )
    snapshot = channel_state(product, CHANNEL_DEV_CASE_ID, base=snapshot_path)
    require_channel_snapshot(CHANNEL_DEV_CASE_ID, before, snapshot, snapshot_path)

    # A channel label is not a data migration: the Panel must come back serving
    # the same client, with the same inventory and every representation it served
    # before. The database is read through that surface rather than by its bytes.
    require(
        CHANNEL_DEV_CASE_ID, after.get("database", {}).get("integrity") == "ok",
        f"the database the switch left behind does not pass integrity_check: "
        f"{after.get('database', {}).get('integrity')!r}",
    )
    surface = channel_client_surface(product, CHANNEL_DEV_CASE_ID, "verify")
    require(
        CHANNEL_DEV_CASE_ID, surface.get("inventory_identical") is True,
        f"the switch changed the client inventory: {surface.get('users')!r} clients after "
        f"{surface.get('users_captured')!r} before",
    )
    require(
        CHANNEL_DEV_CASE_ID, surface.get("user_present") is True,
        "the client the Panel served before the switch is gone from its inventory afterwards",
    )
    unserved = sorted(
        name for name, entry in (surface.get("representations") or {}).items()
        if entry.get("status") != 200
    )
    require(
        CHANNEL_DEV_CASE_ID, not unserved,
        f"the Panel stopped serving {', '.join(unserved)} after the switch: "
        f"{surface.get('representations')!r}",
    )
    require(
        CHANNEL_DEV_CASE_ID, after.get("unit", {}).get("ActiveState") == "active",
        f"gowave.service is {after.get('unit', {}).get('ActiveState')!r} after the switch",
    )
    health = wait_for_channel_health(product, CHANNEL_DEV_CASE_ID)
    require(
        CHANNEL_DEV_CASE_ID, health == "200",
        f"the Panel health route answered {health!r} after the switch",
    )
    require_panel_login(product, CHANNEL_DEV_CASE_ID, "after the channel switch")
    changed_reps = sorted(
        name for name, identical in (surface.get("representations_identical") or {}).items()
        if not identical
    )
    require(
        CHANNEL_DEV_CASE_ID, not changed_reps,
        f"the channel switch changed the bytes of {', '.join(changed_reps)}: "
        f"{surface.get('representations')!r}",
    )
    traffic = require_channel_traffic(product, CHANNEL_DEV_CASE_ID, host)

    # The reverse direction is documented as unsafe without --force; the case
    # records the refusal as the reason dev-to-stable is not an automatic
    # rollback scenario, and checks that the refusal changed nothing.
    refusal = product.host_script(channel_command("stable"), timeout=300)
    require(
        CHANNEL_DEV_CASE_ID, refusal.returncode != 0,
        "`gowave-auto.sh channel stable` without --force switched off the dev channel, so the "
        "documented downgrade guardrail is not enforced",
    )
    guard = (refusal.stderr or "") + (refusal.stdout or "")
    require(
        CHANNEL_DEV_CASE_ID, "irreversible database migrations" in guard and "--force" in guard,
        "the dev-to-stable refusal did not name the irreversible migrations and the --force "
        f"confirmation: {guard.strip()[-600:]}",
    )
    guarded = channel_state(product, CHANNEL_DEV_CASE_ID)
    require(
        CHANNEL_DEV_CASE_ID,
        guarded.get("environment", {}).get("GOWAVE_CHANNEL") == "dev"
        and guarded.get("env_digest") == after.get("env_digest")
        and guarded.get("snapshots") == after.get("snapshots"),
        "the refused downgrade still changed the channel, the environment or the snapshots",
    )
    return {
        "channel_before": "stable",
        "channel_after": after.get("environment", {}).get("GOWAVE_CHANNEL"),
        "snapshot": created[0],
        "journal_state": journal.get("state"),
        "snapshot_target_version": journal.get("target_version"),
        "unit_state": after.get("unit", {}).get("ActiveState"),
        "health": health,
        "clients_served": surface.get("users"),
        "transfer_count": traffic.get("transfer_count"),
        "source_ips": ",".join(traffic.get("source_ips") or []),
        "downgrade_refused": refusal.returncode,
        "downgrade_message": guard.strip()[-300:],
        "login_after_switch": True,
        "representations_identical": True,
    }


def case_channel_rollback(product: AioProduct) -> Dict[str, Any]:
    """AIO-CHANNEL-ROLLBACK: a release that cannot start is undone from the snapshot.

    Every area ``prepare_update_snapshot`` captures is overwritten by the injected
    start hook and has to come back byte for byte: the Panel binary, the database,
    the frontend, the environment, state.json, the NGINX tree and the ACME
    lineage. The database is read by its integrity and by the inventory the Panel
    serves from it, because a running Panel writes to the file between two reads.
    The sabotage digests prove the rollback had something to restore rather than
    finding the tree already intact; the API and both client engines prove the
    restored tree is a working Panel and not only a matching hash.
    """
    host = product.require_installed()
    product.subscription_payloads(CHANNEL_ROLLBACK_CASE_ID)
    before = channel_state(product, CHANNEL_ROLLBACK_CASE_ID)
    require(
        CHANNEL_ROLLBACK_CASE_ID,
        before.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
        f"the host is on channel {before.get('environment', {}).get('GOWAVE_CHANNEL')!r}, so a "
        "failed stable-to-dev switch would not be a stable-to-dev switch",
    )
    # The client surface is what proves the database really came back: the file is
    # compared by its integrity, and the content is compared by what the Panel
    # serves from it, because a running Panel writes to its database between reads.
    captured = channel_client_surface(product, CHANNEL_ROLLBACK_CASE_ID, "capture")
    require(
        CHANNEL_ROLLBACK_CASE_ID,
        captured.get("readback_status") == 200 and captured.get("short_uuid_length"),
        "the Panel served no default client before the switch, so a restored database would "
        f"have nothing to prove: {captured!r}",
    )
    try:
        switch = probe_json(
            CHANNEL_ROLLBACK_CASE_ID, "the injected channel switch",
            product.host_script(channel_rollback_script(), timeout=CHANNEL_TIMEOUT_SECONDS),
        )
        sabotage = switch.get("sabotage") or {}
        require(
            CHANNEL_ROLLBACK_CASE_ID, sabotage.get("targets"),
            "the injected start hook never ran after the switch took its snapshot, so the "
            "rollback had nothing to restore: "
            f"unit configured as {(switch.get('configured') or '').strip()!r}, "
            f"sandbox {(switch.get('sandbox') or '').strip()!r}, "
            f"hook log {(switch.get('hook_log') or '<empty>').strip()[-600:]!r}, "
            f"sabotage log {(switch.get('sabotage_log') or '<empty>').strip()[-600:]!r}, "
            f"switch stderr {(switch.get('stderr') or '').strip()[-500:]!r}, "
            f"unit {switch.get('unit')!r}",
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID, switch.get("returncode") not in (None, 0),
            "the channel switch reported success although the restarted Panel never started",
        )
        journal = switch.get("journal") or {}
        snapshot_name = (sabotage.get("snapshot") or "").rsplit("/", 1)[-1]
        require(
            CHANNEL_ROLLBACK_CASE_ID, journal.get("state") == "ROLLED_BACK",
            f"the failed switch left the journal at {journal.get('state')!r} instead of "
            f"ROLLED_BACK: {(switch.get('stderr') or '').strip()[-800:]}",
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID, snapshot_name and journal.get("snapshot_dir", "").endswith(
                snapshot_name
            ),
            f"the rolled-back journal names {journal.get('snapshot_dir')!r}, not the snapshot "
            f"the sabotage was taken against ({snapshot_name!r})",
        )
        evidence = (switch.get("stderr") or "") + (switch.get("stdout") or "")
        require(
            CHANNEL_ROLLBACK_CASE_ID, "File rollback completed and services verified." in evidence,
            "the switch did not report a completed file rollback: "
            f"{evidence.strip()[-800:]}",
        )

        after = channel_state(product, CHANNEL_ROLLBACK_CASE_ID)
        require(
            CHANNEL_ROLLBACK_CASE_ID,
            after.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
            "the rollback did not restore the pre-switch channel in /opt/gowave/.env",
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID,
            after.get("environment", {}).get("E2E_CHANNEL_SABOTAGE") is None,
            "the marker the sabotage appended to /opt/gowave/.env survived the rollback",
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID,
            after.get("database", {}).get("integrity") == "ok",
            f"the restored database does not pass integrity_check: "
            f"{after.get('database', {}).get('integrity')!r}",
        )
        # What the sabotage changed, read from the same probe the case uses: the
        # digests are taken by the injected hook itself, so a target it could not
        # reach would otherwise let an untouched file look restored.
        before_digest = {
            "binary": before.get("binary"),
            "database": before.get("database", {}).get("bytes"),
            "frontend_index": before.get("frontend_index"),
            "environment": before.get("env_digest"),
            "state": before.get("state"),
            "nginx_conf": before.get("nginx_conf"),
            "lineage_chain": before.get("lineage_chain"),
        }
        for injected, label, mandatory in (
            ("binary", "the Panel binary", True),
            ("database", "the database file", True),
            ("environment", "the environment file", True),
            ("state", "state.json", True),
            # The remaining areas exist on an installed host but are read from the
            # tree, so the hook reports them only where the file is really there.
            ("frontend_index", "the frontend document", False),
            ("nginx_conf", "the NGINX configuration", False),
            ("lineage_chain", "the ACME lineage chain", False),
        ):
            if before_digest[injected] is None and not mandatory:
                continue
            require(
                CHANNEL_ROLLBACK_CASE_ID,
                sabotage["targets"].get(injected)
                and sabotage["targets"].get(injected) != before_digest[injected],
                f"the sabotage did not change {label}, so its restoration is unproven: "
                f"{sabotage['targets'].get(injected)!r} vs {before_digest[injected]!r}",
            )
        restored = {
            "env_digest": "the environment file",
            "binary": "the Panel binary",
            "frontend": "the frontend tree",
            "frontend_index": "the frontend document",
            "state": "state.json",
            "nginx": "the NGINX tree",
            "nginx_conf": "the NGINX configuration",
            "letsencrypt": "the ACME tree",
            "lineage_chain": "the ACME lineage chain",
        }
        for field, label in restored.items():
            require(
                CHANNEL_ROLLBACK_CASE_ID, after.get(field) == before.get(field),
                f"the rollback did not restore {label}: {after.get(field)!r} vs "
                f"{before.get(field)!r}",
            )
        snapshot = channel_state(
            product, CHANNEL_ROLLBACK_CASE_ID, base=f"{CHANNEL_RECOVERY_ROOT}/{snapshot_name}",
        )
        require_channel_snapshot(
            CHANNEL_ROLLBACK_CASE_ID, before, snapshot,
            f"{CHANNEL_RECOVERY_ROOT}/{snapshot_name}",
        )

        require(
            CHANNEL_ROLLBACK_CASE_ID, after.get("unit", {}).get("ActiveState") == "active",
            f"gowave.service is {after.get('unit', {}).get('ActiveState')!r} after the rollback",
        )
        surface = channel_client_surface(product, CHANNEL_ROLLBACK_CASE_ID, "verify")
        require(
            CHANNEL_ROLLBACK_CASE_ID, surface.get("inventory_identical") is True,
            f"the restored database serves {surface.get('users')!r} clients instead of the "
            f"{surface.get('users_captured')!r} it held before the switch",
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID, surface.get("user_present") is True,
            "the client the snapshot held is missing from the restored inventory",
        )
        changed_representations = sorted(
            name for name, identical in (surface.get("representations_identical") or {}).items()
            if not identical
        )
        require(
            CHANNEL_ROLLBACK_CASE_ID, not changed_representations,
            f"the restored database serves different bytes for "
            f"{', '.join(changed_representations)}: {surface.get('representations')!r}",
        )
        health = wait_for_channel_health(product, CHANNEL_ROLLBACK_CASE_ID)
        require(
            CHANNEL_ROLLBACK_CASE_ID, health == "200",
            f"the Panel health route answered {health!r} after the rollback",
        )
        require_panel_login(product, CHANNEL_ROLLBACK_CASE_ID, "after the channel rollback")
        traffic = require_channel_traffic(product, CHANNEL_ROLLBACK_CASE_ID, host)
        return {
            "switch_returncode": switch.get("returncode"),
            "journal_state": journal.get("state"),
            "snapshot": snapshot_name,
            "sabotaged_targets": ",".join(sorted(sabotage["targets"])),
            "channel_after": after.get("environment", {}).get("GOWAVE_CHANNEL"),
            "unit_state": after.get("unit", {}).get("ActiveState"),
            "health": health,
            "clients_served": surface.get("users"),
            "representations_identical": sum(
                1 for identical in (surface.get("representations_identical") or {}).values()
                if identical
            ),
            "transfer_count": traffic.get("transfer_count"),
            "source_ips": ",".join(traffic.get("source_ips") or []),
            "login_after_rollback": True,
        }
    finally:
        healing = product.host_script(channel_rollback_cleanup_script(), timeout=CHANNEL_TIMEOUT_SECONDS)
        healed = channel_state(product, CHANNEL_ROLLBACK_CASE_ID)
        if healing.returncode != 0 or healed.get("unit", {}).get("ActiveState") != "active":
            product.context.evidence_text(
                "channel-rollback-cleanup.log",
                f"exit {healing.returncode}\n{(healing.stdout or '')[-2000:]}\n"
                f"{(healing.stderr or '')[-4000:]}\nunit {healed.get('unit')!r}",
            )


DOMAIN_CHANGE_CASE_ID = "AIO-DOMAIN-CHANGE"
DOMAIN_CHANGE_NEGATIVE_CASE_ID = "AIO-DOMAIN-CHANGE-NEG"
DOMAIN_CHANGE_TIMEOUT_SECONDS = 1800
DOMAIN_CHANGE_HOOK = "/usr/local/sbin/gowave-e2e-domain-once"
DOMAIN_CHANGE_DROPIN = "/etc/systemd/system/gowave.service.d/99-e2e-domain-once.conf"
DOMAIN_CHANGE_MARKER = "/root/gowave-e2e-domain.marker"
DOMAIN_CHANGE_STDOUT = "/tmp/gowave-e2e-domain.out"
DOMAIN_CHANGE_STDERR = "/tmp/gowave-e2e-domain.err"


def sibling_domain(name: str, stem: str) -> str:
    """A name beside ``name`` in the same fixture zone, e.g. panel-renamed.<zone>."""
    return f"{stem}.{name.split('.', 1)[-1]}"


DOMAIN_CHANGE_RENAMED = (
    sibling_domain(PANEL_DOMAIN, "panel-renamed"),
    sibling_domain(REALITY_DOMAIN, "reality-renamed"),
)
DOMAIN_CHANGE_REFUSED = (
    sibling_domain(PANEL_DOMAIN, "panel-refused"),
    sibling_domain(REALITY_DOMAIN, "reality-refused"),
)
DOMAIN_CHANGE_ROLLED_BACK = (
    sibling_domain(PANEL_DOMAIN, "panel-attempt"),
    sibling_domain(REALITY_DOMAIN, "reality-attempt"),
)

#: Every reason the rename prints when the Panel it restarted does not come back.
#: The restart's own status, `is-active`, the healthcheck and the public SNI check
#: run in that order and all observe the same fault, so which one reports it
#: depends on how the init times the start rather than on what went wrong.
DOMAIN_CHANGE_PANEL_FAILURES = (
    "Panel restart failed",
    "Panel service is not active",
    "Panel healthcheck failed",
    "Panel TLS/SNI verification failed",
)


DOMAIN_CHANGE_PROBE = r"""python3 - <<'PY'
import hashlib, json, os, subprocess, urllib.error, urllib.request

STATE = "/var/lib/gowave-auto-nginx/state.json"
JOURNAL = "/var/lib/gowave-auto-nginx/recovery/journal.json"
PANEL = "http://127.0.0.1:3000"
REPO = "REPO_PLACEHOLDER"


def load(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


local = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def call(method, path, token="", payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(PANEL + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with local.open(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as error:
        return error.code, {}
    except Exception as error:  # noqa: BLE001 - the probe reports, the case decides
        return type(error).__name__, {}


def listing(body, key):
    data = body.get("response", body) if isinstance(body, dict) else body
    if isinstance(data, dict) and isinstance(data.get(key), list):
        return data[key]
    if isinstance(data, list):
        return data
    return []


state = load(STATE, {})
journal = load(JOURNAL, {})
snapshot = journal.get("snapshot_dir") or ""
snapshot_identity = load(os.path.join(snapshot, "identity.json"), {}) if snapshot else {}

""" + NOTE_READER + r"""
login_status, login = call(
    "POST", "/api/auth/login", payload={"username": username, "password": password},
)
login_body = login.get("response", login) if isinstance(login, dict) else {}
token = login_body.get("accessToken", "") if login_status == 200 else ""

hosts = listing(call("GET", "/api/hosts", token)[1], "hosts")
profiles = listing(call("GET", "/api/config-profiles", token)[1], "configProfiles")
server_names = {}
for profile in profiles:
    uuid = profile.get("uuid")
    if not uuid:
        continue
    computed = call("GET", "/api/config-profiles/%s/computed-config" % uuid, token)[1]
    data = computed.get("response", computed) if isinstance(computed, dict) else computed
    raw = data.get("config") if isinstance(data, dict) else data
    try:
        document = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        document = {}
    names = []
    for inbound in (document or {}).get("inbounds") or []:
        stream = inbound.get("streamSettings") or {}
        reality = stream.get("realitySettings") or {}
        names.extend(reality.get("serverNames") or [])
    server_names[uuid] = names

links = subprocess.run(
    ["bash", os.path.join(REPO, "gowave-auto.sh"), "user", "links"],
    capture_output=True, text=True,
)

user_body = call("GET", "/api/users/by-username/default-user", token)[1]
user = (user_body.get("response", user_body) if isinstance(user_body, dict) else {}) or {}
default_user = {
    "uuid": str(user.get("uuid") or user.get("id") or ""),
    "short_uuid": str(user.get("shortUuid") or ""),
    "status": str(user.get("status") or ""),
    "active_squads": sorted(
        str(item.get("uuid")) if isinstance(item, dict) else str(item)
        for item in (user.get("activeInternalSquads") or [])
    ),
}
subscription = {"status": "", "entries": 0, "remarks": [], "unique_remarks": 0}
if default_user["short_uuid"]:
    request = urllib.request.Request(PANEL + "/api/sub/" + default_user["short_uuid"] + "/v2ray-json")
    request.add_header("User-Agent", "Xray/26.12.22")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read()
            parsed = json.loads(raw.decode() or "[]")
            entries = parsed if isinstance(parsed, list) else [parsed]
            remarks = sorted(
                str(entry.get("remarks") or "") for entry in entries if isinstance(entry, dict)
            )
            subscription = {
                "status": response.status,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "entries": len(entries),
                "remarks": remarks,
                "unique_remarks": len(set(remarks)),
            }
    except Exception as error:  # noqa: BLE001 - the probe reports, the case decides
        subscription = {"status": type(error).__name__, "entries": 0, "remarks": [], "unique_remarks": 0}

def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


local_node = next(
    (node for node in (state.get("nodes") or []) if isinstance(node, dict)
     and str(node.get("address") or "") == "127.0.0.1"),
    next((node for node in (state.get("nodes") or []) if isinstance(node, dict)), {}),
)
local_pack = local_node.get("protocolPack") if isinstance(local_node, dict) else 1
local_vision = str(local_node.get("visionDomain") or "") if isinstance(local_node, dict) else ""
panel_conf = read_text("/etc/nginx/conf.d/gowave-panel.conf")
stream_conf = read_text("/etc/nginx/stream-enabled/gowave-stream.conf")
vision_conf = read_text("/etc/nginx/conf.d/gowave-vision-fallback.conf")
install_mode = str(state.get("installationMode") or "all-in-one")
backend = "127.0.0.1:9443" if install_mode == "panel-only" else "127.0.0.1:8443"
reality_domain_now = str(state.get("realityDomain") or "")
nginx_facts = {
    "installation_mode": install_mode,
    "protocol_pack": local_pack if local_pack in (1, 2, 3, 4) else 1,
    "vision_domain": local_vision,
    "panel_has_ws": "location = /ws" in panel_conf,
    "panel_has_trojan_grpc": "location /trojan-grpc" in panel_conf,
    "panel_has_xhttp": "location ^~ /xhttp-down/" in panel_conf,
    "panel_trojan_max_body_zero": "client_max_body_size 0;" in panel_conf,
    "panel_server_name": f"server_name {state.get('panelDomain')};" in panel_conf,
    "panel_cert_path": f"ssl_certificate /etc/letsencrypt/live/{state.get('panelDomain')}/fullchain.pem;" in panel_conf,
    "stream_reality_route": (
        f"{reality_domain_now} {backend};" in stream_conf if reality_domain_now else False
    ),
    "stream_vision_route": (
        f"{local_vision} 127.0.0.1:8444;" in stream_conf if local_vision else False
    ),
    "vision_fallback_present": bool(local_vision) and local_vision in vision_conf,
    "nginx_test_ok": subprocess.run(["nginx", "-t"], capture_output=True, text=True).returncode == 0,
}

print(json.dumps({
    "login_status": login_status,
    "panel_domain": state.get("panelDomain"),
    "nginx": nginx_facts,
    "reality_domain": state.get("realityDomain"),
    "profile_uuid": state.get("profileUuid"),
    "nodes": state.get("nodes") or [],
    "hosts": [
        {
            "uuid": host.get("uuid"),
            "address": host.get("address"),
            "sni": host.get("sni"),
            "node": (host.get("nodes") or [None])[0],
        }
        for host in hosts
    ],
    "server_names": server_names,
    "journal": {
        "state": journal.get("state"),
        "op": journal.get("op"),
        "snapshot_dir": os.path.basename(snapshot),
        "domain_change": journal.get("domain_change") or {},
    },
    "snapshot_identity": {
        "previous": snapshot_identity.get("previous") or {},
        "hostUuids": snapshot_identity.get("hostUuids") or [],
        "profileUuids": snapshot_identity.get("profileUuids") or [],
    },
    "user_links": links.stdout,
    "user_links_returncode": links.returncode,
    "default_user": default_user,
    "subscription": subscription,
    "host_uuids": sorted(str(host.get("uuid") or "") for host in hosts),
    "profile_uuids": sorted(str(profile.get("uuid") or "") for profile in profiles),
    "node_names": sorted(str(node.get("name") or "") for node in (state.get("nodes") or [])),
}, sort_keys=True))
PY
"""


def domain_change_probe() -> str:
    return DOMAIN_CHANGE_PROBE.replace("REPO_PLACEHOLDER", topology.REPO_IN_CONTAINER)


def domain_change_script(panel: str, reality: str) -> str:
    """The operator's own rename, unmodified and without a TTY."""
    return (
        f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh domain-change "
        f"{shlex.quote(panel)} {shlex.quote(reality)}\n"
    )


DOMAIN_CHANGE_ROLLBACK_REPORT = r"""python3 - <<'PY'
import json, os


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()[-4000:]
    except OSError:
        return ""


def read_head(path):
    # The reason the rename gives is its first line, and a rollback that names
    # every path it removed pushes that line past any tail window: with 28
    # removed paths the first 4000 characters of stderr were entirely rollback
    # output, so a case reading the tail alone could not see the reason at all.
    # Both ends travel, so a reader sees what was said and how it ended.
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(4000)
    except OSError:
        return ""


print(json.dumps({
    "returncode": int(os.environ["RC"]),
    "stdout": read("/tmp/gowave-e2e-domain.out"),
    "stderr": read("/tmp/gowave-e2e-domain.err"),
    "stdout_head": read_head("/tmp/gowave-e2e-domain.out"),
    "stderr_head": read_head("/tmp/gowave-e2e-domain.err"),
}, sort_keys=True))
PY
"""


def domain_change_rollback_script(panel: str, reality: str) -> str:
    """Run the real rename with a one-shot start failure after its writes.

    The rename rewrites the Host records, the compiled profile and state.json and
    only then restarts the Panel, so a start failure there is the one fault that
    makes the product's own rollback restore all three. The hook fails once and
    succeeds afterwards, which lets the rollback's own restart bring the Panel
    back before the records are restored through its API.
    """
    return f"""set -Eeuo pipefail
rm -f {shlex.quote(DOMAIN_CHANGE_MARKER)} {shlex.quote(DOMAIN_CHANGE_STDOUT)} \
      {shlex.quote(DOMAIN_CHANGE_STDERR)}
install -d -m 0755 /usr/local/sbin
cat > {shlex.quote(DOMAIN_CHANGE_HOOK)} <<'ONCE'
#!/usr/bin/env bash
set -Eeuo pipefail
marker={shlex.quote(DOMAIN_CHANGE_MARKER)}
if [[ -e "$marker" ]]; then
    exit 0
fi
touch "$marker"
exit 1
ONCE
chmod 0755 {shlex.quote(DOMAIN_CHANGE_HOOK)}
install -d -m 0755 /etc/systemd/system/gowave.service.d
cat > {shlex.quote(DOMAIN_CHANGE_DROPIN)} <<'UNIT'
[Service]
ExecStartPre=+{DOMAIN_CHANGE_HOOK}
UNIT
systemctl daemon-reload
rc=0
bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh domain-change \
    {shlex.quote(panel)} {shlex.quote(reality)} \
    >{shlex.quote(DOMAIN_CHANGE_STDOUT)} 2>{shlex.quote(DOMAIN_CHANGE_STDERR)} || rc=$?
rm -f {shlex.quote(DOMAIN_CHANGE_DROPIN)}
systemctl daemon-reload
export RC="$rc"
""" + DOMAIN_CHANGE_ROLLBACK_REPORT


def domain_change_cleanup_script() -> str:
    """Remove the injected fault and let the product heal if its rollback did not."""
    return f"""set -Eeuo pipefail
rm -f {shlex.quote(DOMAIN_CHANGE_DROPIN)} {shlex.quote(DOMAIN_CHANGE_HOOK)} \
      {shlex.quote(DOMAIN_CHANGE_MARKER)}
systemctl daemon-reload
state=$(python3 - <<'PY' || true
import json
try:
    with open("/var/lib/gowave-auto-nginx/recovery/journal.json", encoding="utf-8") as handle:
        print(json.load(handle).get("state", ""))
except (OSError, ValueError):
    print("")
PY
)
if [[ -n "$state" && "$state" != "ROLLED_BACK" && "$state" != "COMMITTED" ]]; then
    bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh recover --boot-files || true
fi
systemctl start gowave.service || true
systemctl is-active gowave.service || true
"""


def require_domain_identity(
    case_id: str, label: str, facts: Dict[str, Any], panel: str, reality: str,
) -> None:
    """Every persisted reference agrees on one pair of names, and no other."""
    require(
        case_id, facts.get("panel_domain") == panel,
        f"{label} state.json records panelDomain {facts.get('panel_domain')!r}, not {panel}",
    )
    require(
        case_id, facts.get("reality_domain") == reality,
        f"{label} state.json records realityDomain {facts.get('reality_domain')!r}, not {reality}",
    )
    links = facts.get("user_links") or ""
    require(
        case_id, f"https://{panel}/api/sub/" in links,
        f"{label} `user links` does not name the Panel domain {panel}: {links[-400:]!r}",
    )
    require(
        case_id, all(
            host.get("address") not in (PANEL_DOMAIN, REALITY_DOMAIN)
            and host.get("sni") not in (PANEL_DOMAIN, REALITY_DOMAIN)
            for host in facts.get("hosts") or []
        ),
        f"{label} a Host record still names the old domains: {facts.get('hosts')!r}",
    )
    if facts.get("hosts"):
        require(
            case_id, (panel, reality) in {
                (host.get("address"), host.get("sni")) for host in facts["hosts"]
            },
            f"{label} no Host record names the Panel address and REALITY SNI "
            f"({panel} / {reality}): {facts.get('hosts')!r}",
        )
    for uuid, names in (facts.get("server_names") or {}).items():
        require(
            case_id, reality in names,
            f"{label} profile {uuid} compiles {names!r}, not the REALITY name {reality}",
        )
    nginx = facts.get("nginx") or {}
    if nginx:
        pack = int(nginx.get("protocol_pack") or 1)
        compat = pack in (3, 4)
        vision = str(nginx.get("vision_domain") or "")
        require(
            case_id, bool(nginx.get("nginx_test_ok")),
            f"{label} NGINX config does not pass nginx -t",
        )
        require(
            case_id, bool(nginx.get("panel_server_name")) and bool(nginx.get("panel_cert_path")),
            f"{label} Panel vhost does not serve {panel} with its certificate: {nginx}",
        )
        require(
            case_id,
            nginx.get("panel_has_ws") == compat and nginx.get("panel_has_trojan_grpc") == compat
            and nginx.get("panel_has_xhttp") is True and nginx.get("panel_trojan_max_body_zero") is True,
            f"{label} Panel vhost handlers do not match protocol pack {pack}: {nginx}",
        )
        require(
            case_id, bool(nginx.get("stream_reality_route")),
            f"{label} stream map does not route {reality} to its expected backend: {nginx}",
        )
        require(
            case_id, bool(nginx.get("stream_vision_route")) == bool(vision)
            and bool(nginx.get("vision_fallback_present")) == bool(vision),
            f"{label} stream/fallback Vision routing does not match recorded Vision domain {vision!r}: {nginx}",
        )


def case_domain_change(product: AioProduct) -> Dict[str, Any]:
    """AIO-DOMAIN-CHANGE: a rename moves every persisted reference, or stops.

    The certificate proves the listener serves the new name and nothing else: a
    deployment can serve it and still hand out subscriptions for the old address,
    keep Host records that name the old Panel and compile a REALITY profile that
    rejects the new SNI. The case therefore reads state.json, the Panel's Host
    list, the profile it compiles and `user links` before and after the operator's
    own command, and then proves two failure paths: a Panel that cannot be read
    refuses before it changes a host, and a rename whose restarted Panel cannot
    start is rolled back to the identity it replaced.
    """
    case_id = DOMAIN_CHANGE_CASE_ID
    host = product.require_installed()
    zone = host.zone()
    for name in (*DOMAIN_CHANGE_RENAMED, *DOMAIN_CHANGE_REFUSED, *DOMAIN_CHANGE_ROLLED_BACK):
        zone["records"][name] = {"A": [host.plan.target_ip]}
    host.write_dns_zone(zone)

    before = probe_json(
        case_id, "the identity before the rename", product.host_script(domain_change_probe()),
    )
    require(
        case_id, before.get("login_status") == 200,
        f"the Panel refused its own administrative login before the rename: "
        f"{before.get('login_status')!r}",
    )
    require(
        case_id, before.get("panel_domain") == PANEL_DOMAIN
        and before.get("reality_domain") == REALITY_DOMAIN,
        f"the installed host records {before.get('panel_domain')!r} / "
        f"{before.get('reality_domain')!r}, not the pair this case renames",
    )
    require(
        case_id, (PANEL_DOMAIN, REALITY_DOMAIN) in {
            (entry.get("address"), entry.get("sni")) for entry in before.get("hosts") or []
        },
        f"no Host record names the installed pair before the rename: {before.get('hosts')!r}",
    )

    renamed_panel, renamed_reality = DOMAIN_CHANGE_RENAMED
    renamed = product.host_script(
        domain_change_script(renamed_panel, renamed_reality),
        timeout=DOMAIN_CHANGE_TIMEOUT_SECONDS,
    )
    transcript = (renamed.stdout or "") + (renamed.stderr or "")
    require(
        case_id, renamed.returncode == 0,
        f"`gowave-auto.sh domain-change` exited {renamed.returncode}: "
        f"{transcript.strip()[-800:]}",
    )
    require(
        case_id, "Domain change completed and verified successfully." in (renamed.stdout or ""),
        f"the rename did not print its success sentence: {transcript.strip()[-800:]}",
    )

    after = probe_json(
        case_id, "the identity after the rename", product.host_script(domain_change_probe()),
    )
    require(case_id, after.get("login_status") == 200,
            f"the Panel refused login after the rename: {after.get('login_status')!r}")
    require_domain_identity(case_id, "after the rename,", after, renamed_panel, renamed_reality)
    require(
        case_id,
        after.get("default_user") == before.get("default_user")
        and after.get("host_uuids") == before.get("host_uuids")
        and after.get("profile_uuids") == before.get("profile_uuids")
        and after.get("node_names") == before.get("node_names"),
        "the rename changed identities, squad memberships or duplicated records: "
        f"{after.get('default_user')!r}/{after.get('host_uuids')!r}/"
        f"{after.get('profile_uuids')!r}/{after.get('node_names')!r}",
    )
    after_sub = after.get("subscription") or {}
    before_sub = before.get("subscription") or {}
    require(
        case_id,
        after_sub.get("status") == 200
        and int(after_sub.get("entries") or 0) == int(before_sub.get("entries") or 0)
        and after_sub.get("remarks") == before_sub.get("remarks")
        and int(after_sub.get("unique_remarks") or 0) == int(after_sub.get("entries") or 0),
        "the subscription after the rename does not preserve the previous entries without duplicates: "
        f"{before_sub!r} vs {after_sub!r}",
    )
    journal = after.get("journal") or {}
    require(
        case_id, journal.get("state") == "COMMITTED",
        f"the rename left the journal at {journal.get('state')!r}",
    )
    require(
        case_id,
        (journal.get("domain_change") or {}).get("previous")
        == {"panelDomain": PANEL_DOMAIN, "realityDomain": REALITY_DOMAIN}
        and (journal.get("domain_change") or {}).get("target")
        == {"panelDomain": renamed_panel, "realityDomain": renamed_reality},
        f"the committed journal does not name the identity it replaced and the one it set: "
        f"{journal.get('domain_change')!r}",
    )
    snapshot_identity = after.get("snapshot_identity") or {}
    require(
        case_id, (snapshot_identity.get("previous") or {}).get("panelDomain") == PANEL_DOMAIN,
        f"the pre-change snapshot does not carry the previous identity: {snapshot_identity!r}",
    )
    require(
        case_id, snapshot_identity.get("hostUuids") and snapshot_identity.get("profileUuids"),
        f"the pre-change snapshot captured no Panel record it may rewrite: "
        f"{snapshot_identity!r}",
    )
    return {
        "panel_domain": after.get("panel_domain"),
        "reality_domain": after.get("reality_domain"),
        "renamed_from": f"{PANEL_DOMAIN} / {REALITY_DOMAIN}",
        "hosts_rewritten": len(after.get("hosts") or []),
        "profiles_rewritten": len(after.get("server_names") or {}),
        "journal_state": journal.get("state"),
        "subscription_base": f"https://{renamed_panel}/api/sub/",
        "snapshot": journal.get("snapshot_dir"),
        "login_after_rename": after.get("login_status"),
        "identity_rights_preserved": True,
        "previous_subscription_preserved": True,
        "no_duplicates": True,
    }


def case_domain_change_negative(product: AioProduct) -> Dict[str, Any]:
    """AIO-DOMAIN-CHANGE-NEG: a rename that cannot finish returns the identity it had.

    Two failures the operator can hit on a live host. A Panel that answers nothing
    refuses before the first write, because the records this rename would rewrite
    cannot be read and it cannot prove it woke up with the identity it had. A
    rename whose restarted Panel cannot start is rolled back field by field: the
    state document, the Host records, the compiled profile, the journal and the
    subscription base all go back to the pair the host held. The pair is read from
    the host rather than assumed, so the case measures whatever rename the
    committed case left and the install pair when it runs alone.
    """
    case_id = DOMAIN_CHANGE_NEGATIVE_CASE_ID
    host = product.require_installed()
    zone = host.zone()
    for name in (*DOMAIN_CHANGE_REFUSED, *DOMAIN_CHANGE_ROLLED_BACK):
        zone["records"][name] = {"A": [host.plan.target_ip]}
    host.write_dns_zone(zone)

    before = probe_json(
        case_id, "the identity before the refused rename",
        product.host_script(domain_change_probe()),
    )
    require(
        case_id, before.get("login_status") == 200,
        f"the Panel refused its own administrative login before the failure paths: "
        f"{before.get('login_status')!r}",
    )
    panel = before.get("panel_domain")
    reality = before.get("reality_domain")
    require(
        case_id, bool(panel) and bool(reality),
        f"the host records no pair to restore: {panel!r} / {reality!r}",
    )
    require_domain_identity(case_id, "before the failure paths,", before, panel, reality)

    # A Panel that answers nothing is refused before the first write: the records
    # this rename would rewrite cannot be read, so it cannot prove it woke up with
    # the identity it had. The host keeps the pair it held.
    product.host_script("systemctl stop gowave.service\n", timeout=300)
    refused_panel, refused_reality = DOMAIN_CHANGE_REFUSED
    refused = product.host_script(
        domain_change_script(refused_panel, refused_reality),
        timeout=DOMAIN_CHANGE_TIMEOUT_SECONDS,
    )
    refusal = (refused.stdout or "") + (refused.stderr or "")
    require(
        case_id, refused.returncode != 0,
        f"a rename against a stopped Panel reported success: {refusal.strip()[-800:]}",
    )
    require(
        case_id, "Domain change completed and verified successfully." not in (refused.stdout or ""),
        "the rename against a stopped Panel printed its success sentence",
    )
    require(
        case_id, "nothing was changed" in refusal,
        f"the refusal does not say that nothing was changed: {refusal.strip()[-800:]}",
    )
    offline = probe_json(
        case_id, "the identity while the Panel is stopped",
        product.host_script(domain_change_probe()),
    )
    require(
        case_id, offline.get("panel_domain") == panel and offline.get("reality_domain") == reality,
        f"the refused rename changed the recorded identity to "
        f"{offline.get('panel_domain')!r} / {offline.get('reality_domain')!r}",
    )
    require(
        case_id, f"https://{panel}/api/sub/" in (offline.get("user_links") or ""),
        f"the refused rename changed the subscription base: "
        f"{(offline.get('user_links') or '')[-400:]!r}",
    )
    product.host_script(
        "systemctl start gowave.service\n"
        "for _ in $(seq 1 30); do "
        "curl -fsS -o /dev/null http://127.0.0.1:3000/api/system/health && exit 0; "
        "sleep 1; done\n"
        "exit 1\n",
        timeout=300,
    )

    # A rename that cannot bring its own Panel back must return the identity it
    # replaced: state.json, the Host records, the compiled profile and the
    # subscription base all go back to the pair the host held.
    attempt_panel, attempt_reality = DOMAIN_CHANGE_ROLLED_BACK
    try:
        rolled = probe_json(
            case_id, "the injected rename",
            product.host_script(
                domain_change_rollback_script(attempt_panel, attempt_reality),
                timeout=DOMAIN_CHANGE_TIMEOUT_SECONDS + 600,
            ),
        )
        # Both ends of each stream: the report keeps a head and a tail, because the
        # reason is printed first and the rollback that follows can be longer than
        # any tail window.
        rollback_transcript = "".join(
            rolled.get(key) or ""
            for key in ("stdout_head", "stdout", "stderr_head", "stderr")
        )
        require(
            case_id, rolled.get("returncode") not in (None, 0),
            "the rename reported success although its restarted Panel never started: "
            f"{rollback_transcript.strip()[-800:]}",
        )
        require(
            case_id,
            "Domain change completed and verified successfully."
            not in (rolled.get("stdout") or ""),
            "the failed rename printed its success sentence",
        )
        require(
            case_id, any(reason in rollback_transcript for reason in DOMAIN_CHANGE_PANEL_FAILURES),
            "the rename did not name the failed Panel: "
            + next(
                (line.strip() for line in rollback_transcript.splitlines()
                 if line.strip().startswith("Domain change failed:")),
                rollback_transcript.strip()[-800:],
            ),
        )
        require(
            case_id,
            "CRITICAL: the Panel records this rename rewrote were not restored."
            not in rollback_transcript,
            "the rollback could not restore the Panel records: "
            f"{rollback_transcript.strip()[-800:]}",
        )

        restored = probe_json(
            case_id, "the identity after the rollback",
            product.host_script(domain_change_probe()),
        )
        require(
            case_id, (restored.get("journal") or {}).get("state") == "ROLLED_BACK",
            f"the rollback left the journal at "
            f"{(restored.get('journal') or {}).get('state')!r}",
        )
        require(case_id, restored.get("login_status") == 200,
                f"the Panel refused login after the rollback: {restored.get('login_status')!r}")
        require_domain_identity(case_id, "after the rollback,", restored, panel, reality)
        require(
            case_id,
            restored.get("default_user") == before.get("default_user")
            and restored.get("host_uuids") == before.get("host_uuids")
            and restored.get("profile_uuids") == before.get("profile_uuids")
            and restored.get("node_names") == before.get("node_names"),
            "the rollback changed identities, rights or duplicated records: "
            f"{restored.get('default_user')!r}/{restored.get('host_uuids')!r}",
        )
        restored_sub = restored.get("subscription") or {}
        before_sub = before.get("subscription") or {}
        require(
            case_id,
            restored_sub.get("status") == 200
            and restored_sub.get("sha256") == before_sub.get("sha256")
            and restored_sub.get("remarks") == before_sub.get("remarks")
            and int(restored_sub.get("unique_remarks") or 0) == int(restored_sub.get("entries") or 0),
            "the rollback did not restore the previous subscription bytes: "
            f"{before_sub!r} vs {restored_sub!r}",
        )
        recorded = json.dumps(restored.get("nodes") or []) + json.dumps(restored.get("hosts") or [])
        require(
            case_id, attempt_panel not in recorded and attempt_reality not in recorded,
            f"the rolled-back host still names the attempted domains: {recorded[:400]}",
        )
        require(
            case_id,
            refused_panel not in recorded and refused_reality not in recorded,
            f"the refused rename reached the host's records: {recorded[:400]}",
        )
        return {
            "panel_domain": restored.get("panel_domain"),
            "reality_domain": restored.get("reality_domain"),
            "hosts_restored": len(restored.get("hosts") or []),
            "profiles_restored": len(restored.get("server_names") or {}),
            "refusal_returncode": refused.returncode,
            "refusal_message": refusal.strip()[-200:],
            "rollback_returncode": rolled.get("returncode"),
            "journal_after_rollback": (restored.get("journal") or {}).get("state"),
            "snapshot": (restored.get("journal") or {}).get("snapshot_dir"),
            "user_links": "names the restored Panel domain",
            "login_after_rollback": restored.get("login_status"),
            "identity_rights_restored": True,
            "previous_subscription_restored": True,
            "no_duplicates": True,
        }
    finally:
        product.host_script(domain_change_cleanup_script(), timeout=DOMAIN_CHANGE_TIMEOUT_SECONDS)
        healed = product.host_script(domain_change_probe())
        try:
            facts = json.loads(healed.stdout or "")
        except json.JSONDecodeError:
            facts = {}
        if facts.get("login_status") != 200:
            product.context.evidence_text(
                "domain-change-cleanup.log",
                f"exit {healed.returncode}\nlogin {facts.get('login_status')!r}\n"
                f"journal {facts.get('journal')!r}\n"
                f"{(healed.stderr or '')[-2000:]}\n",
            )


CHANNEL_INTERRUPT_BODY = r"""
rm -f /tmp/gowave-e2e-interrupt.out /tmp/gowave-e2e-interrupt.err \
      /tmp/gowave-e2e-interrupt.recovery.out /tmp/gowave-e2e-interrupt.recovery.err \
      /tmp/gowave-e2e-interrupt.journal.json /tmp/gowave-e2e-interrupt.unit \
      /tmp/gowave-e2e-hold.err /root/gowave-e2e-hold.started
install -d -m 0755 /usr/local/sbin
cat > /usr/local/sbin/gowave-e2e-hold <<'HOLD'
#!/usr/bin/env bash
set -Eeuo pipefail
exec 2>>/tmp/gowave-e2e-hold.err
echo "hold entered in uid $(id -u)" >&2
: >/root/gowave-e2e-hold.started
# The operator is killed while the restarted Panel waits here. A restart of a
# healthy Panel commits within milliseconds, so a kill timed against the journal
# alone would usually land after the commit and prove nothing about an
# interrupted transaction.
exec sleep 120
HOLD
chmod 0755 /usr/local/sbin/gowave-e2e-hold
install -d -m 0755 /etc/systemd/system/gowave.service.d
cat > /etc/systemd/system/gowave.service.d/99-e2e-hold.conf <<'UNIT'
[Service]
# `+` runs the hook with the manager's own privileges, as the sabotage hook does:
# holding the start must not depend on the gowave user's sandbox.
ExecStartPre=+/usr/local/sbin/gowave-e2e-hold
UNIT
systemctl daemon-reload
configured=$(systemctl show gowave.service -p ExecStartPre | tr '\n' ' ')

setsid bash "$repo/gowave-auto.sh" channel dev \
    >/tmp/gowave-e2e-interrupt.out 2>/tmp/gowave-e2e-interrupt.err &
operator=$!
echo "$operator" >/tmp/gowave-e2e-interrupt.pid

started=$SECONDS
deadline=$((SECONDS + 120))
hold_started=0
observed_state=""
observed_channel=""
while (( SECONDS < deadline )); do
    if [[ -e /root/gowave-e2e-hold.started ]]; then
        hold_started=1
    fi
    observed_channel=$(sed -n 's/^GOWAVE_CHANNEL=//p' /opt/gowave/.env 2>/dev/null | head -n 1 || true)
    observed_state=$(python3 - <<'PY' || true
import json
try:
    with open("/var/lib/gowave-auto-nginx/recovery/journal.json", encoding="utf-8") as handle:
        print(json.load(handle).get("state", ""))
except (OSError, ValueError):
    print("")
PY
)
    if (( hold_started == 1 )) && [[ "$observed_state" == "APPLYING" && "$observed_channel" == "dev" ]]; then
        break
    fi
    sleep 0.2
done
waited=$((SECONDS - started))
systemctl show gowave.service -p ActiveState -p SubState -p MainPID \
    >/tmp/gowave-e2e-interrupt.unit 2>&1 || true
cp /var/lib/gowave-auto-nginx/recovery/journal.json /tmp/gowave-e2e-interrupt.journal.json 2>/dev/null || true

# The process group, not only the leader: `channel` is one shell, but a signal sent
# to the leader alone would leave a `systemctl` child of it running.
kill -9 -- "-$operator" 2>/dev/null || true
for _ in $(seq 1 50); do
    kill -0 "$operator" 2>/dev/null || break
    sleep 0.1
done
operator_alive=0
if kill -0 "$operator" 2>/dev/null; then
    operator_alive=1
fi
set +e
wait "$operator" 2>/dev/null
operator_exit=$?
set -e

# Disarm the hold before the product's own recovery restarts the Panel: a hook
# left in place would hold that restart the same way and blame the product for
# this sleep. Stopping the unit is also what ends the held ExecStartPre.
rm -f /etc/systemd/system/gowave.service.d/99-e2e-hold.conf /usr/local/sbin/gowave-e2e-hold
systemctl daemon-reload
systemctl stop gowave.service >/dev/null 2>&1 || true
systemctl reset-failed gowave.service >/dev/null 2>&1 || true

journal_valid=0
if python3 "$repo/modules/recovery.py" --validate-journal \
        /var/lib/gowave-auto-nginx/recovery/journal.json >/dev/null 2>&1; then
    journal_valid=1
fi
# The killed operator died holding fd 9; an OS flock is released with the process,
# so a fresh invocation must be able to take it. A surviving lease file is reported
# with its holder, because a lease naming a dead pid is refused by the product.
lock_free=0
if flock -n /run/lock/gowave-managed-mutation.lock true >/dev/null 2>&1; then
    lock_free=1
fi

set +e
bash "$repo/gowave-auto.sh" recover --boot-files \
    >/tmp/gowave-e2e-interrupt.recovery.out 2>/tmp/gowave-e2e-interrupt.recovery.err
recovery_rc=$?
set -e

OPERATOR_PID="$operator" OPERATOR_ALIVE="$operator_alive" OPERATOR_EXIT="$operator_exit" \
HOLD_STARTED="$hold_started" WAITED="$waited" OBSERVED_STATE="$observed_state" \
OBSERVED_CHANNEL="$observed_channel" CONFIGURED="$configured" \
JOURNAL_VALID="$journal_valid" LOCK_FREE="$lock_free" RECOVERY_RC="$recovery_rc" \
python3 - <<'PY'
import json, os, urllib.request


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()[-4000:]
    except OSError:
        return ""


def journal(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


unit = {}
for line in read("/tmp/gowave-e2e-interrupt.unit").splitlines():
    key, _, value = line.partition("=")
    if key.strip():
        unit[key.strip()] = value.strip()

lease = {}
try:
    with open("/run/lock/gowave-mutation-lease.json", encoding="utf-8") as handle:
        lease = json.load(handle)
except (OSError, ValueError):
    lease = {}

holder_alive = None
holder = lease.get("holder_pid")
if isinstance(holder, int) and holder > 0:
    try:
        os.kill(holder, 0)
        holder_alive = True
    except OSError:
        holder_alive = False

health = None
try:
    with urllib.request.urlopen(
        "http://127.0.0.1:3000/api/system/health", timeout=5
    ) as response:
        health = response.status
except Exception as error:  # noqa: BLE001 - the probe reports, the case decides
    health = type(error).__name__ + ": " + str(error)

switch_output = read("/tmp/gowave-e2e-interrupt.out") + read("/tmp/gowave-e2e-interrupt.err")
print(json.dumps({
    "operator_pid": int(os.environ["OPERATOR_PID"]),
    "operator_alive": os.environ["OPERATOR_ALIVE"] == "1",
    "operator_exit": int(os.environ["OPERATOR_EXIT"]),
    "hold_started": os.environ["HOLD_STARTED"] == "1",
    "waited_seconds": int(os.environ["WAITED"]),
    "observed_journal_state": os.environ.get("OBSERVED_STATE", ""),
    "observed_channel": os.environ.get("OBSERVED_CHANNEL", ""),
    "configured": os.environ.get("CONFIGURED", ""),
    "journal_at_kill": journal("/tmp/gowave-e2e-interrupt.journal.json"),
    "journal_valid": os.environ["JOURNAL_VALID"] == "1",
    "lock_free": os.environ["LOCK_FREE"] == "1",
    "lease": lease,
    "lease_holder_alive": holder_alive,
    "unit_at_kill": unit,
    "switch_stdout": read("/tmp/gowave-e2e-interrupt.out"),
    "switch_stderr": read("/tmp/gowave-e2e-interrupt.err"),
    "switch_reported_success": "Switched to channel 'dev' successfully." in switch_output,
    "recovery_returncode": int(os.environ["RECOVERY_RC"]),
    "recovery_output": read("/tmp/gowave-e2e-interrupt.recovery.out")
    + read("/tmp/gowave-e2e-interrupt.recovery.err"),
    "journal_after_recovery": journal("/var/lib/gowave-auto-nginx/recovery/journal.json"),
    "health": health,
}, sort_keys=True))
PY
"""


def channel_interrupt_script() -> str:
    """Run the real switch, then kill the operator inside its APPLYING state.

    Everything happens in one payload because the kill needs the process group the
    operator was started in: the entrypoint would otherwise be describing a
    background pid to a second, unrelated shell. The hold hook is armed before the
    switch starts, so the restart's ExecStartPre blocks and the transaction provably
    stays at APPLYING until the SIGKILL lands.
    """
    return (
        "set -Eeuo pipefail\n"
        "umask 077\n"
        f"repo={shlex.quote(topology.REPO_IN_CONTAINER)}\n"
        f"{CHANNEL_INTERRUPT_BODY.strip()}\n"
    )


def channel_interrupt_cleanup_script() -> str:
    """Disarm the hold and let the product recover, even when the case has failed.

    Cleanup runs after the case and after an exception, so a failure between the
    kill and the recovery cannot leave the hold armed, the Panel stopped, or an
    operator still running for every later case to measure. The healer is the
    product's own `recover --boot-files`, not a harness restore.
    """
    return f"""set -Eeuo pipefail
pid=$(cat {shlex.quote(CHANNEL_INTERRUPT_PID)} 2>/dev/null || true)
rm -f {shlex.quote(CHANNEL_HOLD_UNIT)} {shlex.quote(CHANNEL_HOLD_EXEC)} \
{shlex.quote(CHANNEL_HOLD_MARKER)} {shlex.quote(CHANNEL_INTERRUPT_PID)}
systemctl daemon-reload
if [[ -n "$pid" ]] && ps -o args= -p "$pid" 2>/dev/null | grep -q 'gowave-auto.sh channel'; then
    kill -9 -- "-$pid" 2>/dev/null || true
fi
systemctl stop gowave.service >/dev/null 2>&1 || true
systemctl reset-failed gowave.service >/dev/null 2>&1 || true
state=$(python3 - <<'PY' || true
import json
try:
    with open("/var/lib/gowave-auto-nginx/recovery/journal.json", encoding="utf-8") as handle:
        print(json.load(handle).get("state", ""))
except (OSError, ValueError):
    print("")
PY
)
if [[ -n "$state" && "$state" != "ROLLED_BACK" && "$state" != "COMMITTED" ]]; then
    bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh recover --boot-files || true
fi
systemctl start gowave.service >/dev/null 2>&1 || true
systemctl is-active gowave.service || true
"""


def case_operator_interrupt(product: AioProduct) -> Dict[str, Any]:
    """AIO-INTERRUPT: the operator is killed mid-switch and the product recovers.

    `switch_channel` snapshots the tree, records APPLYING, rewrites the channel and
    restarts the Panel; only then does it commit. This case kills the operator's
    process group inside that window, with the restart held by a one-shot
    ExecStartPre hook so the kill lands at APPLYING rather than racing the commit.

    What the interruption leaves is read from the product's own side: the operator
    is dead, its journal is schema-valid and still names the in-progress
    transaction with the snapshot it took, the mutation lock it held is free, and
    the switch never printed the success line it did not earn. The documented
    recovery entrypoint `recover --boot-files` must then roll back that very
    snapshot, restore the pre-switch tree and leave an active Panel serving the
    same clients — the "subsequent supported retry or rollback" half of the
    scenario. The snapshot tree is compared against the pre-switch state, so a
    journal that names a snapshot the switch never finished taking is refused.
    """
    host = product.require_installed()
    product.subscription_payloads(CHANNEL_INTERRUPT_CASE_ID)
    before = channel_state(product, CHANNEL_INTERRUPT_CASE_ID)
    require(
        CHANNEL_INTERRUPT_CASE_ID,
        before.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
        f"the host is on channel {before.get('environment', {}).get('GOWAVE_CHANNEL')!r}, so "
        "interrupting a stable-to-dev switch would interrupt a different transition",
    )
    captured = channel_client_surface(product, CHANNEL_INTERRUPT_CASE_ID, "capture")
    require(
        CHANNEL_INTERRUPT_CASE_ID,
        captured.get("readback_status") == 200 and captured.get("short_uuid_length"),
        "the Panel served no default client before the interrupt, so a restored database "
        f"would have nothing to prove: {captured!r}",
    )
    try:
        interrupted = probe_json(
            CHANNEL_INTERRUPT_CASE_ID, "the interrupted channel switch",
            product.host_script(channel_interrupt_script(), timeout=CHANNEL_TIMEOUT_SECONDS),
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            CHANNEL_HOLD_EXEC in (interrupted.get("configured") or ""),
            "the ExecStartPre hold never reached the unit, so the switch was not interrupted "
            f"in APPLYING: configured as {(interrupted.get('configured') or '').strip()!r}",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("hold_started") is True,
            "the restarted Panel never reached the hold hook, so the operator was not "
            "interrupted inside a running transaction",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            interrupted.get("observed_journal_state") == "APPLYING"
            and interrupted.get("observed_channel") == "dev",
            "the operator was not interrupted after taking the snapshot and rewriting the "
            f"channel: journal {interrupted.get('observed_journal_state')!r}, environment "
            f"{interrupted.get('observed_channel')!r}, after "
            f"{interrupted.get('waited_seconds')!r}s",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            interrupted.get("operator_exit") == -9 or interrupted.get("operator_exit") == 137,
            f"the operator exited {interrupted.get('operator_exit')!r} instead of dying from "
            "SIGKILL, so the state left behind is not the one an interruption produces",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("operator_alive") is False,
            "the operator process survived the SIGKILL and is still mutating the host",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("switch_reported_success") is False,
            "the interrupted switch printed its success line, so it committed before the "
            "kill and the case measured a completed transition",
        )

        journal_at_kill = interrupted.get("journal_at_kill") or {}
        require(
            CHANNEL_INTERRUPT_CASE_ID, journal_at_kill.get("state") == "APPLYING",
            f"the killed operator left the journal at {journal_at_kill.get('state')!r} instead "
            "of the documented in-progress state APPLYING",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("journal_valid") is True,
            "the journal the interrupted operator left does not pass the product's own "
            "--validate-journal, so boot recovery would refuse it",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("lock_free") is True,
            "the mutation lock stayed held after the operator died, so every later "
            "invocation would refuse to run",
        )
        lease = interrupted.get("lease") or {}
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            not lease or interrupted.get("lease_holder_alive") is False,
            f"the lease file names a live holder after the operator died: {lease!r}",
        )

        require(
            CHANNEL_INTERRUPT_CASE_ID, interrupted.get("recovery_returncode") == 0,
            "`gowave-auto.sh recover --boot-files` exited "
            f"{interrupted.get('recovery_returncode')!r} on the interrupted transaction: "
            f"{(interrupted.get('recovery_output') or '').strip()[-800:]}",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            "Interrupted transaction rolled back successfully."
            in (interrupted.get("recovery_output") or ""),
            "the recovery command did not report a completed rollback: "
            f"{(interrupted.get('recovery_output') or '').strip()[-800:]}",
        )
        recovery_journal = interrupted.get("journal_after_recovery") or {}
        require(
            CHANNEL_INTERRUPT_CASE_ID, recovery_journal.get("state") == "ROLLED_BACK",
            f"the recovery left the journal at {recovery_journal.get('state')!r} instead of "
            "ROLLED_BACK",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            recovery_journal.get("snapshot_dir") == journal_at_kill.get("snapshot_dir"),
            "the recovery rolled back a different transaction: it names "
            f"{recovery_journal.get('snapshot_dir')!r}, the interrupted operator took "
            f"{journal_at_kill.get('snapshot_dir')!r}",
        )

        after = channel_state(product, CHANNEL_INTERRUPT_CASE_ID)
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            after.get("environment", {}).get("GOWAVE_CHANNEL") == "stable",
            "the recovery did not restore the pre-switch channel in /opt/gowave/.env",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID,
            after.get("database", {}).get("integrity") == "ok",
            f"the recovered database does not pass integrity_check: "
            f"{after.get('database', {}).get('integrity')!r}",
        )
        snapshot_name = (journal_at_kill.get("snapshot_dir") or "").rsplit("/", 1)[-1]
        require(
            CHANNEL_INTERRUPT_CASE_ID, bool(snapshot_name),
            f"the interrupted journal names no snapshot directory: {journal_at_kill!r}",
        )
        snapshot = channel_state(
            product, CHANNEL_INTERRUPT_CASE_ID, base=f"{CHANNEL_RECOVERY_ROOT}/{snapshot_name}",
        )
        require_channel_snapshot(
            CHANNEL_INTERRUPT_CASE_ID, before, snapshot,
            f"{CHANNEL_RECOVERY_ROOT}/{snapshot_name}",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, after.get("unit", {}).get("ActiveState") == "active",
            f"gowave.service is {after.get('unit', {}).get('ActiveState')!r} after the recovery",
        )
        health = wait_for_channel_health(product, CHANNEL_INTERRUPT_CASE_ID)
        require(
            CHANNEL_INTERRUPT_CASE_ID, health == "200",
            f"the Panel health route answered {health!r} after the recovery",
        )
        require_panel_login(product, CHANNEL_INTERRUPT_CASE_ID, "after the interrupted switch recovery")
        surface = channel_client_surface(product, CHANNEL_INTERRUPT_CASE_ID, "verify")
        require(
            CHANNEL_INTERRUPT_CASE_ID, surface.get("inventory_identical") is True,
            f"the recovered database serves {surface.get('users')!r} clients instead of the "
            f"{surface.get('users_captured')!r} it held before the interrupt",
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, surface.get("user_present") is True,
            "the client the host served before the interrupt is missing from the recovered "
            "inventory",
        )
        changed = sorted(
            name for name, identical in (surface.get("representations_identical") or {}).items()
            if not identical
        )
        require(
            CHANNEL_INTERRUPT_CASE_ID, not changed,
            f"the recovered database serves different bytes for {', '.join(changed)}: "
            f"{surface.get('representations')!r}",
        )
        # Both engines are read after the recovery: a Panel that answers its health
        # route but no longer carries a payload would satisfy every file comparison.
        traffic = require_channel_traffic(product, CHANNEL_INTERRUPT_CASE_ID, host)
        # The case's own facts are written beside the verdict: the observation that
        # the kill landed at APPLYING, the journal on both sides of the recovery and
        # the lease left behind. A PASS that only says "PASS" cannot be audited.
        product.context.evidence_text(
            "channel-interrupt.json",
            json.dumps(
                {
                    "interrupted": interrupted,
                    "journal_at_kill": journal_at_kill,
                    "journal_after_recovery": recovery_journal,
                },
                indent=2, sort_keys=True,
            ),
        )
        return {
            "interrupted_state": interrupted.get("observed_journal_state"),
            "waited_seconds": interrupted.get("waited_seconds"),
            "operator_exit": interrupted.get("operator_exit"),
            "mutation_lock_free": interrupted.get("lock_free"),
            "journal_state_at_kill": journal_at_kill.get("state"),
            "snapshot": snapshot_name,
            "recovery_returncode": interrupted.get("recovery_returncode"),
            "journal_state": recovery_journal.get("state"),
            "channel_after": after.get("environment", {}).get("GOWAVE_CHANNEL"),
            "unit_state": after.get("unit", {}).get("ActiveState"),
            "health": health,
            "clients_served": surface.get("users"),
            "transfer_count": traffic.get("transfer_count"),
            "source_ips": ",".join(traffic.get("source_ips") or []),
            "login_after_recovery": True,
        }
    finally:
        healing = product.host_script(
            channel_interrupt_cleanup_script(), timeout=CHANNEL_TIMEOUT_SECONDS,
        )
        healed = channel_state(product, CHANNEL_INTERRUPT_CASE_ID)
        if healing.returncode != 0 or healed.get("unit", {}).get("ActiveState") != "active":
            product.context.evidence_text(
                "channel-interrupt-cleanup.log",
                f"exit {healing.returncode}\n{(healing.stdout or '')[-2000:]}\n"
                f"{(healing.stderr or '')[-4000:]}\nunit {healed.get('unit')!r}",
            )


VERIFIED_ARTIFACT_FETCH_CASE_ID = "VERIFIED-ARTIFACT-FETCH"
PINNED_INSTALLER_HOSTS_CASE_ID = "PINNED-INSTALLER-HOSTS"
HOSTS_BLOCK_QUOTE_CASE_ID = "HOSTS-BLOCK-QUOTE"
HOSTS_BLOCK_ROUNDTRIP_CASE_ID = "HOSTS-BLOCK-ROUNDTRIP"
PANEL_ASSET_VERIFICATION_CASE_ID = "PANEL-ASSET-VERIFICATION"
FAIL_STEP_CASE_ID = "FAIL-STEP"


#: The checks VERIFIED-ARTIFACT-FETCH runs, in the order it runs them.
ARTIFACT_FETCH_GROUPS = (
    "fall_through_404",
    "terminal_mismatch",
    "no_host_fails",
    "atomic_replace",
    "unusable_digest_refused",
    "missing_host_list_refused",
)

#: The properties PANEL-ASSET-VERIFICATION observes.
PANEL_ASSET_GROUPS = (
    "mismatch_aborts",
    "binary_not_left",
    "single_url_requested",
    "no_release_api_fallback",
)


def _artifact_fetch_facts(passed: Sequence[str]) -> Dict[str, Any]:
    """The verdicts VERIFIED-ARTIFACT-FETCH publishes, from the groups that ran.

    A literal mapping: the catalog reads a driver's evidence keys from the source,
    so a computed one would publish six facts the entry could not name. Each value
    is membership in `passed`, and the count is how many groups that is.
    """
    return {
        "tests_passed": len(passed),
        "fall_through_404": "fall_through_404" in passed,
        "terminal_mismatch": "terminal_mismatch" in passed,
        "no_host_fails": "no_host_fails" in passed,
        "atomic_replace": "atomic_replace" in passed,
        "unusable_digest_refused": "unusable_digest_refused" in passed,
        "missing_host_list_refused": "missing_host_list_refused" in passed,
    }


def _panel_asset_facts(passed: Sequence[str]) -> Dict[str, Any]:
    """The verdicts PANEL-ASSET-VERIFICATION publishes, from the groups that ran."""
    return {
        "mismatch_aborts": "mismatch_aborts" in passed,
        "binary_not_left": "binary_not_left" in passed,
        "single_url_requested": "single_url_requested" in passed,
        "no_release_api_fallback": "no_release_api_fallback" in passed,
    }


def case_verified_artifact_fetch(product: AioProduct) -> Dict[str, Any]:
    """``VERIFIED-ARTIFACT-FETCH``: the verified artifact chain fetches from ordered hosts,
    verifies the digest before atomic rename, and stops on mismatch without fall-through.

    The artifact helper `fetch_verified_artifact` is sourced and driven against a local
    HTTP fixture that answers the first URL with a 404, the second with the correct
    bytes, and a third with a mismatched payload. The case asserts fall-through on 404,
    successful verification and atomic replace on the second, and terminal mismatch
    refusal without trying the third host.
    """
    import hashlib
    import http.server
    import tempfile
    import threading
    import shlex
    import subprocess
    from pathlib import Path

    payload = b"the pinned artifact bytes\n"
    digest = hashlib.sha256(payload).hexdigest()

    class FixtureServer:
        def __init__(self, routes):
            self.routes = dict(routes)
            self.requests = []
            routes = self.routes
            requests = self.requests

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    requests.append(self.path)
                    body = routes.get(self.path)
                    if body is None:
                        self.send_error(404)
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *_args):
                    pass

            self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

        def __enter__(self):
            self._thread.start()
            self.base = f"http://127.0.0.1:{self._httpd.server_address[1]}"
            return self

        def __exit__(self, *_exc):
            self._httpd.shutdown()
            self._httpd.server_close()
            self._thread.join(timeout=10)
            return False

        def url(self, path):
            return self.base + path

    passed: List[str] = []

    # Test 1: fall-through on 404
    with tempfile.TemporaryDirectory() as tmpdir, FixtureServer({"/second": payload}) as server:
        dest = Path(tmpdir) / "artifact.bin"
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            *(shlex.quote(server.url(p)) for p in ["/first", "/second"]),
            shlex.quote(digest),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 0,
            f"fall-through on 404 failed: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            dest.read_bytes() == payload,
            "artifact bytes do not match expected payload",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            server.requests == ["/first", "/second"],
            f"expected requests [/first, /second], got {server.requests}",
        )

    passed.append("fall_through_404")

    # Test 2: terminal mismatch without fall-through
    mismatched = b"different bytes\n"
    with tempfile.TemporaryDirectory() as tmpdir, FixtureServer({"/first": mismatched, "/second": payload}) as server:
        dest = Path(tmpdir) / "artifact.bin"
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            *(shlex.quote(server.url(p)) for p in ["/first", "/second"]),
            shlex.quote(digest),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 2,
            f"mismatch should be terminal: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            server.requests == ["/first"],
            f"mismatch must not fall through, got {server.requests}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            not dest.exists(),
            "mismatched download must not be left behind",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            "SHA256 mismatch" in result.stderr,
            "error message must mention SHA256 mismatch",
        )

    passed.append("terminal_mismatch")

    # Test 3: no host delivering leaves nothing
    with tempfile.TemporaryDirectory() as tmpdir, FixtureServer({}) as server:
        dest = Path(tmpdir) / "artifact.bin"
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            *(shlex.quote(server.url(p)) for p in ["/first", "/second"]),
            shlex.quote(digest),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 1,
            f"no host should fail: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            server.requests == ["/first", "/second"],
            f"both hosts should be tried, got {server.requests}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            not dest.exists(),
            "no artifact should be left behind",
        )

    passed.append("no_host_fails")

    # Test 4: atomic replace - destination is replaced only after verification
    with tempfile.TemporaryDirectory() as tmpdir, FixtureServer({"/only": payload}) as server:
        dest = Path(tmpdir) / "artifact.bin"
        dest.write_bytes(b"previous content\n")
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            shlex.quote(server.url("/only")),
            shlex.quote(digest),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 0,
            f"atomic replace failed: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            dest.read_bytes() == payload,
            "destination must be replaced with verified content",
        )

    passed.append("atomic_replace")

    # Test 5: unusable digest refused before any download
    with tempfile.TemporaryDirectory() as tmpdir, FixtureServer({"/only": payload}) as server:
        dest = Path(tmpdir) / "artifact.bin"
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            shlex.quote(server.url("/only")),
            shlex.quote("not-a-digest"),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 2,
            f"unusable digest should be refused: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            server.requests == [],
            "no download for unusable digest",
        )

    passed.append("unusable_digest_refused")

    # Test 6: missing host list refused
    with tempfile.TemporaryDirectory() as tmpdir:
        dest = Path(tmpdir) / "artifact.bin"
        command = " ".join([
            f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
            "fetch_verified_artifact",
            shlex.quote(str(dest)),
            shlex.quote("artifact"),
            shlex.quote(digest),
        ])
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=120)
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            result.returncode == 1,
            f"missing host list should be refused: {result.stderr}",
        )
        require(
            VERIFIED_ARTIFACT_FETCH_CASE_ID,
            "no source host" in result.stderr,
            "error must mention missing host list",
        )

    passed.append("missing_host_list_refused")

    # The observed groups are handed to a helper that returns a literal mapping:
    # the catalog reads a driver's evidence keys through exactly this shape (one
    # `evidence =` assignment that a helper builds, returned as `evidence`).
    evidence = _artifact_fetch_facts(passed)
    return evidence


def installer_pin(product: AioProduct) -> Dict[str, str]:
    """The installer pin the product itself resolves, read from its one table.

    The case used to inject a commit literal of its own through
    ``GOWAVE_NODE_INSTALLER_COMMIT`` and compare the URL against that same
    literal, so a pin bumped in the product went unnoticed: the fixture answered
    its own question. The expectation now comes from the table the product, the
    streamed Node script and this harness all read, so a product pin and the
    harness cannot disagree.
    """
    import re
    from pathlib import Path

    table = Path(product.repo) / "modules" / "node_installer_pin.sh"
    text = table.read_text(encoding="utf-8")
    commit = re.search(r'^GOWAVE_NODE_INSTALLER_PIN_COMMIT="?([0-9a-f]{40})"?\s*$', text, re.MULTILINE)
    digest = re.search(r'^GOWAVE_NODE_INSTALLER_PIN_SHA256="?([0-9a-f]{64})"?\s*$', text, re.MULTILINE)
    require(
        PINNED_INSTALLER_HOSTS_CASE_ID,
        commit is not None and digest is not None,
        f"the installer pin table names no commit and digest: {table}",
    )
    return {"commit": commit.group(1), "sha256": digest.group(1)}


def case_pinned_installer_hosts(product: AioProduct) -> Dict[str, Any]:
    """``PINNED-INSTALLER-HOSTS``: the pinned Node installer URL order is GitHub first,
    then jsDelivr.

    The `pinned_node_installer_urls` function is sourced with no pin in the
    environment — the product resolves its own default — and its output is
    compared against the URLs of the commit the product's pin table names.
    """
    import os
    import shlex
    import subprocess

    commit = installer_pin(product)["commit"]
    env = os.environ.copy()
    # The product's own default must answer, so the case cannot hand it the
    # value it later compares against.
    env.pop("GOWAVE_NODE_INSTALLER_COMMIT", None)
    env.pop("GOWAVE_NODE_INSTALLER_SHA256", None)

    command = f"source {shlex.quote(str(product.repo / 'modules' / 'node.sh'))} && pinned_node_installer_urls"
    result = subprocess.run(
        ["bash", "-c", command],
        capture_output=True, text=True, env=env, timeout=60,
    )

    require(
        PINNED_INSTALLER_HOSTS_CASE_ID,
        result.returncode == 0,
        f"pinned_node_installer_urls failed: {result.stderr}",
    )

    urls = result.stdout.split()
    expected = [
        f"https://raw.githubusercontent.com/aaaSaZaN/gowave-node/{commit}/install.sh",
        f"https://cdn.jsdelivr.net/gh/aaaSaZaN/gowave-node@{commit}/install.sh",
    ]

    require(
        PINNED_INSTALLER_HOSTS_CASE_ID,
        urls == expected,
        f"URL order mismatch: got {urls}, expected {expected}",
    )

    return {
        "urls": urls,
        "github_first": urls[0].startswith("https://raw.githubusercontent.com/"),
        "jsdelivr_second": urls[1].startswith("https://cdn.jsdelivr.net/"),
    }


def case_hosts_block_quote(product: AioProduct) -> Dict[str, Any]:
    """``HOSTS-BLOCK-QUOTE``: a value with a quote stays a value in the hosts report.

    The real hosts-block script runs in the installed container over a real
    temporary hosts file with an address and host containing a quote, a
    backslash and a newline. The report is decoded from its structured fields
    and both values must come back verbatim.
    """
    host = product.require_installed()
    facts = hostile_value_facts(
        product.podman, host.target_name, HOSTS_BLOCK_QUOTE_CASE_ID,
    )
    require(
        HOSTS_BLOCK_QUOTE_CASE_ID,
        facts["hostile_address_verbatim"] and facts["hostile_host_verbatim"],
        "a quoted address or host did not come back as the value that was supplied",
    )
    return {
        "hostile_address_verbatim": facts["hostile_address_verbatim"],
        "hostile_host_verbatim": facts["hostile_host_verbatim"],
        "hostile_payload_roundtrip": facts["hostile_payload_roundtrip"],
        "hostile_hosts_file_written": facts["hostile_hosts_file_written"],
    }


def case_hosts_block_roundtrip(product: AioProduct) -> Dict[str, Any]:
    """``HOSTS-BLOCK-ROUNDTRIP``: the serialized payload round-trips through JSON.

    The same real hosts-block run supplies an address and host with a quote, a
    backslash and a newline; the decoded payload must serialize with a JSON
    encoder and deserialize to the identical values, and both must have reached
    the real hosts file.
    """
    host = product.require_installed()
    facts = hostile_value_facts(
        product.podman, host.target_name, HOSTS_BLOCK_ROUNDTRIP_CASE_ID,
    )
    require(
        HOSTS_BLOCK_ROUNDTRIP_CASE_ID,
        facts["hostile_payload_roundtrip"] and facts["hostile_hosts_file_written"],
        "the hostile payload did not round-trip through the JSON encoder or reach the hosts file",
    )
    return {
        "hostile_address_verbatim": facts["hostile_address_verbatim"],
        "hostile_host_verbatim": facts["hostile_host_verbatim"],
        "hostile_payload_roundtrip": facts["hostile_payload_roundtrip"],
        "hostile_hosts_file_written": facts["hostile_hosts_file_written"],
    }


def case_panel_asset_verification(product: AioProduct) -> Dict[str, Any]:
    """``PANEL-ASSET-VERIFICATION``: the panel release asset transfer requires SHA256SUMS
    and a mismatched asset aborts without falling through.

    The product's ``download_panel_release`` reads the supplied SHA256SUMS and a
    supplied binary from real files on disk; the mismatched binary aborts the
    transfer before anything is installed. The no-fallthrough clause is driven
    through the real ``fetch_verified_artifact`` helper and real curl against a
    local HTTP server answering the first URL with different bytes and the
    second with the expected ones: the mismatch must stop at the first URL.
    """
    import hashlib
    import http.server
    import os
    import shlex
    import subprocess
    import tempfile
    import threading
    from pathlib import Path

    passed: List[str] = []

    class LocalServer:
        def __init__(self, routes):
            self.routes = dict(routes)
            self.requests = []
            routes_ref, requests_ref = self.routes, self.requests

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    requests_ref.append(self.path)
                    body = routes_ref.get(self.path)
                    if body is None:
                        self.send_error(404)
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *_args):
                    pass

            self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

        def __enter__(self):
            self._thread.start()
            self.base = f"http://127.0.0.1:{self._httpd.server_address[1]}"
            return self

        def __exit__(self, *_exc):
            self._httpd.shutdown()
            self._httpd.server_close()
            self._thread.join(timeout=10)
            return False

        def url(self, path):
            return self.base + path

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        target_dir = tmp / "opt_gowave"
        arch_result = subprocess.run(
            ["bash", "-c", f'source "{product.repo / "modules" / "panel.sh"}" && detect_arch'],
            capture_output=True, text=True, timeout=60,
        )
        arch = arch_result.stdout.strip()

        wrong = tmp / "another-release.bin"
        wrong.write_bytes(b"another release's bytes\n")
        sums = tmp / "SHA256SUMS"
        sums.write_text(
            f"{'0' * 64}  gowave-linux-{arch}\n"
            f"{'0' * 64}  gowave-frontend.tar.gz\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["GOWAVE_SHA256SUMS"] = str(sums)
        env["GOWAVE_PANEL_BINARY"] = str(wrong)
        env.pop("GOWAVE_FRONTEND_ARCHIVE", None)

        command = (
            f'source "{product.repo / "modules" / "panel.sh"}" && '
            f'download_panel_release "{target_dir}" v9.9.9'
        )
        result = subprocess.run(
            ["bash", "-c", command], capture_output=True, text=True, env=env, timeout=120,
        )
        require(
            PANEL_ASSET_VERIFICATION_CASE_ID,
            result.returncode != 0,
            "mismatched asset must abort the transfer",
        )
        require(
            PANEL_ASSET_VERIFICATION_CASE_ID,
            "Checksum mismatch" in result.stderr,
            f"error must mention checksum mismatch: {result.stderr[-400:]!r}",
        )
        require(
            PANEL_ASSET_VERIFICATION_CASE_ID,
            not (target_dir / "gowave-server").exists(),
            "binary must not be left behind after mismatch",
        )
        passed.append("mismatch_aborts")
        passed.append("binary_not_left")

        payload = b"verified release bytes\n"
        digest = hashlib.sha256(payload).hexdigest()
        with LocalServer({"/first": wrong.read_bytes(), "/second": payload}) as server:
            dest = tmp / "verified.bin"
            fetch_command = " ".join([
                f"source {shlex.quote(str(product.repo / 'modules' / 'artifact.sh'))} &&",
                "fetch_verified_artifact",
                shlex.quote(str(dest)),
                shlex.quote("gowave-linux-" + arch),
                shlex.quote(server.url("/first")),
                shlex.quote(server.url("/second")),
                shlex.quote(digest),
            ])
            fetched = subprocess.run(
                ["bash", "-c", fetch_command], capture_output=True, text=True, timeout=120,
            )
            require(
                PANEL_ASSET_VERIFICATION_CASE_ID,
                fetched.returncode == 2,
                f"a mismatched panel asset must be terminal, got {fetched.returncode}: "
                f"{fetched.stderr[-400:]!r}",
            )
            require(
                PANEL_ASSET_VERIFICATION_CASE_ID,
                server.requests == ["/first"],
                f"a mismatch must abort instead of trying the next URL, got {server.requests}",
            )
            require(
                PANEL_ASSET_VERIFICATION_CASE_ID,
                not dest.exists(),
                "mismatched download must not be left behind",
            )
            require(
                PANEL_ASSET_VERIFICATION_CASE_ID,
                "SHA256 mismatch" in fetched.stderr,
                "the refusal must name the digest mismatch",
            )
            require(
                PANEL_ASSET_VERIFICATION_CASE_ID,
                not any("api.github.com" in url for url in server.requests),
                "a digest mismatch must not fall back to the release API",
            )
        passed.append("single_url_requested")
        passed.append("no_release_api_fallback")

    evidence = _panel_asset_facts(passed)
    return evidence


def case_fail_step(product: AioProduct) -> Dict[str, Any]:
    """``FAIL-STEP``: a real installer step fails on an external refusal, prints a
    located failure with the step name, the failing command and its status, exactly
    once, and exits with that status.

    A disposable host gets an APT pin that forbids ``fail2ban``; the operator
    install then passes preflight and the early-tool bootstrap and fails inside
    ``install: prerequisites`` at the real ``apt-get install``. The report is the
    product's ERR trap with its real ``CURRENT_STEP`` and failing command. A
    control run sources the same product and lets a step succeed: the trap stays
    silent and the status stays zero.
    """
    import shlex
    import subprocess
    import tempfile
    from pathlib import Path
    from tools.podman_e2e import environment_gate

    topology = environment_gate._host_of(product, FAIL_STEP_CASE_ID)
    with tempfile.TemporaryDirectory(prefix="gowave-fail-step-") as directory:
        archive = Path(directory) / "product.tar.gz"
        subprocess.run(
            ["tar", "-C", str(REPO_ROOT), "-czf", str(archive),
             "gowave-auto.sh", "modules", "assets"],
            check=True, timeout=120,
        )
        with environment_gate._gate_host(product, FAIL_STEP_CASE_ID, "failstep") as gate:
            copied = gate.ssh.copy_to_remote(archive, "/tmp/product.tar.gz", timeout=120)
            require(FAIL_STEP_CASE_ID, copied.returncode == 0,
                    f"the product tree could not be copied: "
                    f"{(copied.stderr or copied.stdout or '')[-400:]}")
            prepared = gate.ssh.run(
                "set -Eeuo pipefail; rm -rf /tmp/gowave-product; "
                "mkdir -p /tmp/gowave-product; "
                "tar -C /tmp/gowave-product -xzf /tmp/product.tar.gz; "
                "rm -f /tmp/product.tar.gz; mkdir -p /etc/apt/preferences.d; "
                "printf 'Package: fail2ban\\nPin: version *\\nPin-Priority: -1\\n' "
                "> /etc/apt/preferences.d/99-gowave-fail-step",
                timeout=120,
            )
            require(FAIL_STEP_CASE_ID, prepared.returncode == 0,
                    f"the disposable host could not be prepared: "
                    f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
            install_command = (
                "cd /tmp/gowave-product && "
                "GOWAVE_ACME_SERVER='https://acme-v02.api.letsencrypt.org/directory' "
                "DEBIAN_FRONTEND=noninteractive bash /tmp/gowave-product/gowave-auto.sh install "
                + " ".join(shlex.quote(value) for value in (
                    topology.panel_domain, topology.reality_domain,
                    "failstep@testbed.internal",
                ))
            )
            result = gate.ssh.run(install_command, timeout=900)
            control = gate.ssh.run(
                "cd /tmp/gowave-product && bash -c 'source /tmp/gowave-product/gowave-auto.sh; "
                "CURRENT_STEP=\"ok-step\"; true; echo STEP_COMPLETED'",
                timeout=120,
            )
    report = result.stderr or ""
    require(FAIL_STEP_CASE_ID, result.returncode == 100,
            f"a failing apt step exited {result.returncode!r} instead of keeping its status: "
            f"stdout={result.stdout[-400:]!r}, stderr={report[-400:]!r}")
    require(FAIL_STEP_CASE_ID, 'step "install: prerequisites"' in report,
            f"the report does not name the step: stderr={report[-600:]!r}")
    require(FAIL_STEP_CASE_ID, 'running "DEBIAN_FRONTEND=noninteractive apt-get install' in report,
            f"the report does not name the failing command: {report[-600:]!r}")
    require(FAIL_STEP_CASE_ID, "(exit 100)" in report,
            f"the report does not name the status: {report[-600:]!r}")
    report_count = report.count('Error: step "')
    require(FAIL_STEP_CASE_ID, report_count == 1,
            f"the report was printed {report_count} times, so the handler re-entered itself")
    require(FAIL_STEP_CASE_ID, control.returncode == 0,
            f"a step that succeeded exited {control.returncode!r}: {control.stderr[-400:]!r}")
    require(FAIL_STEP_CASE_ID, "STEP_COMPLETED" in (control.stdout or ""),
            f"the control run did not reach its end: {control.stdout[-400:]!r}")
    require(FAIL_STEP_CASE_ID, "Error: step " not in (control.stderr or ""),
            f"a successful run printed a failure report: {control.stderr[-400:]!r}")
    return {
        "step_named": 'step "install: prerequisites"' in report,
        "command_named": 'running "DEBIAN_FRONTEND=noninteractive apt-get install' in report,
        "status_named": "(exit 100)" in report,
        "report_count": report_count,
        "exit_status": result.returncode,
        "silent_on_success": "Error: step " not in (control.stderr or ""),
    }


def cases(
    podman: Any, distribution: str = "ubuntu-24.04",
    vision: Optional[bool] = None,
    adopted: Optional[topology.AioTopology] = None, source_run_id: str = "",
    panel_version: Optional[str] = None,
    protocol_pack: Optional[int] = None,
) -> List[Case]:
    """The AIO suite: the install case plus every case that reuses its host.

    The data-plane cases are generated from the protocol/client matrix, so the
    selected Vision configuration decides their number (8 without the optional
    inbound, 10 with it) and no case id is written by hand.

    ``adopted`` is a kept run's host rebuilt from its setup record. It takes the
    place the install case would have filled, so every later case addresses the
    hosts that already exist; the install case itself stays declared (the suite is
    the same suite) and an adopting run refuses to select it.
    """
    product = AioProduct(
        podman, distribution, vision=vision, panel_version=panel_version,
        protocol_pack=protocol_pack,
    )
    if adopted is not None:
        product.adopt(adopted, source_run_id)
    data_plane = [
        (matrix.case_id(product.matrix, "aio", str(inbound["id"]), client), inbound, client)
        for inbound, client in matrix.tuples(product.matrix, product.protocol_pack)
    ]
    product.declare_data_plane([case_id for case_id, _inbound, _client in data_plane])
    from tools.podman_e2e import distribution_cases, fresh_install, login_guide, service_access
    suite = [
        Case(service_access.CASE_ID, 'aio', lambda context: service_access.lifecycle(context, distribution, panel_version),
             timeout_seconds=2100),
        Case(INSTALL_CASE_ID, "aio", lambda context: product.install(),
             timeout_seconds=INSTALL_TIMEOUT_SECONDS),
        Case(fresh_install.AIO_CASE_ID, "aio",
             lambda context: fresh_install.install_aio(context, distribution, panel_version),
             timeout_seconds=1800),
        Case(distribution_cases.CASE_ID, 'aio', lambda context: distribution_cases.case_runtime(product),
             timeout_seconds=distribution_cases.TIMEOUT_SECONDS),
        Case(distribution_cases.REFUSED_CASE_ID, 'aio', lambda context: distribution_cases.case_runtime_refused(product),
             timeout_seconds=distribution_cases.TIMEOUT_SECONDS),
        Case(distribution_cases.BOOTSTRAP_CASE_ID, 'aio', lambda context: distribution_cases.case_bootstrap(product),
             timeout_seconds=600),
        Case("AIO-PRESTART-WINDOW", "aio",
             lambda context: case_prestart_window(product, context),
             timeout_seconds=120),
        # The unreachable-address decision on the Panel host the menu offers:
        # the probe's verdict is replaced, the decision is the product's, and a
        # skip authorises no key and registers nothing.
        Case(unreachable.AIO_CASE_ID, "aio",
             lambda context: unreachable.case_unreachable_decision(product, unreachable.AIO_CASE_ID),
             timeout_seconds=unreachable.TIMEOUT_SECONDS),
        Case("AIO-PACKAGES", "aio", lambda context: case_packages(product), timeout_seconds=300),
        Case("AIO-04", "aio", lambda context: case_services(product), timeout_seconds=300),
        Case("AIO-06", "aio", lambda context: case_panel_policy(product), timeout_seconds=45),
        Case("AIO-01", "aio", lambda context: case_panel_ready(product), timeout_seconds=300),
        Case("AIO-03", "aio", lambda context: case_credentials(product), timeout_seconds=300),
        Case("AIO-05", "aio", lambda context: case_tls_and_identity(product), timeout_seconds=300),
        # The installer's own TLS/SNI probe is asked what decides its answer —
        # the per-run bundle, or no bundle and whatever the host trusts — before
        # any reload touches the tree this case reads it out of.
        Case(TLS_CA_CASE_ID, "aio", lambda context: case_tls_ca_bundle(product),
             timeout_seconds=TLS_CA_TIMEOUT_SECONDS),
        # The public certificate is read before the tree is reloaded, so a later
        # case's reload cannot be mistaken for a defect in what this one measured.
        Case(TLS_CASE_ID, "aio", lambda context: case_tls_surface(product),
             timeout_seconds=TLS_TIMEOUT_SECONDS),
        # The fixture resolver answers for every name the install and the renewal
        # trust, so what it publishes is measured before anything is asked to
        # rely on it; the case puts the installed zone back before it returns.
        Case(DNS_CASE_ID, "aio", lambda context: case_dns(product),
             timeout_seconds=DNS_CASE_TIMEOUT_SECONDS),
        # The configuration case only observes and reloads: it runs before any
        # traffic so a reload it caused can never be read as a data-plane fault.
        Case(NGX_CONFIG_CASE_ID, "aio", lambda context: case_nginx_config(product),
             timeout_seconds=NGX_CONFIG_TIMEOUT_SECONDS),
        # The cover only reads the public surface and reloads nothing, so it is
        # measured here, while no case has changed the tree or the lineage yet.
        Case(COVER_CASE_ID, "aio", lambda context: case_cover(product),
             timeout_seconds=COVER_TIMEOUT_SECONDS),
        # The Vision contour is read the same way: the running map and socket
        # table, then the delegated name over 443 and its fallback over the
        # loopback. Nothing here writes, so it stays with the other read-only
        # surfaces above the reload cases.
        Case(VISION_ROUTE_CASE_ID, "aio", lambda context: case_vision_route(product),
             timeout_seconds=VISION_ROUTE_TIMEOUT_SECONDS),
        # The renewal runs before any traffic for the same reason: it reloads
        # NGINX onto a fresh lineage, and a data-plane case must not be measured
        # across a reload this one caused.
        Case(ACME_CASE_ID, "aio", lambda context: case_acme_renewal(product),
             timeout_seconds=ACME_TIMEOUT_SECONDS),
        # The outage case renews twice more, so it also runs before any traffic:
        # each recovery reloads NGINX onto a fresh lineage.
        Case(ACME_OUTAGE_CASE_ID, "aio", lambda context: case_acme_outage(product),
             timeout_seconds=ACME_OUTAGE_TIMEOUT_SECONDS),
        # Only lifecycle credits AIO-INSTALL. The access part needs its own
        # Panel: neither independent wizard installation leaves a host behind.
        Case("AIO-AUTH", "aio", lambda context: case_panel_auth(product), timeout_seconds=300,
             prepare=product.install if product.context.selection_mode == "access" else None),
        Case("AIO-SERVICE-ACCESS", "aio", lambda context: case_service_access(product), timeout_seconds=120),
        Case(login_guide.CASE_ID, "aio", lambda context: login_guide.case_login_guide(product),
             timeout_seconds=login_guide.TIMEOUT_SECONDS),
        Case(login_guide.NEG_CASE_ID, "aio", lambda context: login_guide.case_login_guide_neg(product),
             timeout_seconds=login_guide.NEG_TIMEOUT_SECONDS),
        # Beside it and before any traffic: the same Panel is asked for four
        # credentials it did not issue, and the one it did issue still reads.
        Case(AUTH_NEGATIVE_CASE_ID, "aio", lambda context: case_panel_auth_negative(product),
             timeout_seconds=300),
        # The controller's client, not the probe's own HTTP: the same class the
        # live run drives, pointed at this host's public name with the run bundle.
        Case(PANEL_API_CLIENT_CASE_ID, "aio", lambda context: case_panel_api_client_trust(product),
             timeout_seconds=300),
        Case("AIO-CLIENT", "aio", lambda context: case_client_lifecycle(product), timeout_seconds=300),
        Case("SUB-SERVED", "aio", lambda context: case_subscriptions(product), timeout_seconds=600),
        # The four-family probe runs after the served representations: it reads
        # a baseline, applies the RU-split preset to the Default rows, reads the
        # same endpoints again, and restores every row it touched.
        Case("SUB-COMPAT", "aio", lambda context: case_template_compat(product),
             timeout_seconds=900),
        Case("SUB-UA-ABSENT", "aio", lambda context: case_user_agent_absent(product), timeout_seconds=300),
        Case("SUB-UA-BLANK", "aio", lambda context: case_user_agent_blank(product), timeout_seconds=300),
        # The listener's own contract, read where a pasted link lands: the edge,
        # not the loopback. It runs after the representation cases because it
        # compares the payload it is served with the one they already imported.
        Case(SUB_EDGE_CASE_ID, "aio", lambda context: case_subscription_edge(product),
             timeout_seconds=SUB_EDGE_TIMEOUT_SECONDS),
        Case(SUB_EDGE_FORGERY_CASE_ID, "aio",
             lambda context: case_subscription_edge_forgery(product),
             timeout_seconds=SUB_EDGE_TIMEOUT_SECONDS),
        Case("SUB-B64", "aio", lambda context: case_share_links(product), timeout_seconds=300),
        Case(NGX_HYGIENE_CASE_ID, "aio", lambda context: case_ngx_hygiene(product),
             timeout_seconds=NGX_HYGIENE_TIMEOUT_SECONDS),
        Case(NGX_SCANNER_CASE_ID, "aio", lambda context: case_ngx_scanner(product),
             timeout_seconds=NGX_HYGIENE_TIMEOUT_SECONDS),
        # The logging policy is read on the host that writes the records, after
        # the install left its listeners serving: the marker is planted here and
        # counted there, so nothing about it travels through the harness.
        Case(HTTP_LOG_CASE_ID, "aio", lambda context: case_ngx_log_safe(product),
             timeout_seconds=NGX_HYGIENE_TIMEOUT_SECONDS),
        # Two refusals of the same entrypoint, ordered after the install because
        # the control they read is the product the install left serving.
        Case(PRE_INPUTS_CASE_ID, "aio", lambda context: case_preflight_inputs(product),
             timeout_seconds=PRE_INPUTS_TIMEOUT_SECONDS),
        Case(PRE_INPUTS_BAD_CASE_ID, "aio", lambda context: case_preflight_inputs_bad(product),
             timeout_seconds=PRE_INPUTS_TIMEOUT_SECONDS),
        Case("SUB-JSON-SHAPES", "aio", lambda context: case_json_shapes(product), timeout_seconds=300),
        # The anchor every TLS outbound needs, read from the helper the data-plane
        # cases call: the config is minted here and the CA is minted here, so the
        # case decides what the outbound carries and what that anchor trusts
        # without starting an engine. The traffic cases decide the other half.
        Case(tls_anchors.CASE_ID, "aio",
             lambda context: tls_anchors.case_every_tls_outbound_carries_the_fixture_ca(
                 product, context),
             timeout_seconds=300),
    ]
    for case_id, inbound, client in data_plane:
        suite.append(Case(
            case_id, "aio",
            lambda context, inbound=inbound, client=client: _data_plane_case(product, inbound, client),
            timeout_seconds=DATA_PLANE_TIMEOUT_SECONDS,
        ))
    suite.append(Case(
        "AIO-MATRIX", "aio", lambda context: case_matrix(product), timeout_seconds=120,
    ))
    # The bracket's failure paths run after the positive ones, so a degradation
    # that would be indistinguishable from a broken install is measured against a
    # host the matrix cases have already shown carries traffic.
    suite.append(Case(
        PKT_INCOMPLETE_CASE_ID, "aio",
        lambda context: case_packet_evidence_incomplete(product),
        timeout_seconds=PKT_INCOMPLETE_TIMEOUT_SECONDS,
    ))
    suite.extend([
        Case("AIO-REVOKE", "aio", lambda context: case_revocation(product),
             # The positive matrix is re-run inside a fixed window when the probe
             # reported nothing, so the ceiling carries that window on top of the
             # two probe budgets this case already declared.
             timeout_seconds=TUNNEL_READY_TIMEOUT_SECONDS + 2 * TRAFFIC_TIMEOUT_SECONDS
             + REVOCATION_TRANSFER_TIMEOUT_SECONDS),
        Case("AIO-RESTART", "aio", lambda context: case_restart(product),
             timeout_seconds=RESTART_TIMEOUT_SECONDS + TUNNEL_READY_TIMEOUT_SECONDS
             + TRAFFIC_TIMEOUT_SECONDS),
        # The fault cases come after the restart case and before the repeated
        # install: each one removes its own fault, and a host left in the state
        # a fault produced must never be the one the idempotency case measures.
        Case(BACKUP_FAULT_CASE_ID, "aio", lambda context: case_backup_store_full(product),
             timeout_seconds=BACKUP_FAULT_TIMEOUT_SECONDS),
        Case(PANEL_FAULT_CASE_ID, "aio", lambda context: case_panel_service_down(product),
             timeout_seconds=PANEL_FAULT_TIMEOUT_SECONDS),
        Case(CORE_FAULT_CASE_ID, "aio", lambda context: case_core_process_killed(product),
             timeout_seconds=CORE_FAULT_TIMEOUT_SECONDS),
        Case(LATENCY_FAULT_CASE_ID, "aio", lambda context: case_public_latency(product),
             timeout_seconds=LATENCY_FAULT_TIMEOUT_SECONDS),
        Case("AIO-IDEMPOTENT", "aio", lambda context: case_idempotent(product),
             timeout_seconds=INSTALL_TIMEOUT_SECONDS + TUNNEL_READY_TIMEOUT_SECONDS
             + TRAFFIC_TIMEOUT_SECONDS),
        Case("AIO-NEG-DEST", "aio", lambda context: case_negative_destination(product),
             timeout_seconds=TRAFFIC_TIMEOUT_SECONDS),
        Case("AIO-NEG-PORT", "aio", lambda context: case_foreign_listener(product), timeout_seconds=300),
        Case("AIO-NEG-ACME", "aio", lambda context: case_acme_fail_closed(product), timeout_seconds=300),
        # The same refusal table, read from the three copies of the function that
        # makes it: the install case proves the installer stops, this one proves
        # the Panel's copy and the Node's two copies stop for the same inputs
        # and accept the same allowlist.
        Case(acme_mode.CASE_ID, "aio",
             lambda context: acme_mode.case_arbitrary_directory_is_refused(product, context),
             timeout_seconds=300),
        # The ingress contract under a reload: the rules and listeners the
        # install case just proved must survive `ufw reload` and a web-server
        # restart, because a certificate renewal restarts them in production.
        Case(firewall_runtime.RULES_SURVIVE_RELOAD_CASE_ID, "aio",
             lambda context: firewall_runtime.case_rules_survive_reload(product),
             timeout_seconds=firewall_runtime.RELOAD_TIMEOUT_SECONDS),
        # The one optional control the matrix can break on a live host: an
        # unreachable encrypted resolver has to degrade visibly, and a rollback
        # nobody can prove has to stop the host rather than warn about it.
        Case(dot_policy.DOT_BLOCKED_CASE_ID, "aio",
             lambda context: dot_policy.case_blocked_encrypted_path(product),
             timeout_seconds=dot_policy.DOT_CASE_TIMEOUT_SECONDS),
        Case(dot_policy.DOT_RESTORE_CASE_ID, "aio",
             lambda context: dot_policy.case_unverifiable_restoration(product),
             timeout_seconds=dot_policy.DOT_CASE_TIMEOUT_SECONDS),
        # The same install path on a host that has to gain the resolver package
        # first: the next download must succeed in every policy, and a failure
        # may only continue after the previous resolver was proven working.
        Case(dot_policy.DOT_TRANSITION_CASE_ID, "aio",
             lambda context: dot_policy.case_package_transition(product),
             timeout_seconds=dot_policy.DOT_TRANSITION_TIMEOUT_SECONDS),
        Case("AIO-NEG-PIN", "aio", lambda context: case_installer_pin(product), timeout_seconds=300),
        Case("AIO-NEG-DEP", "aio", lambda context: case_public_dependency(product),
             timeout_seconds=RECOVERY_TIMEOUT_SECONDS + 300),
        # Beside the other failure paths, and before the channel cases: it runs a
        # second install that is meant to fail, so it must never be measured
        # across a switch and must never be the case a switch is measured across.
        Case(VISION_FAILURE_CASE_ID, "aio", lambda context: case_vision_certificate_failure(product),
             timeout_seconds=VISION_FAILURE_TIMEOUT_SECONDS),
        # The two halves of the redaction contract read the host and the artifact
        # tree, so they run here: after every mutating case has written the
        # evidence they audit, and before the channel switch, whose dev build is
        # not the host either case describes.
        Case(REDACTION_CASE_ID, "aio", lambda context: case_redacted_credentials(product),
             timeout_seconds=300),
        Case(DIAGNOSTICS_CASE_ID, "aio", lambda context: case_diagnostic_artifacts(product),
             timeout_seconds=DIAGNOSTICS_TIMEOUT_SECONDS),
        # The same contract read from the other side: the collector is handed the
        # input no live host supplies on demand, and the bundle it writes is
        # asked what it kept.
        Case(DIAGNOSTIC_FAILURE_CASE_ID, "aio", lambda context: case_diagnostic_failure(product),
             timeout_seconds=120),
        # The channel cases come last because a switch restarts the Panel, and an
        # earlier case must never be measured across one. Their own order is the
        # contract: the same-channel no-op is proven before anything mutates the
        # channel, the failed and the interrupted switch both start from stable and
        # end back on it, and only the last case leaves the host on dev, which has
        # no safe automatic way back.
        Case(CHANNEL_NOOP_CASE_ID, "aio", lambda context: case_channel_noop(product),
             timeout_seconds=600),
        Case(CHANNEL_ROLLBACK_CASE_ID, "aio", lambda context: case_channel_rollback(product),
             timeout_seconds=CHANNEL_TIMEOUT_SECONDS + TUNNEL_READY_TIMEOUT_SECONDS
             + TRAFFIC_TIMEOUT_SECONDS),
        Case(CHANNEL_INTERRUPT_CASE_ID, "aio", lambda context: case_operator_interrupt(product),
             timeout_seconds=CHANNEL_TIMEOUT_SECONDS + TUNNEL_READY_TIMEOUT_SECONDS
             + TRAFFIC_TIMEOUT_SECONDS),
        Case(CHANNEL_DEV_CASE_ID, "aio", lambda context: case_channel_dev(product),
             timeout_seconds=CHANNEL_TIMEOUT_SECONDS + TUNNEL_READY_TIMEOUT_SECONDS
             + TRAFFIC_TIMEOUT_SECONDS),
        # Before the budget case, because it reads no clock: it produces the report
        # an overall PASS is read from and asserts what a red one must name.
        Case(status.STATUS_CASE_ID, "aio", status.case_status_semantics, timeout_seconds=120),
        # Also before the budget case, and for the same reason: it starts no
        # container and touches no host, so it reads a policy the suite never
        # exercises — the one it ends in.
        Case(teardown.TEARDOWN_CASE_ID, "aio",
             lambda context: teardown.case_teardown_policy(product, context),
             timeout_seconds=teardown.TEARDOWN_CASE_TIMEOUT_SECONDS),
        # Beside it, and for the same reason: Vision's two container-reproducible
        # scenarios decide a configuration file and a host's port baseline, so
        # neither starts a container. They run in both contours because both read
        # the same parser and the same gate.
        Case(vision_policy.CONFIG_CASE_ID, "aio", vision_policy.case_config_contract,
             timeout_seconds=120),
        Case(vision_policy.GATE_CASE_ID, "aio", vision_policy.case_port_gate, timeout_seconds=120),
        # The eight questions a run decides before it may touch a VPS: two hosts
        # on two addresses, four names that are pairwise distinct, two host keys,
        # and the resolvers that answer for those names. None starts a container,
        # and they run here rather than after the install because the DNS pair
        # binds :53 on loopback: a host that already serves it is reported before
        # anything is deployed, not as a verdict about a running cluster.
        Case(preflight_cases.SSH_TRUST_CASE_ID, "aio", preflight_cases.case_ssh_trust,
             timeout_seconds=120),
        Case(cleanup_guard.CASE_ID, "aio",
             lambda context: cleanup_guard.case_cleanup_guard(product, context),
             timeout_seconds=600),
        Case(panel_env_atomic.CASE_ID, "aio",
             lambda context: panel_env_atomic.case_panel_env_atomic(product, context),
             timeout_seconds=600),
        Case(cleanup_run_label.CASE_ID, "aio",
             lambda context: cleanup_run_label.case_cleanup_run_label(context),
             timeout_seconds=300),
        Case(cleanup_run_label.FOREIGN_CASE_ID, "aio",
             lambda context: cleanup_run_label.case_cleanup_foreign(context),
             timeout_seconds=300),
        Case(privilege_scope.CASE_ID, "aio",
             lambda context: privilege_scope.case_nonroot_refusal(product, context),
             timeout_seconds=900),
        Case(reachability_case.CASE_ID, "aio",
             lambda context: reachability_case.case_reachability_opt_in(product, context),
             timeout_seconds=900),
        Case(reachability_case.PROVIDER_CASE_ID, "aio",
             lambda context: reachability_case.case_reachability_provider(product, context),
             timeout_seconds=900),
        Case(pathprobe_case.CASE_ID, "aio",
             lambda context: pathprobe_case.case_probe_capture(product, context),
             timeout_seconds=1200),
        Case(pathprobe_case.DEGRADED_CASE_ID, "aio",
             lambda context: pathprobe_case.case_probe_degraded(product, context),
             timeout_seconds=1200),
        Case(redaction_writer.PLANTED_LINK_CASE_ID, "aio",
             lambda context: redaction_writer.case_planted_symlink(context),
             timeout_seconds=120),
        Case(redaction_writer.ATOMIC_WRITE_CASE_ID, "aio",
             lambda context: redaction_writer.case_atomic_redacted_write(context),
             timeout_seconds=120),
        Case(preflight_cases.DNS_MISMATCH_CASE_ID, "aio",
             preflight_cases.case_dns_address_mismatch, timeout_seconds=240),
        Case(preflight_cases.AAAA_WITHOUT_IPV6_CASE_ID, "aio",
             preflight_cases.case_aaaa_rejected_without_ipv6, timeout_seconds=240),
        Case(preflight_cases.AAAA_WITH_IPV6_CASE_ID, "aio",
             preflight_cases.case_aaaa_verified_with_ipv6, timeout_seconds=240),
        Case(preflight_cases.AAAA_BYPASS_CASE_ID, "aio",
             lambda context: preflight_cases.case_aaaa_cannot_bypass(context, product),
             timeout_seconds=240),
        Case(preflight_cases.PROXY_CIDR_CASE_ID, "aio",
             preflight_cases.case_proxy_cidr_refused, timeout_seconds=240),
        Case(preflight_cases.PROXY_CIDR_OVERRIDE_CASE_ID, "aio",
             preflight_cases.case_proxy_cidr_override, timeout_seconds=240),
        Case(preflight_cases.TLS_LINEAGE_CASE_ID, "aio",
             preflight_cases.case_tls_lineage, timeout_seconds=120),
        Case(preflight_cases.TLS_LINEAGE_BAD_CASE_ID, "aio",
             preflight_cases.case_tls_lineage_bad, timeout_seconds=120),
        Case(preflight_cases.DISTINCT_TARGETS_CASE_ID, "aio",
             preflight_cases.case_distinct_targets, timeout_seconds=120),
        Case(preflight_cases.DISTINCT_DOMAINS_CASE_ID, "aio",
             preflight_cases.case_distinct_domains, timeout_seconds=120),
        Case(preflight_cases.ROOT_IDENTITY_CASE_ID, "aio",
             preflight_cases.case_root_identity, timeout_seconds=120),
        # A target address the suite must not be pointed at: every class the
        # sentence names is refused by the product's own validator, and the two
        # harness addresses the rest of the run uses are read back as global so
        # the refusals above are not the rule rejecting everything.
        Case(preflight_cases.PRIVATE_ADDRESS_CASE_ID, "aio",
             preflight_cases.case_private_address_rejected, timeout_seconds=240),
        # The run's own record, read without a host: a run id names a directory
        # below the artifact root or nothing, and a partial phase resumes only the
        # run that wrote the state it was handed. Both call the product's own
        # helpers, so the cases start no container and read no clock.
        Case(runstate_cases.RUN_ID_CASE_ID, "aio",
             runstate_cases.case_run_id_root, timeout_seconds=120),
        Case(runstate_cases.RESUME_CASE_ID, "aio",
             runstate_cases.case_resume_gate, timeout_seconds=120),
        # The gate a run decides about a host before it may install on it, and the
        # two trust questions a payload is read through. The environment cases
        # start their own clean container from the run's own image, so they run
        # after the install that built it and after every case that could have
        # changed the image; the other three start nothing.
        Case(environment_gate.CLEAN_CASE_ID, "aio",
             lambda context: environment_gate.case_clean_baseline_passes_gate(product, context),
             timeout_seconds=environment_gate.GATE_CASE_TIMEOUT_SECONDS),
        Case(environment_gate.CONTAMINATED_CASE_ID, "aio",
             lambda context: environment_gate.case_contaminated_host_is_refused(product, context),
             timeout_seconds=environment_gate.GATE_CASE_TIMEOUT_SECONDS),
        Case(trust_bundle.DP12_CASE_ID, "aio",
             lambda context: trust_bundle.case_production_bundle_excludes_staging(product, context),
             timeout_seconds=180),
        # The three Staging sentences beside the production one, because they read
        # the same vendored roots and the same builder: the pins and their digests,
        # the anchors a TLS outbound receives, and what the combined bundle trusts.
        Case(staging_trust.DP11_CASE_ID, "aio",
             lambda context: staging_trust.case_staging_roots_are_pinned(product, context),
             timeout_seconds=240),
        Case(staging_trust.DP10_CASE_ID, "aio",
             lambda context: staging_trust.case_xray_outbounds_carry_anchors(product, context),
             timeout_seconds=180),
        Case(staging_trust.DP09_CASE_ID, "aio",
             lambda context: staging_trust.case_staging_and_public_chains_are_trusted(product, context),
             timeout_seconds=240),
        Case(skip_policy.DP14_CASE_ID, "aio",
             lambda context: skip_policy.case_skipped_traffic_is_never_pass(product, context),
             timeout_seconds=180),
        # The Certbot deploy hook the transaction writes into the target: the
        # shell functions are driven in a temporary tree, so the ownership
        # manifest, the digest and the teardown verdicts are the product's own.
        Case(hook_ownership.CASE_ID, "aio",
             lambda context: hook_ownership.case_hook_is_removed_only_while_the_journal_owns_it(
                 product, context),
             timeout_seconds=900),
        # What is already at the managed hook path, whatever shape it takes: the
        # preflight is driven over a symlink, a directory, a FIFO and a file
        # edited after its manifest, and each refusal is read back for what it
        # left behind.
        Case(hook_ownership.HOOK_01, "aio",
             lambda context: hook_ownership.case_preexisting_hook_is_never_adopted(
                 product, context),
             timeout_seconds=300),
        # The sysctl file the panel writes: the shipped writer is run on this
        # container against a path the case owns, so a foreign file, an empty
        # file and a symlink are refused rather than truncated.
        Case(ownership.CASE_ID, "aio",
             lambda context: ownership.case_panel_sysctl_is_not_adopted(product, context),
             timeout_seconds=300),
        # The Node paths this install would remove on rollback: the shipped
        # preflight and its record are driven over a scratch root, so a unit
        # file, a binary directory and a symlink this install did not write are
        # refused before anything is touched.
        Case(ownership_targets.CASE_ID, "aio",
             lambda context: ownership_targets.case_panel_mutation_targets_are_not_adopted(
                 product, context),
             timeout_seconds=300),
        # The firewall this install reconfigures: the before-image and the
        # restore are the product's, driven over a scratch root with ufw and
        # iptables answered by shims, so an operator rule, the default policies
        # and the enabled state come back together.
        Case(firewall_image.CASE_ID, "aio",
             lambda context: firewall_image.case_panel_firewall_policy_is_preserved(
                 product, context),
             timeout_seconds=900),
        # The same rule set read as an ingress decision: the local Node's port is
        # denied to every source, the operator's SSH ports stay public, the
        # declaration matches what was applied, and both readings agree after the
        # unit a reboot runs re-applies the files.
        Case(ingress_matrix.AIO_CASE_ID, "aio",
             lambda context: ingress_matrix.case_aio_ingress(product, context),
             timeout_seconds=ingress_matrix.POLICY_TIMEOUT_SECONDS
             + 2 * ingress_matrix.FACTS_TIMEOUT_SECONDS),
        # The paths this transaction writes: a pre-existing object comes back
        # from the before-image, a created one is removed only while the
        # ownership record still proves it, and anything else is preserved with
        # the cleanup reported incomplete rather than claimed as a rollback.
        Case(mutation_baseline.CASE_ID, "aio",
             lambda context: mutation_baseline.case_panel_mutation_targets_are_restored(
                 product, context),
             timeout_seconds=2400),
        # The journal an interrupted Node install leaves behind: the writer,
        # the mark that closes it and the reconcile the next entrypoint runs are
        # all the product's, driven over a scratch root, so a run killed before
        # its before-image was restored is discovered rather than built upon.
        Case(node_journal.CASE_ID, "aio",
             lambda context: node_journal.case_panel_journal_is_reconciled(
                 product, context),
             timeout_seconds=300),
        # What the packages that install pulled in left behind: the baseline is
        # taken before the first package mutation and the delta once the
        # transaction knows it is done, so a preserved host reports the residue
        # instead of being called clean.
        Case(package_residual.CASE_ID, "aio",
             lambda context: package_residual.case_panel_package_residuals(
                 product, context),
             timeout_seconds=300),
        # The payload's own signal block, driven over a scratch host root: one
        # compensation per interruption, the before-image put back and verified,
        # the journal left for the next entrypoint and a nonzero exit.
        Case(signal_compensation.CASE_ID, "aio",
             lambda context: signal_compensation.case_panel_signal_is_compensated_once(
                 product, context),
             timeout_seconds=900),
        # The journal an interrupted switch leaves behind, and the boot recovery
        # that reads it: both the writer and the shell recovery are the product's.
        Case(transaction_recovery.CASE_ID, "aio",
             lambda context: transaction_recovery.case_interrupted_mutation_leaves_a_validated_journal(
                 product, context),
             timeout_seconds=900),
        # The end of that transaction: both compensation sides are recorded, and
        # a transaction is only rolled back once the Node host and the Panel API
        # have each verified. The Node is a stub script, the API is the
        # product's own rollback over a journal this case wrote.
        Case(rollback_sides.CASE_ID, "aio",
             lambda context: rollback_sides.case_node_and_api_rollback_are_both_required(
                 product, context),
             timeout_seconds=900),
        # The same transaction from the other end: the operator's own node add
        # against an address whose sshd never answers. The Panel registers, then
        # recovers, and the case reads the journal, the state snapshot, the Panel
        # inventory and the lock it was left with.
        Case(negative_journal.CASE_ID, "aio",
             lambda context: negative_journal.case_partial_node_install_leaves_no_committed_journal(
                 product, context),
             timeout_seconds=900),
        # The end of the same transaction: the temporary key is revoked on the
        # target, and a revocation that cannot be verified turns the run
        # INCOMPLETE. The transport is a seam, so no socket is opened.
        Case(revocation.REV_01, "aio",
             lambda context: revocation.case_revocation_succeeds(product, context),
             timeout_seconds=900),
        Case(revocation.REV_02, "aio",
             lambda context: revocation.case_revocation_cannot_be_verified(product, context),
             timeout_seconds=900),
        Case(local_ci.LOCAL_CASE_ID, "aio",
             lambda context: local_ci.case_ci_needs_no_credentials(product, context),
             timeout_seconds=1800),
        Case(controller_lifecycle.LIFECYCLE_CASE_ID, "aio",
             lambda context: controller_lifecycle.case_controller_access_lifecycle(product, context),
             timeout_seconds=1800),
        # The pinned artifact chain: ordered hosts, digest before use, mismatch
        # terminal. These are unit-test-style cases that start no container and
        # read no clock, so they run beside the other file-shaped cases. Their
        # driver takes the product alone: the runner's context is what the cases
        # that reach a host need, and passing it here was a call the function
        # never accepted.
        Case(VERIFIED_ARTIFACT_FETCH_CASE_ID, "aio",
             lambda _context: case_verified_artifact_fetch(product),
             timeout_seconds=120),
        Case(PINNED_INSTALLER_HOSTS_CASE_ID, "aio",
             lambda _context: case_pinned_installer_hosts(product),
             timeout_seconds=120),
        Case(HOSTS_BLOCK_QUOTE_CASE_ID, "aio",
             lambda _context: case_hosts_block_quote(product),
             timeout_seconds=120),
        Case(HOSTS_BLOCK_ROUNDTRIP_CASE_ID, "aio",
             lambda _context: case_hosts_block_roundtrip(product),
             timeout_seconds=120),
        Case(PANEL_ASSET_VERIFICATION_CASE_ID, "aio",
             lambda _context: case_panel_asset_verification(product),
             timeout_seconds=120),
        Case(FAIL_STEP_CASE_ID, "aio",
             lambda _context: case_fail_step(product),
             timeout_seconds=900),
        # The negative matrix itself: fifteen rows the spec prints, each with the
        # case that stops at its boundary and the contour able to produce it. The
        # witnesses are read out of the suite's own registry, so a witness deleted
        # from the code fails here instead of quietly emptying a catalog entry.
        Case(negative_matrix.MATRIX_CASE_ID, "aio",
             lambda context: negative_matrix.case_fifteen_rows_are_witnessed(product, context),
             timeout_seconds=120),
        Case(negative_matrix.TEN_CASE_ID, "aio",
             lambda context: negative_matrix.case_ten_rows_are_witnessed(product, context),
             timeout_seconds=120),
        # The three gates a change must pass, driven from inside the run that
        # claims them: the pre-push entrypoint reads the manifest for what to
        # run, and the coverage and divergence audits read the catalog and the
        # inventory they ship with. Each one is also handed a damaged copy, so a
        # green verdict here says the refusal exists rather than that nothing
        # was damaged.
        Case(gate_tiers.PREPUSH_CASE_ID, "aio",
             lambda context: gate_tiers.case_pre_push_gate(product, context),
             timeout_seconds=300),
        Case(gate_tiers.COVERAGE_CASE_ID, "aio",
             lambda context: gate_tiers.case_coverage_audit(product, context),
             timeout_seconds=300),
        Case(gate_tiers.DIVERGENCE_CASE_ID, "aio",
             lambda context: gate_tiers.case_divergence_guard(product, context),
             timeout_seconds=600),
        Case(server_routing.AIO_CASE_ID, "aio",
             lambda context: server_routing.case_aio_server_routing(product),
             timeout_seconds=3600),
        Case(server_routing.AIO_NEG_CASE_ID, "aio",
             lambda context: server_routing.case_aio_server_routing_neg(product),
             timeout_seconds=3600),
        Case(server_dns.AIO_CASE_ID, "aio",
             lambda context: server_dns.case_aio_server_dns(product),
             timeout_seconds=3600),
        Case(server_dns.AIO_NEG_CASE_ID, "aio",
             lambda context: server_dns.case_aio_server_dns_neg(product),
             timeout_seconds=3600),
        # The rename runs last among the cases that touch the host: it repoints
        # the Panel and REALITY names, so every case registered before it — the
        # read-only ones included — measured the pair the install wrote, and the
        # host it leaves is the one the budget case reads. It stops the Panel and
        # rolls a rename back, so it belongs to the recovery group.
        Case(DOMAIN_CHANGE_CASE_ID, "aio", lambda context: case_domain_change(product),
             timeout_seconds=3 * DOMAIN_CHANGE_TIMEOUT_SECONDS),
        Case(DOMAIN_CHANGE_NEGATIVE_CASE_ID, "aio",
             lambda context: case_domain_change_negative(product),
             timeout_seconds=4 * DOMAIN_CHANGE_TIMEOUT_SECONDS),
        # Last, because the deadline it proves is the one the whole run spent: the
        # case reads the elapsed wall clock and the enforced budget, then produces
        # an exhausted run of the real runner and reads its report. A suite that
        # spent the deadline before reaching this point never runs it, and the
        # runner marks it INCOMPLETE with the rest of the tail instead.
        Case(budget.BUDGET_CASE_ID, "aio", budget.case_budget, timeout_seconds=120),
    ])
    return suite
