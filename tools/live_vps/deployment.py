"""Deployment orchestration for Panel VPS All-in-One installation and
Distributed Node deployment with Panel-side argv tracing.
"""
from __future__ import annotations

import ast
import json
import os
import re
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .ssh import SSHClient, SSHResult
from .redaction import redact
from .config import LiveVPSConfig
from .tls import build_runtime_ca_bundle
# The container suite compares the same three components inside its target, so
# the rule is shared rather than restated; preflight imports it from here.
from .versions import output_matches_expected_version

ACME_MODE_URLS = {
    "staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "production": "https://acme-v02.api.letsencrypt.org/directory",
}


def parse_strace_argv_output(trace_text: str, secrets: List[str]) -> Dict[str, Any]:
    """Parse strace execve/execveat trace text on Panel.
    Inspects argv vectors only, discards envp, detects truncation and abbreviation markers.
    """
    exec_count = 0
    secret_found = False
    truncated = False
    abbreviated = False
    errors: List[str] = []

    for line in trace_text.splitlines():
        if "<unfinished" in line:
            errors.append("Unfinished syscall detected in strace output")
            continue
        if "resumed>" in line:
            continue

        m = re.search(r"(?:execve|execveat)\((.*)\)\s*=\s*(-?\d+)", line)
        if not m:
            continue

        exec_count += 1
        args_str = m.group(1)

        # Look for strace truncation or abbreviation markers
        if ", ...]" in args_str or "[..." in args_str:
            abbreviated = True
        if '"...' in args_str:
            truncated = True

        bracket_start = args_str.find("[")
        if bracket_start == -1:
            errors.append(f"No argv array found in exec record: {line[:60]}")
            continue

        # Parse bracket depth to extract argv
        depth = 0
        bracket_end = -1
        in_str = False
        escape = False
        for i, ch in enumerate(args_str[bracket_start:], start=bracket_start):
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        bracket_end = i
                        break

        if bracket_end == -1:
            errors.append("Unmatched bracket in argv vector")
            continue

        argv_raw = args_str[bracket_start : bracket_end + 1]

        for sec in secrets:
            if sec and sec in argv_raw:
                secret_found = True

        if '"]...' in argv_raw or '", ...' in argv_raw or '"...' in argv_raw:
            truncated = True

    status = "PASS"
    if secret_found:
        status = "FAIL"
    elif truncated or abbreviated or errors or exec_count == 0:
        status = "INCOMPLETE"

    return {
        "status": status,
        "exec_count": exec_count,
        "secret_found": secret_found,
        "truncated": truncated,
        "abbreviated": abbreviated,
        "errors": errors,
    }


def prepare_panel_repository(panel_ssh: SSHClient, local_repo: Path, target_dir: str = "/opt/gowave-auto-nginx") -> bool:
    """Stream git archive of HEAD to Panel VPS and extract into target_dir."""
    # git archive defaults to an uncompressed tar stream. Use one matching
    # extractor: retrying tar -xf after tar -xzf has consumed stdin loses data.
    archive_cmd = ["git", "archive", "--format=tar", "HEAD"]
    proc = subprocess.Popen(archive_cmd, cwd=str(local_repo), stdout=subprocess.PIPE)
    tar_bytes, _ = proc.communicate()
    if proc.returncode != 0 or not tar_bytes:
        return False

    remote_dir = shlex.quote(target_dir)
    r = panel_ssh.run(
        f"mkdir -p -- {remote_dir} && tar -xf - -C {remote_dir}",
        input_data=tar_bytes,
    )
    return r.ok


def ensure_strace_on_panel(panel_ssh: SSHClient) -> Tuple[bool, str]:
    """Ensure strace package is installed on Panel and supports required flags."""
    r = panel_ssh.run(
        "command -v strace >/dev/null 2>&1 || (apt-get update -qq && apt-get install -y --no-install-recommends strace)"
    )
    if not r.ok:
        return False, f"Failed to install strace on Panel: {r.stderr}"

    ver_r = panel_ssh.run("strace -V")
    if not ver_r.ok:
        return False, "Failed to interrogate strace version on Panel"

    check_cmd = "strace -f -v -s 100 -e trace=execve,execveat true 2>/dev/null"
    test_r = panel_ssh.run(check_cmd)
    if not test_r.ok:
        return False, "Installed strace does not support required flags (-f, -v, -s, execve,execveat)"

    return True, ver_r.stdout.splitlines()[0] if ver_r.stdout else "strace installed"


def run_panel_acceptance_fixtures(panel_ssh: SSHClient) -> Tuple[bool, str]:
    """Execute acceptance fixtures on Panel for execve and execveat:
    (a) sentinel after byte 32 of a long argument.
    (b) >= 128 argv elements with sentinel only in final element.
    Validates complete string capture and array non-abbreviation.
    """
    fixture_script = r"""
import os, sys, subprocess

limit = 32 * os.sysconf("SC_PAGE_SIZE")
sentinel_a = "SENTINEL_AFTER_BYTE_32_" + ("X" * 60)
long_arg = ("A" * 32) + sentinel_a
elements_b = [f"arg{i}" for i in range(127)] + ["SENTINEL_IN_FINAL_ELEMENT_128"]

# 1. Test fixture A with computed -s
cmd_a = ["strace", "-f", "-v", f"-s{limit}", "-e", "trace=execve,execveat", "python3", "-c", "import sys; sys.exit(0)", long_arg]
r_a = subprocess.run(cmd_a, capture_output=True, text=True)
if sentinel_a not in r_a.stderr:
    print(f"FAIL: Fixture A sentinel missing from strace output with -s{limit}")
    sys.exit(1)

# Prove default 32-byte limit truncates
cmd_a_default = ["strace", "-f", "-v", "-s32", "-e", "trace=execve,execveat", "python3", "-c", "import sys; sys.exit(0)", long_arg]
r_a_def = subprocess.run(cmd_a_default, capture_output=True, text=True)
if sentinel_a in r_a_def.stderr:
    print("FAIL: Sentinel A unexpectedly present with -s32")
    sys.exit(1)

# 2. Test fixture B with -v (>= 128 elements)
cmd_b = ["strace", "-f", "-v", f"-s{limit}", "-e", "trace=execve,execveat", "python3", "-c", "import sys; sys.exit(0)"] + elements_b
r_b = subprocess.run(cmd_b, capture_output=True, text=True)
if "SENTINEL_IN_FINAL_ELEMENT_128" not in r_b.stderr:
    print("FAIL: Fixture B sentinel missing from 128-element argv")
    sys.exit(1)

print("PASS")
sys.exit(0)
"""
    r = panel_ssh.run("python3 -", input_data=fixture_script)
    if not r.ok or "PASS" not in r.stdout:
        return False, f"Acceptance fixtures failed on Panel: {r.stderr or r.stdout}"
    return True, "Acceptance fixtures passed on Panel"


def panel_install_command(
    config: LiveVPSConfig,
    target_dir: str,
    remote_ca_file: str,
) -> Tuple[str, Dict[str, str]]:
    """Render the Panel install invocation.

    Kept separate from the SSH call so the mode flag and the argument order can be
    asserted without a remote host: ``--panel-only`` is a flag of ``install`` and
    sits before the three positionals it qualifies.
    """
    acme_server = ACME_MODE_URLS.get(config.acme_mode)
    if not acme_server:
        raise ValueError(f"Invalid ACME mode: {config.acme_mode}")

    env_values = {
        "GOWAVE_ACME_SERVER": acme_server,
        "GOWAVE_TLS_CA_FILE": remote_ca_file,
        "GOWAVE_NODE_REQUIRE_PINNED_INSTALLER": "1",
        "GOWAVE_NODE_INSTALLER_COMMIT": config.gowave_node_installer_commit,
        "GOWAVE_NODE_INSTALLER_SHA256": config.gowave_node_installer_sha256,
        "GOWAVE_PANEL_VERSION": config.gowave_panel_version,
        "GOWAVE_NODE_VERSION": config.gowave_node_version,
        "XRAY_SERVER_VERSION": config.xray_server_version,
        "GOWAVE_REALITY_FINGERPRINT": config.reality_fingerprint,
    }
    env_vars = "\n".join(
        f"export {key}={shlex.quote(str(value))}" for key, value in env_values.items()
    )

    args = [f"{target_dir}/gowave-auto.sh", "install"]
    if config.install_mode == "panel-only":
        args.append("--panel-only")
    else:
        args.extend(["--protocol-pack", str(config.panel_protocol_pack)])
    args.extend([
        config.panel_domain,
        config.panel_reality_domain,
        config.admin_email,
    ])
    if config.panel_vision_domain:
        args.append(config.panel_vision_domain)

    install_cmd = f"{env_vars}\nexec " + " ".join(shlex.quote(str(value)) for value in args)
    return install_cmd, env_values


def panel_policy_command(repository: str) -> str:
    return (
        'set -Eeuo pipefail\n'
        f'source {shlex.quote(repository + "/modules/panel.sh")}\n'
        'verify_panel_install_policy /opt/gowave\n'
        'dropin=/etc/systemd/system/gowave.service.d/90-unprivileged.conf\n'
        'if [[ -e "$dropin" || -L "$dropin" ]]; then\n'
        '    printf "Unexpected upstream Panel drop-in: %s\\n" "$dropin" >&2\n'
        '    exit 1\n'
        'fi\n'
        'curl --fail --silent --show-error --max-time 10 --output /dev/null '
        '--write-out "HealthHTTP=%{http_code}\\n" http://127.0.0.1:3000/api/system/health\n'
        'systemctl show gowave.service -p ActiveState -p InvocationID -p MainPID '
        '-p ProtectSystem -p ProtectHome -p PrivateDevices -p PrivateTmp -p NoNewPrivileges '
        '-p MemoryDenyWriteExecute -p ProtectKernelTunables -p ProtectKernelModules '
        '-p ProtectControlGroups -p RestrictSUIDSGID -p LockPersonality -p UMask '
        '-p CapabilityBoundingSet -p AmbientCapabilities -p DynamicUser -p ReadWritePaths\n'
        'stat -c "Database=%a %U:%G" /opt/gowave/gowave.db\n'
        'printf "UpstreamDropIn=absent\\n"\n'
    )


def verify_panel_files(panel_ssh: SSHClient, target_dir: str) -> bool:
    check = '''
from pathlib import Path
from modules.panel_credentials import NOTE, SERVICE, local_origin, read_note, read_service, require
from modules.panel_access import LOCAL, GoWaveClient, records, fields, verify_pair
origin = local_origin(SERVICE.parent / 'state.json', LOCAL)
lines = Path('/opt/gowave/.env').read_text().splitlines()
path = next((line.partition('=')[2] for line in lines if line.startswith('PANEL_BASE_PATH=')), '')
url = origin + (path.rstrip('/') + '/' if path else '')
(_, username, password), _ = read_note(url)
values, _ = read_service(origin)
admin = GoWaveClient()
admin.login(username, password)
rows = records(admin)
require(len(rows) == 2)
for prefix in ('MANAGEMENT', 'SCOPED'):
    row, = [r for r in rows if r['uuid'] == values[prefix + '_TOKEN_UUID']]
    require(fields(prefix, values[prefix + '_API_TOKEN'], row).items() <= values.items())
require(password not in SERVICE.read_text())
require(all(values[key] not in NOTE.read_text() for key in ('MANAGEMENT_API_TOKEN', 'SCOPED_API_TOKEN')))
verify_pair(values)
'''
    command = f'cd {shlex.quote(target_dir)} && python3 -B - >/dev/null 2>&1'
    return panel_ssh.run(command, input_data=check, timeout=60).ok


def install_panel(
    panel_ssh: SSHClient,
    config: LiveVPSConfig,
    target_dir: str = "/opt/gowave-auto-nginx",
    lease_token: Optional[str] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Execute gowave-auto.sh install on Panel and verify all invariants."""
    acme_server = ACME_MODE_URLS.get(config.acme_mode)
    if not acme_server:
        raise ValueError(f"Invalid ACME mode: {config.acme_mode}")

    # Stage the mode-specific CA bundle on Panel under /run
    local_ca_bundle = build_runtime_ca_bundle(config.acme_mode)
    remote_ca_dir = "/run/live_vps_ca"
    remote_ca_file = f"{remote_ca_dir}/ca-bundle.crt"
    panel_ssh.run(f"mkdir -p -m 0700 {remote_ca_dir}")
    panel_ssh.copy_to_remote(local_ca_bundle, remote_ca_file)
    panel_ssh.run(f"chmod 0600 {remote_ca_file}")

    install_cmd, _ = panel_install_command(config, target_dir, remote_ca_file)
    input_data = f"GOWAVE_LEASE: {lease_token}\n" if lease_token else None
    try:
        r = panel_ssh.run(install_cmd, input_data=input_data, timeout=600)
    finally:
        panel_ssh.run(f"rm -rf {remote_ca_dir}")
        if local_ca_bundle.exists():
            try:
                local_ca_bundle.unlink()
            except Exception:
                pass
    if not r.ok:
        return False, {"error": "gowave-auto.sh install exited non-zero", "stderr": r.stderr}

    if config.install_mode == "panel-only":
        return _verify_panel_only_panel(panel_ssh, config, target_dir)

    policy = panel_ssh.run("bash -s", input_data=panel_policy_command(target_dir), timeout=30)
    if not policy.ok:
        return False, {"error": "Panel policy verification failed", "stderr": policy.stderr}

    # Verify services
    services = ["gowave.service", "gowave-node.service", "nginx.service", "fail2ban.service"]
    for svc in services:
        chk = panel_ssh.run(f"systemctl is-active {svc}")
        if not chk.ok or chk.stdout.strip() != "active":
            return False, {"error": f"Required service {svc} is not active: {chk.stdout}"}

    # Verify listeners
    listeners_chk = panel_ssh.run("ss -tlnp")
    listeners_out = listeners_chk.stdout
    if ":3000" not in listeners_out or ":3002" not in listeners_out or ":443" not in listeners_out:
        return False, {"error": "Required port listeners (3000, 3002, 443) missing on Panel"}

    if not verify_panel_files(panel_ssh, target_dir):
        return False, {"error": "Panel note, service file or local access verification failed"}

    # Verify health
    health_chk = panel_ssh.run(f"{target_dir}/gowave-auto.sh health")
    if not health_chk.ok or "HEALTHY" not in health_chk.stdout:
        return False, {"error": f"gowave-auto.sh health failed: {health_chk.stdout}"}

    # Interrogate exact Panel, Node and Node-managed Xray versions.
    panel_ver_r = panel_ssh.run("/opt/gowave/gowave-server --version || /opt/gowave/gowave-server version")
    node_ver_r = panel_ssh.run("/usr/local/bin/gowave-node --version || /usr/local/bin/gowave-node version")
    xray_ver_r = panel_ssh.run("/opt/gowave-node/rw-core version")
    version_checks = {
        "panel": (panel_ver_r, config.gowave_panel_version),
        "node": (node_ver_r, config.gowave_node_version),
        "xray_server": (xray_ver_r, config.xray_server_version),
    }
    version_errors = []
    for component, (result, expected) in version_checks.items():
        observed = (result.stdout or "") + "\n" + (result.stderr or "")
        if not result.ok or not output_matches_expected_version(observed, expected):
            version_errors.append({
                "component": component,
                "expected": expected,
                "observed": observed.strip()[:300],
            })
    if version_errors:
        return False, {"error": "Installed Panel software does not match the configured versions",
                       "version_errors": version_errors}

    details = {
        "status": "PASS",
        "panel_version_output": panel_ver_r.stdout.strip(),
        "node_version_output": node_ver_r.stdout.strip(),
        "xray_server_version_output": xray_ver_r.stdout.strip(),
        "panel_policy": dict(line.split("=", 1) for line in policy.stdout.splitlines()),
    }
    return True, details


def _verify_panel_only_panel(
    panel_ssh: SSHClient,
    config: LiveVPSConfig,
    target_dir: str,
) -> Tuple[bool, Dict[str, Any]]:
    """Prove a Panel-only Panel from the host side.

    The traffic plane is absent by design here, so the All-in-One invariants that
    name a local node are replaced rather than skipped: the Node unit must not be
    installed, no traffic process may run, the two ports the mode does not own stay
    closed, and the certificate audit expects exactly the two lineages it orders.
    """
    details: Dict[str, Any] = {"status": "PASS", "mode": "panel-only"}

    for svc in ("gowave.service", "nginx.service", "fail2ban.service"):
        chk = panel_ssh.run(f"systemctl is-active {svc}")
        if not chk.ok or chk.stdout.strip() != "active":
            return False, {"error": f"Required service {svc} is not active in panel-only mode: {chk.stdout}"}
    details["active_services"] = ["gowave.service", "nginx.service", "fail2ban.service"]

    unit_files = panel_ssh.run("systemctl list-unit-files gowave-node.service")
    if unit_files.ok and "gowave-node.service" in unit_files.stdout:
        return False, {"error": "gowave-node.service is installed on a panel-only Panel"}

    # `comm` carries no arguments, so a shell whose command line names these
    # binaries cannot answer for itself the way `pgrep -f` would.
    procs = panel_ssh.run("ps -eo comm= | grep -x -E 'rw-core|xray' | sort -u || true")
    if procs.stdout.strip():
        return False, {"error": f"A traffic process runs on a panel-only Panel: {procs.stdout.strip()}"}

    listeners_r = panel_ssh.run("ss -tlnH || ss -tln")
    listeners = listeners_r.stdout
    if re.search(r":(?:8443|8444)\b", listeners):
        return False, {"error": "A panel-only Panel listens on 8443 or 8444"}
    if ":443" not in listeners:
        return False, {"error": "A panel-only Panel does not listen on 443"}
    if ":3000" not in listeners:
        return False, {"error": "The Panel does not listen on 3000 on the Panel"}

    if not verify_panel_files(panel_ssh, target_dir):
        return False, {"error": "Panel note, service file or local access verification failed"}

    health_chk = panel_ssh.run(f"{target_dir}/gowave-auto.sh health")
    if not health_chk.ok or "HEALTHY" not in health_chk.stdout:
        return False, {"error": f"gowave-auto.sh health failed: {health_chk.stdout}"}
    details["health"] = "HEALTHY"

    state_chk = panel_ssh.run("cat /var/lib/gowave-auto-nginx/state.json")
    if not state_chk.ok:
        return False, {"error": "state.json is missing on a panel-only Panel"}
    try:
        state = json.loads(state_chk.stdout)
    except json.JSONDecodeError as exc:
        return False, {"error": f"state.json is not valid JSON: {exc}"}
    if state.get("installationMode") != "panel-only":
        return False, {"error": f"state.json does not name the panel-only mode: {state.get('installationMode')!r}"}
    if state.get("nodes") != []:
        return False, {"error": f"state.json lists nodes after a panel-only install: {state.get('nodes')!r}"}
    leftover = [key for key in ("localNodeUuid", "nodePort", "profileUuid") if key in state]
    if leftover:
        return False, {"error": f"state.json describes a local node: {leftover}"}
    details["state"] = {"installationMode": "panel-only", "nodes": 0}

    cover_domain = shlex.quote(config.panel_reality_domain)
    cover_r = panel_ssh.run(
        f"curl -sk --max-time 10 --resolve {cover_domain}:443:127.0.0.1 https://{cover_domain}/ "
        "-w '\\n%{http_code}'"
    )
    cover_body, _, cover_status = cover_r.stdout.rpartition("\n")
    lowered = cover_body.lower()
    if not cover_r.ok or cover_status.strip() != "200" or "<html" not in lowered:
        return False, {"error": "The cover name did not answer with the cover site page",
                       "snippet": cover_r.stdout[:300]}
    if "gowave" in lowered or "/api/" in lowered:
        return False, {"error": "The cover name served Panel content",
                       "snippet": cover_body[:300]}
    details["cover"] = {"http_status": 200, "is_cover": True}

    certs_r = panel_ssh.run("certbot certificates 2>/dev/null | grep 'Certificate Name:'")
    lineages = sorted(
        line.split("Certificate Name:", 1)[1].strip()
        for line in certs_r.stdout.splitlines()
        if "Certificate Name:" in line
    )
    expected = sorted([config.panel_domain, config.panel_reality_domain])
    if lineages != expected:
        return False, {"error": "A panel-only Panel does not hold exactly the Panel and cover lineages",
                       "expected": expected, "observed": lineages}
    details["certificate_lineages"] = lineages

    panel_ver_r = panel_ssh.run("/opt/gowave/gowave-server --version || /opt/gowave/gowave-server version")
    observed = (panel_ver_r.stdout or "") + "\n" + (panel_ver_r.stderr or "")
    if not panel_ver_r.ok or not output_matches_expected_version(observed, config.gowave_panel_version):
        return False, {"error": "Installed Panel does not match the configured version",
                       "expected": config.gowave_panel_version, "observed": observed.strip()[:300]}
    details["panel_version_output"] = panel_ver_r.stdout.strip()

    return True, details


#: Stages the operator's Node key in the Panel's root SSH directory. The public
#: half is rewritten from the private key rather than left as it was: a Panel with
#: the Panel installed already owns an id_ed25519 pair of its own, and OpenSSH 9.x
#: refuses to use an identity whose .pub names another key ("private key contents do
#: not match public"), which fails the whole Node deployment.
STAGE_NODE_KEY_COMMAND = (
    "mkdir -p -m 0700 /root/.ssh && cat > /root/.ssh/id_ed25519 && "
    "chmod 0600 /root/.ssh/id_ed25519 && "
    "ssh-keygen -y -f /root/.ssh/id_ed25519 > /root/.ssh/id_ed25519.pub && "
    "chmod 0644 /root/.ssh/id_ed25519.pub"
)


def deploy_node(
    panel_ssh: SSHClient,
    node_ssh: SSHClient,
    config: LiveVPSConfig,
    target_dir: str = "/opt/gowave-auto-nginx",
    lease_token: Optional[str] = None,
    node_lease_token: Optional[str] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Deploy Remote node from Panel VPS under Panel-side strace argv observer."""
    # Ensure strace on Panel and run acceptance fixtures
    strace_ok, strace_msg = ensure_strace_on_panel(panel_ssh)
    if not strace_ok:
        return False, {"error": strace_msg, "status": "INCOMPLETE"}

    acc_ok, acc_msg = run_panel_acceptance_fixtures(panel_ssh)
    if not acc_ok:
        return False, {"error": acc_msg, "status": "INCOMPLETE"}

    acme_server = ACME_MODE_URLS.get(config.acme_mode)
    if not acme_server:
        raise ValueError(f"Invalid ACME mode: {config.acme_mode}")

    # Ensure Node SSH credentials and known_hosts are staged on Panel
    node_key_path = Path(config.node_ssh_key_path or config.ssh_key_path).expanduser()
    if node_key_path.is_file():
        panel_ssh.run(
            STAGE_NODE_KEY_COMMAND,
            input_data=node_key_path.read_text(encoding="utf-8"),
        )
    node_kh_path = Path(config.node_known_hosts_path or config.ssh_known_hosts).expanduser()
    if node_kh_path.is_file():
        panel_ssh.run(
            "mkdir -p -m 0700 /root/.ssh && cat > /root/.ssh/known_hosts && chmod 0600 /root/.ssh/known_hosts",
            input_data=node_kh_path.read_text(encoding="utf-8"),
        )

    # Prepare private trace directory on Panel
    panel_ssh.run("mkdir -p -m 0700 /run/live_vps_strace && rm -f /run/live_vps_strace/node_dispatch.trace")

    # Determine STRACE_LIMIT on Panel
    limit_r = panel_ssh.run('python3 -c "import os; print(32 * os.sysconf(\'SC_PAGE_SIZE\'))"')
    strace_limit = limit_r.stdout.strip() if limit_r.ok else "131072"

    # Command to run under strace on Panel
    env_values = {
        "GOWAVE_ACME_SERVER": acme_server,
        "GOWAVE_NODE_REQUIRE_PINNED_INSTALLER": "1",
        "GOWAVE_NODE_INSTALLER_COMMIT": config.gowave_node_installer_commit,
        "GOWAVE_NODE_INSTALLER_SHA256": config.gowave_node_installer_sha256,
        "GOWAVE_NODE_VERSION": config.gowave_node_version,
        "XRAY_SERVER_VERSION": config.xray_server_version,
        "GOWAVE_REALITY_FINGERPRINT": config.reality_fingerprint,
    }
    env_vars = "\n".join(
        f"export {key}={shlex.quote(str(value))}" for key, value in env_values.items()
    )
    node_add_args = [
        f"{target_dir}/gowave-auto.sh", "node", "add",
        "--protocol-pack", str(config.node_protocol_pack),
    ]
    if config.node_vision_domain:
        node_add_args.extend(["--vision-domain", config.node_vision_domain])
    node_add_args.extend([
        "node-1",
        config.node_ip, config.node_domain, config.node_reality_domain,
        config.node_ssh_user, str(config.node_ssh_port),
    ])
    # The Panel holds one lease and the Node another: each host's management
    # command validates against the lock holder on its own host. The Panel's
    # lease rides stdin, which is already used for it, so the Node's token is
    # staged in a root-only file on the Panel and read into a distinct variable
    # — never into argv, where the strace observer would record it, and never
    # into GOWAVE_LEASE_TOKEN, which the Panel's own lock would try to validate.
    node_lease_prefix = ""
    if node_lease_token:
        stage = panel_ssh.run(
            "umask 077 && cat > /run/live_vps_node_lease && chmod 0600 /run/live_vps_node_lease",
            input_data=node_lease_token,
        )
        if not stage.ok:
            return False, {"error": "Failed staging the Node mutation lease on Panel", "status": "INCOMPLETE"}
        node_lease_prefix = 'GOWAVE_NODE_LEASE_TOKEN="$(cat /run/live_vps_node_lease)" '

    node_add_cmd = (
        f"{env_vars}\n{node_lease_prefix}strace -f -v -s {shlex.quote(strace_limit)} "
        "-e trace=execve,execveat -o /run/live_vps_strace/node_dispatch.trace "
        + " ".join(shlex.quote(str(value)) for value in node_add_args)
    )

    input_data = f"GOWAVE_LEASE: {lease_token}\n" if lease_token else None
    try:
        r = panel_ssh.run(node_add_cmd, input_data=input_data, timeout=600)
    finally:
        if node_lease_token:
            panel_ssh.run("rm -f /run/live_vps_node_lease")

    # Parse strace on Panel VPS directly without exfiltrating envp
    parse_script = r"""
import json, os, re, sys

trace_path = "/run/live_vps_strace/node_dispatch.trace"
if not os.path.exists(trace_path):
    print(json.dumps({"status": "INCOMPLETE", "error": "Trace file missing"}))
    sys.exit(0)

# Read secret key from rescue raw on Panel to check for leakage
secret_key = sys.stdin.read().strip()

exec_count = 0
secret_found = False
truncated = False
abbreviated = False
errors = []

with open(trace_path, "r", errors="replace") as f:
    for line in f:
        if "resumed>" in line:
            continue
        m = re.search(r"(?:execve|execveat)\((.*)\)", line)
        if not m:
            continue
        exec_count += 1
        args_str = m.group(1)
        if ", ...]" in args_str or "[..." in args_str:
            abbreviated = True
        if '"...' in args_str:
            truncated = True

        bracket_start = args_str.find("[")
        if bracket_start == -1:
            if "<unfinished" not in line:
                errors.append("No argv array found")
            continue
        depth = 0
        bracket_end = -1
        in_str = False
        escape = False
        for i, ch in enumerate(args_str[bracket_start:], start=bracket_start):
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        bracket_end = i
                        break
        if bracket_end != -1:
            argv_raw = args_str[bracket_start:bracket_end + 1]
            if secret_key and secret_key in argv_raw:
                secret_found = True
            if '"]...' in argv_raw or '", ...' in argv_raw or '"...' in argv_raw:
                truncated = True

# Securely remove trace file
try:
    os.remove(trace_path)
except Exception:
    pass

status = "PASS"
if secret_found:
    status = "FAIL"
elif truncated or abbreviated or errors or exec_count == 0:
    status = "INCOMPLETE"

print(json.dumps({
    "status": status,
    "exec_count": exec_count,
    "secret_found": secret_found,
    "truncated": truncated,
    "abbreviated": abbreviated,
    "errors": errors,
}))
"""
    # Fetch Panel secret key for observer check via extract_secret_key
    sec_r = panel_ssh.run(
        "(cd /opt/gowave && ./gowave-server rescue --print-secret-key-raw </dev/null 2>/dev/null) || "
        "/opt/gowave/gowave-server rescue --print-secret-key-raw </dev/null 2>/dev/null || true"
    )
    panel_secret = sec_r.stdout.strip()

    if not sec_r.ok or not panel_secret:
        observer_verdict: Dict[str, Any] = {
            "status": "INCOMPLETE", "error": "Could not obtain Panel secret for argv observer"
        }
        parse_r = SSHResult(returncode=1, stdout="", stderr="secret extraction failed")
    else:
        # python - reads its program from stdin, so source and secret cannot
        # share that stream. Keep non-secret parser source in -c argv and send
        # only the secret through stdin.
        parse_cmd = "python3 -c " + shlex.quote(parse_script)
        parse_r = panel_ssh.run(parse_cmd, input_data=panel_secret)
        observer_verdict = {}
        if not parse_r.ok:
            observer_verdict = {"status": "INCOMPLETE", "error": "Remote argv observer process failed"}
        else:
            try:
                lines = parse_r.stdout.strip().splitlines()
                for ln in reversed(lines):
                    if ln.startswith("{") and ln.endswith("}"):
                        observer_verdict = json.loads(ln)
                        break
                if not observer_verdict:
                    observer_verdict = {"status": "INCOMPLETE", "error": "Observer emitted no JSON result"}
            except Exception as e:
                observer_verdict = {"status": "INCOMPLETE", "error": f"Failed to parse observer JSON: {e}"}

    # Audit Node host state
    node_state_ok = True
    node_errors = []

    # The host records take their squad from the provisioning call, so a Panel
    # that registered a node without one is the defect task 2.1 removed. The
    # Panel-side body audit stays a container case; here the state file answers.
    panel_state_r = panel_ssh.run("cat /var/lib/gowave-auto-nginx/state.json")
    try:
        panel_state = json.loads(panel_state_r.stdout) if panel_state_r.ok else {}
    except json.JSONDecodeError:
        panel_state = {}
    registered = [entry for entry in (panel_state.get("nodes") or []) if entry.get("name") == "node-1"]
    if not registered:
        node_state_ok = False
        node_errors.append("The Panel state lists no node-1 after node add")
    elif not panel_state.get("squadUuid"):
        node_state_ok = False
        node_errors.append("The Panel state carries no squad for the registered node")

    # gowave-node and nginx active on Node
    for svc in ["gowave-node.service", "nginx.service"]:
        w_svc = node_ssh.run(f"systemctl is-active {svc}")
        if not w_svc.ok or w_svc.stdout.strip() != "active":
            node_state_ok = False
            node_errors.append(f"Node service {svc} not active")

    # Node nginx -t
    w_ng = node_ssh.run("nginx -t")
    if not w_ng.ok:
        node_state_ok = False
        node_errors.append("Node nginx -t failed")

    # Deploy hook exists and executable
    w_hook = node_ssh.run(
        "test -x /etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh || test -x /opt/gowave-node/deploy-hook.sh"
    )
    if not w_hook.ok:
        node_state_ok = False
        node_errors.append("Node deploy-hook missing or not executable")

    # Cover reality assets exist
    w_cover = node_ssh.run(
        "(test -d /var/www/gowave-auto-nginx/cover-reality && test -f /var/www/gowave-auto-nginx/cover-reality/index.html) || "
        "(test -d /opt/cover-reality && test -f /opt/cover-reality/index.html)"
    )
    if not w_cover.ok:
        node_state_ok = False
        node_errors.append("Node cover-reality assets missing")

    node_node_ver = node_ssh.run(
        "/usr/local/bin/gowave-node version || /usr/local/bin/gowave-node --version || /opt/gowave-node/gowave-node version"
    )
    node_xray_ver = node_ssh.run("/opt/gowave-node/rw-core version")
    for component, result, expected in (
        ("node", node_node_ver, config.gowave_node_version),
        ("xray_server", node_xray_ver, config.xray_server_version),
    ):
        observed = (result.stdout or "") + "\n" + (result.stderr or "")
        if not result.ok or not output_matches_expected_version(observed, expected):
            node_state_ok = False
            node_errors.append(
                f"Node {component} version mismatch: expected {expected}, observed {observed.strip()[:200]}"
            )

    overall_ok = r.ok and observer_verdict.get("status") == "PASS" and node_state_ok
    return overall_ok, {
        "dispatch_exit_code": r.returncode,
        "dispatch_stdout": (r.stdout or "").strip()[-1000:],
        "dispatch_stderr": (r.stderr or "").strip()[-1000:],
        "observer": observer_verdict,
        "node_state_ok": node_state_ok,
        "node_errors": node_errors,
    }
