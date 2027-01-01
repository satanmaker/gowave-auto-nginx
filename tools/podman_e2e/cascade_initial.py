"""Fresh interactive Cascade deployment on a disposable two-server stand."""
from __future__ import annotations

import json
import re
import secrets
import tempfile
import time
from collections import Counter
from types import SimpleNamespace

from tools.live_vps.redaction import register_secret

from . import cascade_e2e, matrix, subscription_probe, terminal_driver, topology
from .podman import Podman, wait_until
from .runner import RunContext, require

CASE_ID = "MN-CASCADE-INITIAL"
LOCAL_NAME = "Local Entry"
REMOTE_NAME = "Remote Exit"
LOCAL_COUNTRY = "NL"
REMOTE_COUNTRY = "DE"
LOCAL_FLAG = "\U0001F1F3\U0001F1F1"
REMOTE_FLAG = "\U0001F1E9\U0001F1EA"
POSITION_LOCAL_ENTRY = "local-entry"
POSITION_REMOTE_ENTRY = "remote-entry"


def _cascade_transports(protocol_pack: int) -> list[str]:
    pack = matrix.normalize_pack(protocol_pack)
    transports = ["VLESS-REALITY", "VLESS-XHTTP"]
    if matrix.pack_includes_vision(pack):
        transports.append("VLESS-VISION")
    if matrix.pack_includes_compat(pack):
        transports.append("VLESS-WS")
    transports.append("HYSTERIA2")
    return transports


def _direct_transports(protocol_pack: int) -> list[str]:
    pack = matrix.normalize_pack(protocol_pack)
    transports = _cascade_transports(pack)
    if matrix.pack_includes_compat(pack):
        transports.append("TROJAN-GRPC")
    return transports


def prepare_ssh(host: topology.MultiNodeTopology, *, container: str | None = None) -> tuple[str, str]:
    container = container or host.node_name
    prepared = getattr(host, 'temporary_password_containers', None)
    if prepared is None:
        prepared = host.temporary_password_containers = []
    if container not in prepared:
        prepared.append(container)
    password = secrets.token_urlsafe(32)
    register_secret(password)
    host.podman.exec_bash(
        container,
        "set -Eeuo pipefail\n"
        "chpasswd\n"
        "printf '%s\\n' 'PermitRootLogin yes' 'PasswordAuthentication yes' "
        "> /etc/ssh/sshd_config.d/00-e2e-password.conf\n"
        "sshd -t\n"
        "systemctl restart ssh.service\n",
        input_text=f"root:{password}\n",
        timeout=30,
    )
    fingerprint = host.podman.exec(
        container,
        ["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub", "-E", "sha256"],
        timeout=15,
    ).stdout.split()[1]
    return fingerprint, password


def _resolve_direct(composition: str, direct_entry: bool = False, direct_exit: bool = False) -> tuple[bool, bool]:
    if composition == "cascade-only":
        return False, False
    if composition == "cascade+direct-exit":
        return False, True
    if composition == "custom":
        return bool(direct_entry), bool(direct_exit)
    raise AssertionError(f"unsupported Cascade composition {composition!r}")


def _position_nodes(host: topology.MultiNodeTopology, position: str) -> tuple[dict, dict]:
    local = {
        "name": LOCAL_NAME, "country": LOCAL_COUNTRY, "flag": LOCAL_FLAG,
        "data_ip": str(host.plan.data_target_ip), "protocol_pack": host.protocol_pack,
    }
    remote = {
        "name": REMOTE_NAME, "country": REMOTE_COUNTRY, "flag": REMOTE_FLAG,
        "data_ip": str(host.plan.data_node_ip), "protocol_pack": host.node_protocol_pack,
    }
    if position == POSITION_REMOTE_ENTRY:
        return remote, local
    if position != POSITION_LOCAL_ENTRY:
        raise AssertionError(f"unsupported two-server Cascade position {position!r}")
    return local, remote


def wizard_prompts(
    host: topology.MultiNodeTopology, fingerprint: str, password: str, *, composition: str,
    position: str = POSITION_LOCAL_ENTRY, direct_entry: bool = False, direct_exit: bool = False,
) -> list[terminal_driver.Prompt]:
    prompts = []
    resolved_direct_entry, resolved_direct_exit = _resolve_direct(composition, direct_entry, direct_exit)
    entry_choice = "2" if position == POSITION_REMOTE_ENTRY else "1"

    def add(name: str, pattern: str, answer: str, *, secret: bool = False, timeout: int = 60) -> None:
        prompts.append(terminal_driver.Prompt(name, pattern, answer, secret, timeout))

    pack_prompt = r"Select protocol pack[\s\S]*?Your choice \[[1-4]\]: "

    def pack(role: str, value: int, vision_domain: str | None) -> None:
        add(f"{role}-protocol-pack", pack_prompt, str(value))
        if vision_domain:
            add(f"{role}-vision-domain", r"Vision domain \(empty — skip\): ", vision_domain)

    add("language", r"Select language / Выберите язык \[en/ru\]: ", "en")
    add("deployment", r"Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ", "3")
    add("panel", r"Panel domain \([^\n]*\): ", host.panel_domain)
    add("local-reality", r"REALITY domain \(SNI;[^\n]*\): ", host.reality_domain)
    pack("local", host.protocol_pack, host.vision_domain)
    add("cover", r"Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ", topology.COVER_DOMAIN)
    add("email", r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email)
    add("local-routing", r"Choose 1-4 or preset \[current: off\]: ", "off")
    add("remote-count", r"How many remote nodes should be onboarded\? ", "1")
    add("remote", r"Node 1 primary domain \([^\n]*\): ", host.node_domain)
    add("remote-reality", r"Node 1 REALITY domain \(the REALITY SNI\): ", host.node_reality_domain)
    pack("remote", host.node_protocol_pack, host.node_vision_domain)
    add("remote-routing", r"Choose 1-4 or preset \[current: off\]: ", "off")
    add("shared-domain", r"Do all servers share one registered domain\? \[y/N\]: ", "n")
    add("client-routing", r"Choose 1-3 \[1\]: ", "1")

    def cascade(prefix: str, mode: str, de: bool = False, dx: bool = False) -> None:
        add(f"{prefix}cascade", r"Configure Cascade routing between nodes now\? \[y/N\]: ", "y")
        add(f"{prefix}entry", r"Select Entry node \[1-2\] \(0 to finish\): ", entry_choice)
        add(f"{prefix}exit", r"Select Exit node for [^\n]* \[1-1\]: ", "1")
        add(f"{prefix}composition", r"Cascade subscription composition for [^\n]*\[1\]: ", mode)
        if mode == "3":
            add(f"{prefix}direct-entry", r"Grant direct Entry access in this Cascade's squad\? \[y/N\]: ",
                "y" if de else "n")
            add(f"{prefix}direct-exit", r"Grant direct Exit access in this Cascade's squad\? \[Y/n\]: ",
                "y" if dx else "n")
        add(f"{prefix}shared-access", r"Enable shared access\? \[y/N\]: ", "n")

    cascade("default-", "")
    default = composition == "cascade+direct-exit"
    add("review-default", r"Choose an action: ", "1" if default else "c")
    if not default:
        if composition == "custom":
            cascade("custom-", "3", resolved_direct_entry, resolved_direct_exit)
        else:
            cascade("custom-", "3", True, False)
        add("review-custom", r"Choose an action: ", "1" if composition == "custom" else "c")
    if composition == "cascade-only":
        cascade("", "2")
        add("apply", r"Choose an action: ", "1")
    country = r"(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): "
    add("local-country", country, LOCAL_COUNTRY, timeout=600)
    add("local-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", LOCAL_NAME)
    add("ssh-fingerprint", r"Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ", fingerprint, timeout=300)
    add("ssh-password", r"SSH password for [^\n]*: ", password, secret=True)
    add("remote-country", country, REMOTE_COUNTRY, timeout=180)
    add("remote-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", REMOTE_NAME)
    return prompts


def install(host: topology.MultiNodeTopology, *, invalid_user_id: bool = False,
            composition: str = "cascade-only", position: str = POSITION_LOCAL_ENTRY,
            direct_entry: bool = False, direct_exit: bool = False) -> tuple[list[str], int]:
    host.podman.exec_bash(
        host.target_name,
        "apt-get update -qq && apt-get install -y -qq python3 curl ca-certificates util-linux",
        timeout=300,
    )
    fingerprint, password = prepare_ssh(host)
    engine = host.engine_client()
    with tempfile.TemporaryDirectory(dir=host.context.secret_dir) as scratch:
        for binary in ("xray", "mihomo"):
            source = f"/usr/local/bin/{binary}"
            extracted = f"{scratch}/{binary}"
            host.podman._run(["cp", f"{engine}:{source}", extracted], timeout=30)
            host.podman._run(["cp", extracted, f"{host.target_name}:/run/{binary}"], timeout=30)
    resolved_direct_entry, resolved_direct_exit = _resolve_direct(composition, direct_entry, direct_exit)
    entry, exit_node = _position_nodes(host, position)
    if composition == "custom":
        expected_egress = json.dumps({LOCAL_NAME: str(host.plan.data_target_ip),
                                      REMOTE_NAME: str(host.plan.data_node_ip)})
    elif resolved_direct_entry:
        expected_egress = entry["data_ip"]
    else:
        expected_egress = exit_node["data_ip"]
    env = {
        "GOWAVE_REACHABILITY": "never",
        "GOWAVE_COUNTRY_LOOKUP_URL": f"http://{host.plan.echo_ip}:1/country",
        "GOWAVE_PROBE_XRAY_BIN": "/run/xray",
        "GOWAVE_PROBE_MIHOMO_BIN": "/run/mihomo",
        "GOWAVE_PROBE_RECEIVER_HOST": host.plan.data_echo_ip,
        "GOWAVE_PROBE_RECEIVER_TCP_PORT": str(topology.ECHO_HTTP_PORT),
        "GOWAVE_PROBE_RECEIVER_UDP_PORT": str(topology.ECHO_UDP_PORT),
        "GOWAVE_PROBE_EXPECTED_EGRESS": expected_egress,
        "GOWAVE_PROBE_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
        "PAGER": "cat",
    }
    argv = [host.podman.binary, "exec", "-it"]
    for key, value in env.items():
        argv.extend(["--env", f"{key}={value}"])
    argv.extend([host.target_name, "bash", f"{topology.REPO_IN_CONTAINER}/gowave-auto.sh", "install"])
    entry_key = "node-1" if position == POSITION_REMOTE_ENTRY else "local-node"
    exit_key = "local-node" if position == POSITION_REMOTE_ENTRY else "node-1"

    def review_expect(comp: str, de: bool, dx: bool) -> tuple[str, str]:
        pair = (f"composition={comp}, direct_entry={'yes' if de else 'no'}, "
                f"direct_exit={'yes' if dx else 'no'}, entry_routing=off")
        permissions = ["Cascade"]
        if de:
            permissions.append(f"direct Entry ({entry_key})")
        if dx:
            permissions.append(f"direct Exit ({exit_key})")
        return pair, f"Effective route permissions (cascade-1): {', '.join(permissions)} ("

    completed = []
    with terminal_driver.TerminalDriver(argv) as terminal:
        for prompt in wizard_prompts(
            host, fingerprint, password, composition=composition, position=position,
            direct_entry=direct_entry, direct_exit=direct_exit,
        ):
            try:
                terminal.expect(prompt.pattern, timeout_seconds=prompt.timeout_seconds, name=prompt.name)
                if prompt.name == "default-exit":
                    warning = "Warning: Local Entry node selected." in terminal.transcript()
                    if position == POSITION_LOCAL_ENTRY:
                        require(CASE_ID, warning,
                                "Wizard did not warn about local Entry before asking for the Exit")
                        completed.append("local-entry-warning")
                    else:
                        require(CASE_ID, not warning,
                                "Wizard warned about local Entry when the Entry node was remote")
                if prompt.name in {"review-default", "review-custom", "apply"}:
                    review = terminal.transcript().rsplit("Review the plan. No server has been changed yet:", 1)[-1]
                    if prompt.name == "review-default":
                        pair, permissions = review_expect("cascade+direct-exit", False, True)
                    elif prompt.name == "review-custom":
                        if composition == "custom":
                            pair, permissions = review_expect(
                                "custom", resolved_direct_entry, resolved_direct_exit)
                        else:
                            pair, permissions = review_expect("custom", True, False)
                    else:
                        pair, permissions = review_expect("cascade-only", False, False)
                    require(CASE_ID, pair in review and permissions in review,
                            f"Wizard review did not show the chosen routes: {prompt.name}")
                if invalid_user_id and prompt.name == "remote-name":
                    state_path = "/var/lib/gowave-auto-nginx/state.json"
                    host.podman.exec(
                        host.target_name,
                        ["env", f"PYTHONPATH={topology.REPO_IN_CONTAINER}", "python3", "-c",
                         "import json,sys; from modules.api_client import atomic_write_state; "
                         "path=sys.argv[1]; state=json.load(open(path,encoding='utf-8')); "
                         "assert type(state['defaultUserId']) is int and state['defaultUserId'] > 0; "
                         "state['defaultUserId']=True; atomic_write_state(state,path)", state_path],
                        timeout=15,
                    )
                terminal.send(prompt.answer, secret=prompt.secret)
            except terminal_driver.TerminalDriverError:
                raise AssertionError(f"Wizard did not complete prompt: {prompt.name}") from None
            completed.append(prompt.name)
            host.context.evidence_text("cascade-wizard-progress.txt", "\n".join(completed) + "\n")
        try:
            terminal.expect(
                r"GoWave Auto NGINX Installation Complete|Some nodes failed\. Select a node to retry, or skip:|"
                r"Missing or invalid defaultUserId in installer state",
                timeout_seconds=600,
                name="deployment-outcome",
            )
            transcript = terminal.transcript()
            if "Some nodes failed. Select a node to retry, or skip:" in transcript:
                phase = re.search(
                    r": failed \(phase: (machine_binding|add_node|revoke|stop_agent|verify), reason:",
                    transcript,
                )
                markers = {
                    "deployment": "Connecting to deploy ",
                    "hardening": "Installing prerequisites and configuring security on ",
                    "acme": "Obtaining certificates and configuring NGINX on ",
                    "verification": "Checking services and effective security on ",
                    "deployment_failed": "Remote Node deployment failed;",
                    "activation_failed": "Remote Node Phase-2 standard profile activation failed;",
                    "ssh_reachable": "SSH reachable:",
                    "ssh_unreachable": "SSH unreachable:",
                    "registered": "registered in the Panel as ",
                    "timeout": "timed out",
                    "connection_refused": "Connection refused",
                    "dns_failure": "Could not resolve host",
                }
                report = {
                    "case": CASE_ID, "run_id": host.context.run_id,
                    "composition": composition, "position": position,
                    "failed_phase": phase[1] if phase else "unknown",
                    "observed": [key for key, message in markers.items() if message in transcript],
                }
                try:
                    host.context.evidence_text("cascade-onboarding-failure.json", json.dumps(report) + "\n")
                except OSError:
                    report["observed"].append("evidence_write_failed")
                raise AssertionError(
                    f"Wizard reported failed node onboarding and offered a retry: "
                    f"phase={report['failed_phase']}, observed={report['observed']}"
                )
            status = terminal.finish(timeout_seconds=30)
        except terminal_driver.TerminalDriverError:
            transcript = terminal.transcript()
            try:
                host.context.evidence_text(
                    "cascade-outcome-failure.txt", transcript[-6000:],
                )
            except OSError:
                pass
            if "Could not record the machine binding" in transcript:
                raise AssertionError("Wizard could not record the remote machine binding") from None
            raise AssertionError(
                "Wizard did not complete the deployment after onboarding: "
                f"{transcript[-1200:]!r}") from None
        outcome = terminal.transcript()
    if invalid_user_id:
        require(CASE_ID, status == 2 and "Missing or invalid defaultUserId in installer state" in outcome
                and "GoWave Auto NGINX Installation Complete" not in outcome,
                "Wizard did not refuse the corrupted default-user identity after onboarding")
    else:
        require(CASE_ID, status == 0 and "GoWave Auto NGINX Installation Complete" in outcome,
                f"Wizard did not finish installation successfully (exit {status})")
    return completed, status


def _squad_ids(user: dict) -> set[str]:
    return {
        str(item.get("uuid")) if isinstance(item, dict) else str(item)
        for item in (user.get("activeInternalSquads") or [])
    }


def verify(host: topology.MultiNodeTopology, *, composition: str,
           position: str = POSITION_LOCAL_ENTRY, direct_entry: bool = False,
           direct_exit: bool = False, include_mvp_squad: bool = False,
           expected_groups: set[str] | None = None) -> dict:
    product = SimpleNamespace(host=host)
    state = cascade_e2e._panel_state(product)
    cascades = state.get("cascades") or {}
    require(CASE_ID, set(cascades) == {"cascade-1"}, "expected exactly the Cascade selected in the Wizard")
    cascade = cascades["cascade-1"]
    resolved_direct_entry, resolved_direct_exit = _resolve_direct(composition, direct_entry, direct_exit)
    require(CASE_ID, cascade.get("composition") == composition
            and cascade.get("direct_entry") is resolved_direct_entry
            and cascade.get("direct_exit") is resolved_direct_exit,
            "applied state differs from the selected composition")
    user = cascade_e2e._user_record(product, "default-user")
    short_uuid = user.get("shortUuid")
    require(CASE_ID, bool(short_uuid) and user.get("status") == "ACTIVE", "installer default-user is not active")
    register_secret(short_uuid)
    groups = _squad_ids(user)
    expected_groups = expected_groups or {cascade["client_squad_uuid"]}
    require(CASE_ID, groups == expected_groups,
            f"default-user groups differ from the selected memberships: {sorted(groups)} vs {sorted(expected_groups)}")
    trunk_name = cascade["trunk"]["service_user_name"]

    def trunk_usage() -> int:
        record = cascade_e2e._user_record(product, trunk_name)
        counter = (record.get("userTraffic") or {}).get("usedTrafficBytes")
        require(CASE_ID, type(counter) is int, "Panel did not report the Trunk service counter")
        return counter

    entry, exit_node = _position_nodes(host, position)
    cascade_transports = _cascade_transports(entry["protocol_pack"])
    egress = {
        f"{entry['flag']} {entry['country']} → {exit_node['flag']} {exit_node['country']} {transport}":
            exit_node["data_ip"]
        for transport in cascade_transports
    }

    def direct_records(node: dict) -> dict[str, str]:
        transports = _direct_transports(node["protocol_pack"])
        return {f"{node['flag']} {node['name']} {transport}": node["data_ip"] for transport in transports}

    if resolved_direct_entry or include_mvp_squad:
        egress.update(direct_records(entry))
    if resolved_direct_exit or include_mvp_squad:
        egress.update(direct_records(exit_node))
    expected = Counter(egress.keys())
    require(CASE_ID, len(egress) == sum(expected.values()),
            "expected subscription labels are not unique")
    expected_hy2 = sum(1 for remark in expected if remark.rsplit(" ", 1)[-1] == "HYSTERIA2")
    engine_container = host.engine_client()
    ca = f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"
    probe = f"{topology.REPO_IN_CONTAINER}/tools/podman_e2e/cascade_probe.py"
    before = trunk_usage()
    measurements = []
    for engine, suffix, agent, flag in (
        ("xray", "v2ray-json", "v2rayNG/1.9.0", "--remarks"),
        ("mihomo", "mihomo", "ClashMeta/1.19.0", "--proxy"),
    ):
        fetch = host.podman.exec(
            engine_container,
            ["python3", "-c", "import ssl,sys,urllib.request; "
             "request=urllib.request.Request(sys.stdin.readline().strip(),headers={'User-Agent':sys.argv[2]}); "
             "sys.stdout.buffer.write(urllib.request.urlopen(request,context=ssl.create_default_context(cafile=sys.argv[1]),timeout=15).read())",
             ca, agent],
            input_text=f"https://{host.panel_domain}/api/sub/{short_uuid}/{suffix}\n",
            check=False, timeout=30,
        )
        require(CASE_ID, fetch.returncode == 0, f"{engine} could not fetch the default-user subscription")
        if engine == "xray":
            _, profiles = subscription_probe.load_profiles(fetch.stdout)
            observed = Counter(item.get("remarks") for item in profiles)
            hy2_endpoints = [identity[1:3] for profile in profiles for outbound in profile.get("outbounds", [])
                             if (identity := subscription_probe.outbound_identity(outbound))
                             and identity[0] == "hysteria2"]
        else:
            endpoints = subscription_probe.scan_mihomo(fetch.stdout)["proxy_endpoints"]
            observed = Counter(item.get("name") for item in endpoints)
            hy2_endpoints = [(item.get("server"), item.get("port")) for item in endpoints
                             if item.get("type") == "hysteria2"]
        require(CASE_ID, observed == expected,
                f"{engine} subscription differs from the exact selected transport set: "
                f"missing={sorted((expected - observed).elements())} extra={sorted((observed - expected).elements())}")
        require(CASE_ID, len(hy2_endpoints) == expected_hy2
                and all(str(port) == "443" for _, port in hy2_endpoints),
                f"{engine} did not receive the selected Hysteria2 endpoints on UDP/443: {hy2_endpoints!r}")
        for remark in sorted(expected):
            source_ip = egress[remark]
            transport = remark.rsplit(" ", 1)[-1]
            marker = secrets.token_hex(16)
            hy2 = transport == "HYSTERIA2"
            args = ["python3", probe, engine, "--config-file", "/dev/stdin", "--ca", ca,
                    "--echo-ip", host.plan.data_echo_ip, flag, remark]
            if hy2:
                args.extend(["--udp", "--udp-marker", marker])
            deadline = time.monotonic() + 45
            while True:
                result = host.podman.exec(engine_container, args, input_text=fetch.stdout, check=False, timeout=60)
                if result.returncode == 0 or time.monotonic() >= deadline:
                    break
                time.sleep(1.5)
            require(CASE_ID, result.returncode == 0,
                    f"{engine}/{remark} client did not deliver the probe: "
                    f"{(result.stderr or result.stdout or '')[-500:]}")
            facts = json.loads(result.stdout)
            request_id = (facts.get("http") or {}).get("request_id")
            receiver = cascade_e2e._echo_diagnostics(product)
            tcp_hits = [event for event in receiver["requests"] if event.get("request_id") == request_id]
            require(CASE_ID, len(tcp_hits) == 1 and tcp_hits[0]["source_ip"] == source_ip,
                    f"{engine}/{remark}: receiver did not confirm the selected egress")
            if hy2:
                udp_hits = [event for event in receiver["udp_requests"] if event.get("payload_text") == marker]
                require(CASE_ID, (facts.get("udp") or {}).get("ok") and len(udp_hits) == 1
                        and udp_hits[0]["source_ip"] == source_ip,
                        f"{engine}/{remark}: receiver did not confirm the marked UDP payload on port 443")
            measurements.append({"engine": engine, "transport": transport, "remark": remark, "source_ip": source_ip,
                                 "request_id": request_id, "udp_marker": marker if hy2 else None})
    require(CASE_ID, wait_until(lambda: trunk_usage() > before, 90, "Cascade Trunk accounting"),
            "independent client traffic did not increase the selected Trunk counter")
    return {"position": position, "composition": composition,
            "direct_entry": resolved_direct_entry, "direct_exit": resolved_direct_exit,
            "include_mvp_squad": include_mvp_squad, "transfers": measurements,
            "trunk_before": before, "trunk_after": trunk_usage()}


def verify_group_intersection(host: topology.MultiNodeTopology, *, composition: str,
                              position: str = POSITION_LOCAL_ENTRY,
                              direct_entry: bool = False, direct_exit: bool = False) -> dict:
    product = SimpleNamespace(host=host)
    state = cascade_e2e._panel_state(product)
    mvp_squad = str(state.get("squadUuid") or "")
    require(CASE_ID, bool(mvp_squad), "installer state has no Default MVP Squad to intersect")
    cascade = (state.get("cascades") or {}).get("cascade-1") or {}
    client_squad = str(cascade.get("client_squad_uuid") or "")
    require(CASE_ID, bool(client_squad), "cascade-1 client squad unavailable")
    user = cascade_e2e._user_record(product, "default-user")
    user_id = str(user.get("uuid") or user.get("id") or "")
    require(CASE_ID, bool(user_id), "default-user identifier unavailable")
    before = _squad_ids(user)
    require(CASE_ID, before == {client_squad},
            f"default-user groups before intersection differ: {sorted(before)}")
    cascade_e2e._set_user_squads(product, user_id, [client_squad, mvp_squad])
    rc_reapply, out_reapply, err_reapply = cascade_e2e._run_gowave_cli(
        product, "cascade reapply --yes",
    )
    require(CASE_ID, rc_reapply == 0,
            f"cascade reapply after group intersection failed: {out_reapply}\n{err_reapply}")
    cascade_e2e.wait_for_node_sync(product)
    after = _squad_ids(cascade_e2e._user_record(product, "default-user"))
    require(CASE_ID, after == {client_squad, mvp_squad},
            f"Panel did not keep the overlapping groups: {sorted(after)}")
    facts = verify(
        host, composition=composition, position=position, direct_entry=direct_entry,
        direct_exit=direct_exit, include_mvp_squad=True, expected_groups={client_squad, mvp_squad},
    )
    facts["groups_before"] = sorted(before)
    facts["groups_after"] = sorted(after)
    return facts


def _run_installation(context: RunContext, distribution: str, vision: bool,
                      node_vision: bool, panel_version: str | None, *,
                      panel_pack: int | None = None, node_pack: int | None = None,
                      invalid_user_id: bool = False,
                      composition: str = "cascade-only", position: str = POSITION_LOCAL_ENTRY,
                      direct_entry: bool = False, direct_exit: bool = False,
                      intersection: bool = False) -> dict:
    if panel_pack is None:
        panel_pack = 4 if vision else 3
    if node_pack is None:
        node_pack = 4 if node_vision else 3
    panel_pack = matrix.normalize_pack(panel_pack)
    node_pack = matrix.normalize_pack(node_pack)
    vision = matrix.pack_includes_vision(panel_pack)
    node_vision = matrix.pack_includes_vision(node_pack)
    if invalid_user_id:
        directory = "initial-cascade-invalid-id"
    else:
        directory = f"initial-cascade-{composition}"
        if position != POSITION_LOCAL_ENTRY:
            directory += f"-{position}"
        if composition == "custom":
            directory += f"-de-{int(bool(direct_entry))}-dx-{int(bool(direct_exit))}"
        if intersection:
            directory += "-intersection"
    isolated = RunContext(
        "multi-node", context.artifact_dir / directory, int(context.remaining()),
        distribution=distribution, campaign_id=context.campaign_id,
    )
    isolated.product_root = context.product_root
    isolated.harness_root = context.harness_root
    isolated.client_build_context = context.client_build_context
    podman = Podman(isolated)
    podman.register_cleanup()
    context.add_cleanup(isolated.run_cleanup)
    host = topology.MultiNodeTopology(
        podman, distribution=distribution,
        vision_domain=topology.VISION_DOMAIN if vision else None,
        node_vision_domain=topology.NODE_VISION_DOMAIN if node_vision else None,
        panel_version=panel_version,
        protocol_pack=panel_pack, node_protocol_pack=node_pack,
    ).create()
    if invalid_user_id:
        prompts, status = install(host, invalid_user_id=True)
        product = SimpleNamespace(host=host)
        state = cascade_e2e._panel_state(product)
        user = cascade_e2e._user_record(product, "default-user")
        api_status, body = cascade_e2e._panel_api(product, "GET", "/api/nodes")
        response = body.get("response") if isinstance(body, dict) else None
        nodes = response.get("nodes") if isinstance(response, dict) else response
        require(CASE_ID, api_status == 200 and isinstance(nodes, list)
                and Counter(node.get("name") for node in nodes if isinstance(node, dict))
                == Counter((LOCAL_NAME, REMOTE_NAME)),
                "Panel did not confirm both nodes after refusing the invalid identity")
        require(CASE_ID, state.get("defaultUserId") is True and not state.get("cascades")
                and not state.get("cascadeRetiredRoutes") and user.get("status") == "ACTIVE"
                and not user.get("activeInternalSquads"),
                "invalid identity run created Cascade state or changed default-user permissions")
        require(CASE_ID, not isolated.run_cleanup(), "could not clean up the invalid identity stand")
        return {"wizard_prompts": prompts, "exit": status, "cascade_count": len(state.get("cascades") or {})}
    refused = podman.exec(
        host.target_name,
        ["env", "GOWAVE_WIZARD_LANG=en", "bash", f"{topology.REPO_IN_CONTAINER}/gowave-auto.sh", "install"],
        check=False, timeout=15,
    )
    require(CASE_ID, refused.returncode == 2 and "needs a terminal to run the setup wizard" in refused.stderr,
            "argument-free install without a terminal did not refuse with usage status")
    for path in ("state.json", "deployment/active.json", "recovery/journal.json"):
        residue = podman.exec(host.target_name, ["test", "!", "-e", f"/var/lib/gowave-auto-nginx/{path}"],
                              check=False, timeout=10)
        require(CASE_ID, residue.returncode == 0, f"non-interactive refusal left {path}")
    prompts, _ = install(
        host, composition=composition, position=position,
        direct_entry=direct_entry, direct_exit=direct_exit,
    )
    host.context.evidence_text("cascade-stage.txt", f"verify-initial {composition} {position}\n")
    facts = verify(
        host, composition=composition, position=position,
        direct_entry=direct_entry, direct_exit=direct_exit,
    )
    result = {
        "no_terminal_exit": refused.returncode, "wizard_prompts": prompts,
        "position": facts["position"], "composition": facts["composition"],
        "direct_entry": facts["direct_entry"], "direct_exit": facts["direct_exit"],
        "transfers": facts["transfers"], "trunk_before": facts["trunk_before"],
        "trunk_after": facts["trunk_after"],
    }
    if intersection:
        host.context.evidence_text("cascade-stage.txt", f"group-intersection {composition} {position}\n")
        result["group_intersection"] = verify_group_intersection(
            host, composition=composition, position=position,
            direct_entry=direct_entry, direct_exit=direct_exit,
        )
    require(CASE_ID, not isolated.run_cleanup(), "could not clean up the isolated Cascade stand")
    return result


def case_initial_cascade(context: RunContext, distribution: str, vision: bool,
                         node_vision: bool, panel_version: str | None, *,
                         panel_pack: int | None = None, node_pack: int | None = None) -> dict:
    if panel_pack is None:
        panel_pack = 4 if vision else 3
    if node_pack is None:
        node_pack = 4 if node_vision else 3
    panel_pack = matrix.normalize_pack(panel_pack)
    node_pack = matrix.normalize_pack(node_pack)
    vision = matrix.pack_includes_vision(panel_pack)
    node_vision = matrix.pack_includes_vision(node_pack)
    packs = {"panel_pack": panel_pack, "node_pack": node_pack}
    initial = _run_installation(
        context, distribution, vision, node_vision, panel_version,
        **packs, intersection=True,
    )
    evidence = {
        "no_terminal_exit": initial["no_terminal_exit"],
        "wizard_prompts": initial["wizard_prompts"],
        "position": initial["position"],
        "composition": initial["composition"],
        "direct_entry": initial["direct_entry"],
        "direct_exit": initial["direct_exit"],
        "transfers": initial["transfers"],
        "trunk_before": initial["trunk_before"],
        "trunk_after": initial["trunk_after"],
        "group_intersection": initial.get("group_intersection"),
    }
    evidence["invalid_default_user_id"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs, invalid_user_id=True,
    )
    evidence["custom_direct_entry"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs,
        composition="custom", direct_entry=True, direct_exit=False,
    )
    evidence["default_direct_exit"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs,
        composition="cascade+direct-exit",
    )
    evidence["reverse_cascade_only"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs,
        composition="cascade-only", position=POSITION_REMOTE_ENTRY, intersection=True,
    )
    evidence["reverse_custom_both"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs,
        composition="custom", position=POSITION_REMOTE_ENTRY, direct_entry=True, direct_exit=True,
    )
    evidence["reverse_default_direct_exit"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, **packs,
        composition="cascade+direct-exit", position=POSITION_REMOTE_ENTRY,
    )
    return evidence
