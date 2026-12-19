"""Fresh interactive Cascade deployment on a disposable two-server stand."""
from __future__ import annotations

import json
import re
import secrets
import tempfile
from collections import Counter
from types import SimpleNamespace

from tools.live_vps.redaction import register_secret

from . import cascade_e2e, subscription_probe, terminal_driver, topology
from .podman import Podman, wait_until
from .runner import RunContext, require

CASE_ID = "MN-CASCADE-INITIAL"
LOCAL_NAME = "Local Entry"
REMOTE_NAME = "Remote Exit"


def prepare_ssh(host: topology.MultiNodeTopology, *, container: str | None = None) -> tuple[str, str]:
    container = container or host.node_name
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


def wizard_prompts(
    host: topology.MultiNodeTopology, fingerprint: str, password: str, *, composition: str,
) -> list[terminal_driver.Prompt]:
    prompts = []

    def add(name: str, pattern: str, answer: str, *, secret: bool = False, timeout: int = 60) -> None:
        prompts.append(terminal_driver.Prompt(name, pattern, answer, secret, timeout))

    def vision(role: str, domain: str, enabled: str | None) -> None:
        add(f"{role}-vision", rf"Enable VLESS TLS Vision for {re.escape(domain)}\? \[y/N\]: ",
            "y" if enabled else "n")
        if enabled:
            add(f"{role}-vision-domain", r"Vision domain \(empty — skip\): ", enabled)

    add("language", r"Select language / Выберите язык \[en/ru\]: ", "en")
    add("deployment", r"Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ", "3")
    add("panel", r"Panel domain \([^\n]*\): ", host.panel_domain)
    add("local-reality", r"REALITY domain \(SNI;[^\n]*\): ", host.reality_domain)
    vision("local", host.panel_domain, host.vision_domain)
    add("cover", r"Cover domain (?:\[[^\n]*\]|\([^\n]*\)): ", topology.COVER_DOMAIN)
    add("email", r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email)
    add("local-routing", r"Choose 1-4 or preset \[current: off\]: ", "off")
    add("remote-count", r"How many remote nodes should be onboarded\? ", "1")
    add("remote", r"Node 1 primary domain \([^\n]*\): ", host.node_domain)
    add("remote-reality", r"Node 1 REALITY domain \(the REALITY SNI\): ", host.node_reality_domain)
    vision("remote", host.node_domain, host.node_vision_domain)
    add("remote-routing", r"Choose 1-4 or preset \[current: off\]: ", "off")
    add("shared-domain", r"Do all servers share one registered domain\? \[y/N\]: ", "n")
    add("client-routing", r"Choose 1-3 \[1\]: ", "1")
    def cascade(prefix: str, composition: str) -> None:
        add(f"{prefix}cascade", r"Configure Cascade routing between nodes now\? \[y/N\]: ", "y")
        add(f"{prefix}entry", r"Select Entry node \[1-2\] \(0 to finish\): ", "1")
        add(f"{prefix}exit", r"Select Exit node for [^\n]* \[1-1\]: ", "1")
        add(f"{prefix}composition", r"Cascade subscription composition for [^\n]*\[1\]: ", composition)

    cascade("default-", "")
    default = composition == "cascade+direct-exit"
    add("review-default", r"Choose an action: ", "1" if default else "c")
    if not default:
        cascade("custom-", "3")
        add("custom-direct-entry", r"Grant direct Entry access in this Cascade's squad\? \[y/N\]: ", "y")
        add("custom-direct-exit", r"Grant direct Exit access in this Cascade's squad\? \[Y/n\]: ", "n")
        add("review-custom", r"Choose an action: ", "1" if composition == "custom" else "c")
    if composition == "cascade-only":
        cascade("", "2")
        add("apply", r"Choose an action: ", "1")
    country = r"(?:Enter the two-letter code of its exit country|Press Enter to confirm, or type a two-letter country code): "
    add("local-country", country, "NL", timeout=600)
    add("local-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", LOCAL_NAME)
    add("ssh-fingerprint", r"Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ", fingerprint, timeout=300)
    add("ssh-password", r"SSH password for [^\n]*: ", password, secret=True)
    add("remote-country", country, "DE", timeout=180)
    add("remote-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", REMOTE_NAME)
    return prompts


def install(host: topology.MultiNodeTopology, *, invalid_user_id: bool = False,
            composition: str = "cascade-only") -> tuple[list[str], int]:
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
    env = {
        "GOWAVE_REACHABILITY": "never",
        "GOWAVE_COUNTRY_LOOKUP_URL": f"http://{host.plan.echo_ip}:1/country",
        "GOWAVE_PROBE_XRAY_BIN": "/run/xray",
        "GOWAVE_PROBE_MIHOMO_BIN": "/run/mihomo",
        "GOWAVE_PROBE_RECEIVER_HOST": host.plan.data_echo_ip,
        "GOWAVE_PROBE_RECEIVER_TCP_PORT": str(topology.ECHO_HTTP_PORT),
        "GOWAVE_PROBE_RECEIVER_UDP_PORT": str(topology.ECHO_UDP_PORT),
        "GOWAVE_PROBE_EXPECTED_EGRESS": json.dumps({LOCAL_NAME: host.plan.data_target_ip,
                                                   REMOTE_NAME: host.plan.data_node_ip}) if composition == "custom"
        else host.plan.data_node_ip,
        "GOWAVE_PROBE_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
        "PAGER": "cat",
    }
    argv = [host.podman.binary, "exec", "-it"]
    for key, value in env.items():
        argv.extend(["--env", f"{key}={value}"])
    argv.extend([host.target_name, "bash", f"{topology.REPO_IN_CONTAINER}/gowave-auto.sh", "install"])
    completed = []
    with terminal_driver.TerminalDriver(argv) as terminal:
        for prompt in wizard_prompts(host, fingerprint, password, composition=composition):
            try:
                terminal.expect(prompt.pattern, timeout_seconds=prompt.timeout_seconds, name=prompt.name)
                if prompt.name == "default-exit":
                    require(CASE_ID, "Warning: Local Entry node selected." in terminal.transcript(),
                            "Wizard did not warn about local Entry before asking for the Exit")
                    completed.append("local-entry-warning")
                if prompt.name in {"review-default", "review-custom"}:
                    review = terminal.transcript().rsplit("Review the plan. No server has been changed yet:", 1)[-1]
                    composition, permissions = (
                        ("composition=cascade+direct-exit, direct_entry=no, direct_exit=yes, entry_routing=off",
                         "Cascade, direct Exit (node-1)")
                        if prompt.name == "review-default" else
                        ("composition=custom, direct_entry=yes, direct_exit=no, entry_routing=off",
                         "Cascade, direct Entry (local-node)")
                    )
                    require(CASE_ID, composition in review and
                            f"Effective route permissions (cascade-1): {permissions} (" in review,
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
            if "Some nodes failed. Select a node to retry, or skip:" in terminal.transcript():
                raise AssertionError("Wizard reported failed node onboarding and offered a retry")
            status = terminal.finish(timeout_seconds=30)
        except terminal_driver.TerminalDriverError:
            transcript = terminal.transcript()
            if "Could not record the machine binding" in transcript:
                raise AssertionError("Wizard could not record the remote machine binding") from None
            raise AssertionError("Wizard did not complete the deployment after onboarding") from None
        outcome = terminal.transcript()
    if invalid_user_id:
        require(CASE_ID, status == 2 and "Missing or invalid defaultUserId in installer state" in outcome
                and "GoWave Auto NGINX Installation Complete" not in outcome,
                "Wizard did not refuse the corrupted default-user identity after onboarding")
    else:
        require(CASE_ID, status == 0 and "GoWave Auto NGINX Installation Complete" in outcome,
                f"Wizard did not finish installation successfully (exit {status})")
    return completed, status


def verify(host: topology.MultiNodeTopology, *, composition: str) -> dict:
    product = SimpleNamespace(host=host)
    state = cascade_e2e._panel_state(product)
    cascades = state.get("cascades") or {}
    require(CASE_ID, set(cascades) == {"cascade-1"}, "expected exactly the Cascade selected in the Wizard")
    cascade = cascades["cascade-1"]
    direct_entry = composition == "custom"
    direct_exit = composition == "cascade+direct-exit"
    require(CASE_ID, cascade.get("composition") == composition and cascade.get("direct_entry") is direct_entry
            and cascade.get("direct_exit") is direct_exit, "applied state differs from the selected composition")
    user = cascade_e2e._user_record(product, "default-user")
    short_uuid = user.get("shortUuid")
    require(CASE_ID, bool(short_uuid) and user.get("status") == "ACTIVE", "installer default-user is not active")
    register_secret(short_uuid)
    groups = {item.get("uuid") for item in user.get("activeInternalSquads", [])}
    require(CASE_ID, groups == {cascade["client_squad_uuid"]}, "default-user lacks the selected Cascade-only membership")
    trunk_name = cascade["trunk"]["service_user_name"]

    def trunk_usage() -> int:
        record = cascade_e2e._user_record(product, trunk_name)
        counter = (record.get("userTraffic") or {}).get("usedTrafficBytes")
        require(CASE_ID, type(counter) is int, "Panel did not report the Trunk service counter")
        return counter

    transports = {"VLESS-REALITY", "VLESS-XHTTP", "VLESS-WS", "HYSTERIA2"}
    if host.vision_domain:
        transports.add("VLESS-VISION")
    egress = {f"🇳🇱 NL → 🇩🇪 DE {transport}": host.plan.data_node_ip for transport in transports}
    if direct_entry or direct_exit:
        direct_transports = (transports - {"VLESS-VISION"}) | {"TROJAN-GRPC"}
        if (host.vision_domain if direct_entry else host.node_vision_domain):
            direct_transports.add("VLESS-VISION")
        label = f"🇳🇱 {LOCAL_NAME}" if direct_entry else f"🇩🇪 {REMOTE_NAME}"
        source = host.plan.data_target_ip if direct_entry else host.plan.data_node_ip
        egress.update({f"{label} {transport}": source for transport in direct_transports})
    expected = Counter(egress.keys())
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
        require(CASE_ID, observed == expected, f"{engine} subscription differs from the exact selected transport set")
        require(CASE_ID, len(hy2_endpoints) == (2 if direct_entry or direct_exit else 1)
                and all(str(port) == "443" for _, port in hy2_endpoints),
                f"{engine} did not receive the selected Hysteria2 endpoints on UDP/443")
        for remark in sorted(expected):
            source_ip = egress[remark]
            transport = remark.rsplit(" ", 1)[-1]
            marker = secrets.token_hex(16)
            hy2 = transport == "HYSTERIA2"
            args = ["python3", probe, engine, "--config-file", "/dev/stdin", "--ca", ca,
                    "--echo-ip", host.plan.data_echo_ip, flag, remark]
            if hy2:
                args.extend(["--udp", "--udp-marker", marker])
            result = host.podman.exec(engine_container, args, input_text=fetch.stdout, check=False, timeout=60)
            require(CASE_ID, result.returncode == 0, f"{engine}/{transport} client did not deliver the probe")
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
    return {"composition": composition, "transfers": measurements,
            "trunk_before": before, "trunk_after": trunk_usage()}


def _run_installation(context: RunContext, distribution: str, vision: bool,
                      node_vision: bool, panel_version: str | None, *, invalid_user_id: bool = False,
                      composition: str = "cascade-only") -> dict:
    directory = "initial-cascade-invalid-id" if invalid_user_id else f"initial-cascade-{composition}"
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
    prompts, _ = install(host, composition=composition)
    facts = verify(host, composition=composition)
    require(CASE_ID, not isolated.run_cleanup(), "could not clean up the isolated Cascade stand")
    return {"no_terminal_exit": refused.returncode, "wizard_prompts": prompts, "composition": facts["composition"],
            "transfers": facts["transfers"], "trunk_before": facts["trunk_before"],
            "trunk_after": facts["trunk_after"]}


def case_initial_cascade(context: RunContext, distribution: str, vision: bool,
                         node_vision: bool, panel_version: str | None) -> dict:
    evidence = _run_installation(context, distribution, vision, node_vision, panel_version)
    evidence["invalid_default_user_id"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, invalid_user_id=True,
    )
    evidence["custom_direct_entry"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, composition="custom",
    )
    evidence["default_direct_exit"] = _run_installation(
        context, distribution, vision, node_vision, panel_version, composition="cascade+direct-exit",
    )
    return evidence
