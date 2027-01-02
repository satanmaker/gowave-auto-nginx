#!/usr/bin/env python3
"""Run the served Mihomo profile as issued and probe every proxy it declares.

The document is launched with its own rules and proxies: no global mode and no
replacement of the served outbounds or rule set. Listener ports and the fixture
trust anchor are prepared by ``traffic_probe`` exactly as the data-plane probe
does. Because the served profile routes traffic through groups rather than the
GLOBAL selector, the probe selects each proxy inside the group that routes
``api.ip.sb`` (using MATCH only if no specific rule applies) and reads the
selection back from the controller. A served global profile uses GLOBAL.

The client container carries no YAML library, so the host may place the group
topology next to the payloads in ``folder/groups.json``:

    {
      "rules": {"api.ip.sb": "<target>", "MATCH": "<target>"},
      "groups": {
        "<group name>": {"type": "select", "proxies": ["<member>", "..."]}
      }
    }

When the file is absent the probe reads simple top-level ``proxy-groups`` and
``rules`` blocks from the YAML itself.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent
for _path in (REPO_ROOT, SCRIPT_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from tools.podman_e2e import subscription_probe  # noqa: E402
from tools.podman_e2e import traffic_probe  # noqa: E402
try:  # noqa: E402
    from protocol_udp import exchange
except ModuleNotFoundError:  # imported as a package from the repository root
    from tools.podman_e2e.protocol_udp import exchange

ROUTE_DOMAIN = "api.ip.sb"
NON_PROXY_TARGETS = ("DIRECT", "REJECT", "REJECT-DROP", "PASS")
SELECT_GROUP = "select"


def _diagnostic_line(line: str) -> str:
    """A log line with addresses, tokens and numbers removed for the failure report."""
    import re
    cleaned = re.sub(r"[A-Za-z0-9+/=_.:-]{16,}", "<x>", line)
    cleaned = re.sub(r"\d+", "<n>", cleaned)
    return cleaned[:200]


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    if " #" in text:
        text = text.split(" #", 1)[0].rstrip()
    return text


def _json_groups(data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    raw = data.get("groups")
    if raw is None:
        raw = data.get("proxy-groups")
    if raw is None:
        return {}
    entries: Dict[str, Any] = {}
    if isinstance(raw, dict):
        entries = {str(name): value for name, value in raw.items()}
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                entries[str(item["name"])] = item
    else:
        raise SystemExit("groups.json 'groups' must be an object or a list")
    groups: Dict[str, Dict[str, Any]] = {}
    for name, value in entries.items():
        members: List[str] = []
        group_type = SELECT_GROUP
        if isinstance(value, list):
            members = [str(member) for member in value if isinstance(member, str)]
        elif isinstance(value, dict):
            group_type = str(value.get("type") or SELECT_GROUP)
            for key in ("proxies", "members", "group_members"):
                candidate = value.get(key)
                if isinstance(candidate, list):
                    members = [str(member) for member in candidate if isinstance(member, str)]
                    break
        else:
            raise SystemExit(f"groups.json entry {name!r} must be an object or a list")
        groups[str(name)] = {"type": group_type, "members": members}
    return groups


def _yaml_groups(text: str) -> Dict[str, Dict[str, Any]]:
    groups: Dict[str, Dict[str, Any]] = {}
    section = ""
    item_prefix: Optional[str] = None
    key_prefix: Optional[str] = None
    current: Optional[Dict[str, Any]] = None
    in_members = False
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = line[: len(line) - len(line.lstrip())]
        stripped = line.strip()
        if not indent:
            section = line.partition(":")[0].strip()
            item_prefix = None
            key_prefix = None
            current = None
            in_members = False
            continue
        if section != "proxy-groups":
            continue
        if stripped.startswith("- "):
            if item_prefix is None:
                item_prefix = indent
            if indent == item_prefix:
                header = stripped[2:].strip()
                in_members = False
                key_prefix = None
                if header.partition(":")[0].strip() == "name":
                    name = _unquote(header.partition(":")[2])
                    current = {"type": SELECT_GROUP, "members": []}
                    groups[name] = current
                else:
                    current = None
                continue
            if current is not None and in_members and indent > (key_prefix or item_prefix):
                current["members"].append(_unquote(stripped[2:].strip()))
            continue
        if current is None:
            continue
        if key_prefix is None:
            key_prefix = indent
        if indent != key_prefix:
            continue
        key, separator, value = stripped.partition(":")
        if not separator:
            continue
        key = key.strip()
        value = value.strip()
        if key == "proxies":
            in_members = True
            continue
        in_members = False
        if key == "type" and value:
            current["type"] = _unquote(value)
    return {name: entry for name, entry in groups.items() if name}


def _yaml_rules(text: str) -> List[str]:
    rules: List[str] = []
    section = ""
    item_prefix: Optional[str] = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = line[: len(line) - len(line.lstrip())]
        stripped = line.strip()
        if not indent:
            section = line.partition(":")[0].strip()
            item_prefix = None
            continue
        if section != "rules" or not stripped.startswith("- "):
            continue
        if item_prefix is None:
            item_prefix = indent
        if indent == item_prefix:
            rules.append(_unquote(stripped[2:].strip()))
    return rules


def _load_topology(folder: Path) -> Dict[str, Any]:
    path = folder / "groups.json"
    if not path.is_file():
        return {"api": "", "match": "", "groups": {}, "rules": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read groups.json: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise SystemExit("groups.json must hold a JSON object")
    groups = _json_groups(data)
    rules: List[Any] = []
    resolved: Dict[str, str] = {}
    raw_rules = data.get("rules")
    if isinstance(raw_rules, list):
        rules = list(raw_rules)
    elif isinstance(raw_rules, dict):
        for key, value in raw_rules.items():
            if isinstance(value, str):
                resolved[str(key).strip().lower()] = value.strip()
    for key in ("api.ip.sb", "api_ip_sb", "api"):
        value = data.get(key)
        if isinstance(value, str) and "api.ip.sb" not in resolved:
            resolved["api.ip.sb"] = value.strip()
    for key in ("MATCH", "match", "FINAL", "final"):
        value = data.get(key)
        if isinstance(value, str) and "match" not in resolved:
            resolved["match"] = value.strip()
    api = resolved.get("api.ip.sb") or resolved.get("api") or _rule_target(rules, ROUTE_DOMAIN)
    match = resolved.get("match") or resolved.get("final") or _match_target(rules)
    return {"api": api, "match": match, "groups": groups, "rules": rules}


def _match_target(rules: Sequence[Any]) -> str:
    for raw in rules:
        fields = [part.strip() for part in str(raw).split(",")]
        if fields and fields[0].upper() in ("MATCH", "FINAL") and len(fields) >= 2:
            return _unquote(fields[1])
    return ""


def _rule_target(rules: Sequence[Any], domain: str) -> str:
    domain = domain.lower()
    for raw in rules:
        fields = [part.strip() for part in str(raw).split(",")]
        kind = fields[0].upper() if fields else ""
        if kind in ("MATCH", "FINAL") and len(fields) >= 2:
            return _unquote(fields[1])
        if len(fields) < 3:
            continue
        value = _unquote(fields[1])
        destination = _unquote(fields[2])
        if kind == "DOMAIN":
            matched = domain == value.lower()
        elif kind == "DOMAIN-SUFFIX":
            suffix = value.lstrip(".").lower()
            matched = bool(suffix) and (domain == suffix or domain.endswith("." + suffix))
        elif kind == "DOMAIN-KEYWORD":
            matched = bool(value) and value.lower() in domain
        else:
            continue
        if matched:
            return destination
    return ""


def _routing_target(
    api_target: str,
    match_target: str,
    groups: Dict[str, Dict[str, Any]],
    proxy_names: set,
) -> Tuple[str, str]:
    target = api_target or match_target
    if target in NON_PROXY_TARGETS:
        raise SystemExit('Mihomo routes the receiver outside the intended proxy')
    if target in groups:
        return target, "group"
    if target in proxy_names:
        return target, "proxy"
    raise SystemExit(
        "the served Mihomo rules route api.ip.sb to "
        f"{api_target or 'no target'!r} and MATCH to {match_target or 'no target'!r}; "
        "no proxy group is available for the controller to select a proxy in "
        "(provide folder/groups.json with rules and proxy-groups)"
    )


def _selection_chain(
    groups: Dict[str, Dict[str, Any]], target: str, proxy_name: str,
) -> List[Tuple[str, str]]:
    if target == proxy_name:
        return []

    def walk(name: str, seen: set) -> Optional[List[Tuple[str, str]]]:
        group = groups.get(name)
        if group is None or name in seen or group['type'] != SELECT_GROUP:
            return None
        if proxy_name in group['members']:
            return [(name, proxy_name)]
        for member in group["members"]:
            deeper = walk(member, seen | {name})
            if deeper is not None:
                return [(name, member), *deeper]
        return None

    chain = walk(target, set())
    if chain is None:
        raise SystemExit(
            f"the Mihomo routing group {target!r} does not reach proxy {proxy_name!r}")
    return chain


def _config_mode(controller_port: int, timeout: int) -> str:
    connection = http.client.HTTPConnection("127.0.0.1", controller_port, timeout=timeout)
    try:
        connection.request("GET", "/configs")
        response = connection.getresponse()
        payload = response.read()
        if response.status != 200:
            raise SystemExit(f"Mihomo did not answer its config: HTTP {response.status}")
        return str(json.loads(payload.decode("utf-8") or "{}").get("mode") or "")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise SystemExit(f"cannot read the Mihomo config: {exc}") from exc
    finally:
        connection.close()


def _select_group_member(
    group_name: str,
    member_name: str,
    controller_port: int,
    timeout: int = traffic_probe.REQUEST_TIMEOUT_SECONDS,
) -> None:
    path = "/proxies/" + urllib.parse.quote(group_name, safe="")
    traffic_probe._mihomo_put(controller_port, path, {"name": member_name}, timeout)
    connection = http.client.HTTPConnection("127.0.0.1", controller_port, timeout=timeout)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        payload = response.read()
        if response.status != 200:
            raise SystemExit(
                f"Mihomo did not report the group {group_name!r}: HTTP {response.status}")
        observed = json.loads(payload.decode("utf-8") or "{}").get("now")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise SystemExit(f"cannot read the Mihomo group selection: {exc}") from exc
    finally:
        connection.close()
    if observed != member_name:
        raise SystemExit(
            f"Mihomo reports {observed!r} selected in {group_name!r}, not {member_name!r}")


def _running_binary_sha256(process: traffic_probe.EngineProcess) -> str:
    if not traffic_probe.process_alive(process):
        raise SystemExit("Mihomo exited before its executable could be read")
    digest = hashlib.sha256()
    try:
        with open(f"/proc/{process.pid}/exe", "rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise SystemExit(
            f"cannot read /proc/{process.pid}/exe: {type(exc).__name__}") from exc
    if not traffic_probe.process_alive(process):
        raise SystemExit("Mihomo exited while its executable was read")
    return digest.hexdigest()


def run(
    folder: Path,
    ca: str,
    destination: str,
    workdir: Path,
    udp_destination: str,
) -> List[Dict[str, Any]]:
    folder = Path(folder)
    workdir = Path(workdir)
    if not destination:
        raise SystemExit("a TCP destination address is required")
    if not udp_destination:
        raise SystemExit("a UDP destination address is required")

    text = subscription_probe.read_payload(str(folder), "mihomo")
    served = subscription_probe.scan_mihomo(text)
    proxies = served.get("proxy_endpoints") or []
    if not proxies:
        raise SystemExit("the served Mihomo YAML declares no proxy to send a payload through")
    names = [str(proxy.get("name") or "") for proxy in proxies]
    if any(not name for name in names) or len(set(names)) != len(names):
        raise SystemExit("the served Mihomo YAML declares an unnamed or duplicate proxy")

    topology = _load_topology(folder)
    groups = topology["groups"] or _yaml_groups(text)
    rules = topology["rules"] or _yaml_rules(text)
    api_target = topology["api"] or _rule_target(rules, ROUTE_DOMAIN)
    match_target = topology["match"] or _match_target(rules)
    served_mode = str(traffic_probe.top_level_scalars(text).get('mode', 'rule')).lower()
    target, target_kind = ('GLOBAL', 'group') if served_mode == 'global' else _routing_target(
        api_target, match_target, groups, set(names))

    prepared, planned = traffic_probe.mihomo_config(text, ca)
    if 'dns:' in text and 'proxy-server-nameserver:' in text:
        import socket
        servers = sorted({proxy['server'] for proxy in proxies})
        if 'hosts' in traffic_probe.top_level_scalars(text) or any(row.startswith('hosts:') for row in text.splitlines()):
            raise ValueError('Не допускается замена существующих записей hosts')
        hosts = {name: socket.gethostbyname(name) for name in [*servers, ROUTE_DOMAIN]}
        prepared += 'hosts: ' + json.dumps(hosts) + '\n'
    prepared = traffic_probe.assign_top_level(prepared, {'log-level': 'debug'})
    config_path = workdir / "protocol-mihomo.yaml"
    log_path = workdir / "protocol-mihomo.log"
    pid_path = workdir / "protocol-mihomo.pid"
    home = workdir / "protocol-mihomo-home"
    results: List[Dict[str, Any]] = []
    try:
        traffic_probe.write_private(config_path, prepared)
        bound = traffic_probe.read_mihomo_config(config_path, served)
        if not bound.get("preserved"):
            raise SystemExit(
                "the prepared Mihomo document no longer carries the served proxies, groups "
                "and rules unchanged")
        if (bound["mixed_port"], bound["controller_port"]) != (
                planned["mixed_port"], planned["controller_port"]):
            raise SystemExit(
                f"the launched Mihomo config binds {bound['mixed_port']}/{bound['controller']} "
                f"where the preparation assigned {planned['mixed_port']}/"
                f"127.0.0.1:{planned['controller_port']}")
        mixed_port = int(bound["mixed_port"] or 0)
        controller_port = int(bound["controller_port"] or 0)
        if mixed_port <= 0 or controller_port <= 0:
            raise SystemExit("the prepared Mihomo document has no loopback listener port")
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        with traffic_probe.Engine(
            [traffic_probe.MIHOMO_BINARY, "-f", str(config_path), "-d", str(home)],
            log_path,
            pid_path,
            mixed_port,
            "mihomo",
        ) as engine:
            traffic_probe.wait_port(
                controller_port, traffic_probe.STARTUP_SECONDS,
                "the Mihomo controller", log_path,
            )
            if engine.process is None:
                raise SystemExit("Mihomo started without a recorded process")
            binary_sha256 = _running_binary_sha256(engine.process)
            mode = _config_mode(controller_port, traffic_probe.REQUEST_TIMEOUT_SECONDS)
            if mode != served_mode:
                raise SystemExit('Mihomo changed the served mode')
            if mode not in ('global', 'rule'):
                raise SystemExit(f"the served Mihomo profile runs in mode {mode!r}, not rule")
            import time
            started = time.monotonic()
            readiness = []
            if mode == 'rule' and any(rule.startswith('RULE-SET,') for rule in rules):
                while True:
                    api = http.client.HTTPConnection('127.0.0.1', controller_port, timeout=5)
                    try:
                        api.request('GET', '/providers/rules')
                        response = api.getresponse()
                        if response.status != 200:
                            raise OSError('Mihomo providers unavailable')
                        providers = json.loads(response.read())['providers']
                    except (OSError, http.client.HTTPException, ValueError, KeyError) as error:
                        readiness.append({'seconds': round(time.monotonic() - started, 2), 'error': type(error).__name__})
                        providers = {}
                    finally:
                        api.close()
                    missing = sum(not entry.get('ruleCount') for entry in providers.values())
                    readiness.append({'seconds': round(time.monotonic() - started, 2),
                                      'providers': len(providers), 'empty': missing})
                    if providers and not missing:
                        break
                    if time.monotonic() - started >= 90:
                        error = RuntimeError('rule-set not initialized')
                        log = log_path.read_bytes().lower()
                        markers = ('level=error', 'level=warning', 'initial rule provider', 'timeout',
                                   'certificate', 'deadline exceeded', 'no such host', 'connection refused',
                                   'network is unreachable', 'x509', 'lookup', 'dns', 'eof', '403', '429', '502', '503')
                        error.diagnostic = {'readiness': readiness, 'log_bytes': len(log),
                                            'counts': {marker: log.count(marker.encode()) for marker in markers},
                                            'engine_alive': traffic_probe.process_alive(engine.process)}
                        raise error
                    time.sleep(1)
            for proxy in proxies:
                label = traffic_probe.mihomo_label(proxy)
                name = label["tag"]
                if mode == 'global':
                    _select_group_member('GLOBAL', name, controller_port)
                elif target_kind == "proxy":
                    if name != target:
                        raise SystemExit(
                            f"the served Mihomo rules name proxy {target!r} directly, so "
                            f"{name!r} cannot be selected through a group")
                else:
                    chain = _selection_chain(groups, target, name)
                    for group_name, _member in chain:
                        group_type = str((groups.get(group_name) or {}).get("type") or SELECT_GROUP)
                        if group_type != SELECT_GROUP:
                            raise SystemExit(
                                f"the Mihomo routing group {group_name!r} is {group_type!r}, "
                                "not a select group")
                    for group_name, member_name in reversed(chain):
                        _select_group_member(group_name, member_name, controller_port)
                from threading import Event, Thread
                samples = {'reads': 0, 'errors': 0, 'seen': 0, 'flows': [], 'server': label['server']}
                stop = Event()

                def watch(port, token):
                    samples['request_id'] = token
                    samples['source_port'] = port
                    while not stop.is_set():
                        api = http.client.HTTPConnection('127.0.0.1', controller_port, timeout=1)
                        try:
                            api.request('GET', '/connections')
                            rows = json.loads(api.getresponse().read()).get('connections') or []
                            samples['reads'] += 1
                            samples['seen'] += len(rows)
                            for row in rows:
                                meta = row.get('metadata', {})
                                source = str(meta.get('sourcePort')) == str(port)
                                if not source and meta.get('host') != ROUTE_DOMAIN:
                                    continue
                                hops = row.get('chains') or []
                                flow = {'source': source, 'host': meta.get('host') == ROUTE_DOMAIN,
                                        'selected': name in hops, 'direct': 'DIRECT' in hops,
                                        'group': target in hops, 'ipcheck': row.get('rulePayload') == 'apps_ipcheck',
                                        'reject': 'REJECT' in hops, 'hops': len(hops)}
                                if flow not in samples['flows']:
                                    samples['flows'].append(flow)
                        except (OSError, ValueError, http.client.HTTPException):
                            samples['errors'] += 1
                        finally:
                            api.close()
                        stop.wait(0.025)

                threads = []
                history = []
                def connected(port, token):
                    if threads:
                        stop.set()
                        threads.pop().join()
                        history.append(samples.copy())
                        samples.update(reads=0, errors=0, seen=0, flows=[])
                        stop.clear()
                    thread = Thread(target=watch, args=(port, token))
                    thread.start()
                    threads.append(thread)

                offset = log_path.stat().st_size
                phase = 'control'
                control = []
                try:
                    control = traffic_probe.ready_path(mixed_port, destination, label, 'mihomo', log_path,
                                                       connected=connected)
                    phase = 'tcp'
                    tcp = traffic_probe.measured_transfer(
                        mixed_port, destination, label, "mihomo", log_path, connected=connected,
                    )
                except (traffic_probe.TransferFailure, RuntimeError) as error:
                    import time
                    time.sleep(0.5)
                    raw = log_path.read_bytes()
                    lines = raw[offset:].decode(errors='replace').lower().splitlines()
                    markers = ('[tcp]', '[dns]', 'level=warning', 'level=error', 'match', 'rule-set',
                               'apps_ipcheck', 'dial', 'lookup', 'resolve', 'connection refused', 'failed',
                               'certificate', 'tls', 'timeout', 'deadline exceeded', 'no such host', 'no ip',
                               'reset', 'eof', 'unreachable', 'reject', 'direct', 'loop', 'handshake', 'x509',
                               'proxy', 'udp', 'exchange', 'fake-ip', 'empty', '853', 'blocked', 'bad gateway',
                               'testbed.internal', 'api.ip.sb', 'ipv6', 'context canceled', 'unsupported',
                               'hysteria', 'quic', 'connect', 'using', 'error', 'panic', 'fatal')
                    events = [[marker for marker in markers if marker in line] for line in lines]
                    tail = [_diagnostic_line(line) for line in lines[-8:]]
                    failures = [_diagnostic_line(line) for line, marks in zip(lines, events) if any(
                        marker in marks for marker in ('error', 'proxy', '853', 'timeout', 'connection refused',
                                                       'reset', 'eof', 'failed', 'blocked', 'panic', 'fatal'))]
                    error.diagnostic = {**getattr(error, 'diagnostic', {}), 'phase': phase, 'history': history,
                                        'mode': mode, 'network': label['network'], 'security': label['security'],
                                        'proxy_index': len(results), 'before_bytes': offset, 'after_bytes': len(raw),
                                        'lines': len(lines), 'truncated': len(events) > 40, 'events': events[-40:],
                                        'tail': tail, 'failure_lines': failures[:8],
                                        'counts': {marker: sum(marker in event for event in events) for marker in markers}}
                    stop.set()
                    if threads:
                        threads.pop().join()
                    if isinstance(error, traffic_probe.TransferFailure):
                        error.diagnostic['attempts'] = control
                        failed_id = error.request_id
                    else:
                        attempts = error.diagnostic.get('attempts', [])
                        failed_id = attempts[-1]['request_id'] if attempts else None
                    if failed_id and samples.get('request_id') == failed_id:
                        error.diagnostic['controller'] = samples
                    elif samples.get('request_id'):
                        history.append(samples)
                    error.diagnostic['readiness'] = readiness
                    raise
                finally:
                    stop.set()
                    for thread in threads:
                        thread.join()
                udp = exchange(mixed_port, udp_destination)
                results.append({
                    "label": label,
                    "tcp": tcp,
                    "udp": udp,
                    "binary_sha256": binary_sha256,
                    "readiness": readiness,
                    "control": control,
                })
    finally:
        config_path.unlink(missing_ok=True)
    return results
