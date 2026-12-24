"""Failure diagnostics: what the machine looked like when a case failed.

An assertion message names a contradiction, not a cause. When a case fails the
run therefore captures, from every container it still owns, the state an
operator asks for first. The areas follow the change ledger's list — operator,
service, systemd, network, TLS, DNS, client, endpoint — and each one is a single
shell probe whose output is written through ``RunContext.evidence_text``, so it
is redacted, made 0600, handed to the invoking operator, and named in the case's
``evidence_files``.

Three rules keep the bundle from becoming a second, quieter test:

* Collection never decides anything. The probes read state and assert nothing,
  and a probe that fails, times out, or meets a container that has already
  exited reports that instead of changing the verdict.
* The bundle is time-bounded end to end. A wedged host cannot turn a one-minute
  failure into a stalled run, and every file says whether it is complete or was
  truncated.
* Only explicitly allowed typed facts are serialized. Raw command output and
  exception text are discarded, and private key material is never read.

The containers are discovered from the run label rather than from the products,
because a case can fail before the object that would have named its roles
exists.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from .runner import CaseResult, RunAborted, RunContext

# One probe reads a small amount of local state; the cap is what a hung
# ``systemctl`` or ``journalctl`` needs, not what a healthy host costs.
PROBE_TIMEOUT_SECONDS = 25
# The whole bundle stays inside a minute and a half even on a wedged host.
BUNDLE_BUDGET_SECONDS = 90

# The names the installed vhosts answer for. The product writes them into nginx,
# so they are its own statement of what it serves, and they are the names the
# TLS and DNS probes use instead of a harness-side list that could drift.
_VHOST_NAMES = r'''
gowave_vhost_names() {
    sed -n 's/.*server_name[[:space:]]*\([^;{}]*\);.*/\1/p' \
        /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null |
        tr ' ' '\n' | grep -v '^$' | grep -v '^_' | sort -u
}
'''

_OPERATOR = r'''
echo "== operating system =="
uname -a 2>&1
cat /etc/os-release 2>&1
echo "== package versions =="
dpkg-query -W -f='${binary:Package}=${Version}\n' 2>/dev/null |
    grep -Ei '^(nginx|gowave|xray|certbot|ufw|fail2ban)' 2>&1
echo "== operator identity =="
id 2>&1
echo "== root home =="
ls -la /root 2>&1 | head -40
echo "== Panel login note and service file (metadata only) =="
stat -c '%a %U:%G %n' /root/gowave-credentials.txt /var/lib/gowave-auto-nginx/credentials.env 2>&1
echo "== panel installation =="
ls -la /opt/gowave 2>&1 | head -30
echo "== panel environment keys (values withheld) =="
sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' /opt/gowave/.env 2>&1 | sort
echo "== node installation =="
ls -la /opt/gowave-node 2>&1 | head -30
echo "== node environment keys (values withheld) =="
sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' /opt/gowave-node/.env 2>&1 | sort
echo "== mutation lock =="
stat -c '%a %U:%G %s %y %n' /run/lock/gowave-managed-mutation.lock 2>&1
echo "== state directories =="
ls -la /etc/gowave* /var/lib/gowave* 2>&1 | head -30
echo "== installed operator command =="
ls -l /usr/local/bin/gowave* 2>&1
'''

_SERVICE = r'''
for unit in gowave gowave-node nginx fail2ban; do
    echo "== $unit =="
    printf 'is-active: '; systemctl is-active "$unit" 2>&1
    printf 'is-enabled: '; systemctl is-enabled "$unit" 2>&1
    systemctl show -p ActiveState -p SubState -p MainPID -p ExecMainStatus -p NRestarts "$unit" 2>&1
done
echo "== running services =="
systemctl list-units --type=service --state=running --no-pager 2>&1 | head -40
'''

_SYSTEMD = r'''
echo "== system state =="
systemctl is-system-running 2>&1
echo "== failed units =="
systemctl --failed --no-pager 2>&1
for unit in gowave gowave-node nginx fail2ban; do
    echo "== journal: $unit (last 40) =="
    journalctl -q -u "$unit" -n 40 --no-pager -o short-iso 2>&1
done
echo "== journal errors (last 20) =="
journalctl -q -p err -n 20 --no-pager -o short-iso 2>&1
echo "== uptime =="
uptime 2>&1
'''

_NETWORK = r'''
echo "== interfaces =="
ip -br addr 2>&1
echo "== routes =="
ip route 2>&1
ip -6 route 2>&1
echo "== listeners =="
ss -ltnup 2>&1
echo "== resolvers =="
cat /etc/resolv.conf 2>&1
echo "== ufw =="
ufw status verbose 2>&1
echo "== iptables =="
iptables -S 2>&1 | head -100
echo "== ip6tables =="
ip6tables -S 2>&1 | head -60
'''

_TLS = r'''
echo "== certificate directory =="
ls -la /etc/letsencrypt/live 2>&1
for fullchain in /etc/letsencrypt/live/*/fullchain.pem; do
    [ -f "$fullchain" ] || continue
    echo "== $fullchain =="
    openssl x509 -in "$fullchain" -noout -subject -issuer -dates -serial -fingerprint -sha256 2>&1
    printf 'certificates in chain: '
    grep -c 'BEGIN CERTIFICATE' "$fullchain" 2>&1
done
echo "== renewal configuration =="
ls -la /etc/letsencrypt/renewal 2>&1
echo "== certbot inventory =="
certbot certificates 2>&1 | head -40
echo "== certificate served on 443 =="
name=$(gowave_vhost_names | head -1)
printf 'probe SNI: %s\n' "${name:-none}"
if [ -n "${name:-}" ]; then
    echo | timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$name" 2>&1 |
        openssl x509 -noout -subject -issuer -dates 2>&1
fi
'''

_DNS = r'''
echo "== resolver configuration =="
cat /etc/resolv.conf 2>&1
echo "== resolved status =="
resolvectl status 2>&1 | head -40
echo "== names the product serves =="
names=$(gowave_vhost_names | head -10)
printf '%s\n' $names
for name in $names; do
    echo "== $name =="
    getent ahosts "$name" 2>&1
    if command -v dig >/dev/null 2>&1; then
        dig +short "$name" 2>&1
    fi
done
'''

_CLIENT = r'''
echo "== client engines =="
for binary in xray mihomo sing-box; do
    if command -v "$binary" >/dev/null 2>&1; then
        echo "== $binary =="
        "$binary" version 2>&1 | head -3
    fi
done
echo "== client home =="
ls -la /root 2>&1 | head -25
echo "== client listeners =="
ss -ltnup 2>&1
echo "== client journal (last 30) =="
journalctl -q -n 30 --no-pager -o short-iso 2>&1
'''

_ENDPOINT = r'''
echo "== panel API on loopback =="
curl -sS -o /dev/null -w 'HTTP %{http_code} from http://127.0.0.1:7443/\n' --max-time 5 \
    http://127.0.0.1:7443/ 2>&1
echo "== node control port =="
curl -skS -o /dev/null -w 'HTTP %{http_code} from https://127.0.0.1:3002/\n' --max-time 5 \
    https://127.0.0.1:3002/ 2>&1
echo "== nginx configuration test =="
nginx -t 2>&1 | head -20
'''


@dataclass(frozen=True)
class Area:
    name: str
    purpose: str
    script: str


# One probe per area, in the ledger's order. Each runs inside every container the
# run owns, so a role that never received the product answers "no such unit"
# instead of being silently skipped.
AREAS: Tuple[Area, ...] = (
    Area("operator", "what the operator's install left behind, with values withheld", _OPERATOR),
    Area("service", "unit state of the managed services", _SERVICE),
    Area("systemd", "bounded system state", _SYSTEMD),
    Area("network", "listener and firewall facts", _NETWORK),
    Area("tls", "certificate metadata served on 443", _VHOST_NAMES + _TLS),
    Area("dns", "resolver availability", _DNS),
    Area("client", "client engine availability", _CLIENT),
    Area("endpoint", "the product's own endpoints as this host sees them", _ENDPOINT),
)


def _safe(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._-")
    return cleaned or "case"


def _probe(podman: Any, container: str, area: Area) -> str:
    """Run one area probe in one container and describe whatever came back."""
    scripts = {
        "service": r'''for unit in gowave gowave-node nginx fail2ban; do
state=$(systemctl is-active "$unit" 2>/dev/null) || :
case "$state" in active|inactive|failed|activating|deactivating) printf '%s=%s\n' "$unit" "$state";; *) printf '%s=unknown\n' "$unit";; esac
done''',
        "network": r'''for port in 22 80 443 3000 3002; do
out=$(ss -H -ltn "sport = :$port" 2>/dev/null) || { printf 'tcp_%s=unknown\n' "$port"; continue; }
if [ -n "$out" ]; then printf 'tcp_%s=yes\n' "$port"; else printf 'tcp_%s=no\n' "$port"; fi
done''',
        "endpoint": r'''if nginx -t >/dev/null 2>&1; then printf 'nginx_config=yes\n'; else printf 'nginx_config=no\n'; fi
if curl --fail --silent --max-time 5 --output /dev/null http://127.0.0.1:3000/api/system/health >/dev/null 2>&1; then printf 'panel_reachable=yes\n'; else printf 'panel_reachable=no\n'; fi''',
    }
    scripts.update({
        "operator": r'''printf 'kernel=%s\n' "$(uname -r 2>/dev/null)"
printf 'distribution=%s\n' "$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"')"
printf 'distribution_version=%s\n' "$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '"')"
printf 'nginx_version=%s\n' "$(dpkg-query -W -f='${Version}' nginx 2>/dev/null)"''',
        "systemd": r'''state=$(systemctl is-system-running 2>/dev/null) || :
printf 'system_state=%s\n' "$state"''',
        "tls": r'''name=$(sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^ ;]*\).*/\1/p' /etc/nginx/conf.d/gowave-panel.conf 2>/dev/null | head -1)
case "$name" in ''|*[!a-zA-Z0-9.-]*) exit 1;; esac
cert=$(timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$name" </dev/null 2>/dev/null) || exit 1
printf 'subject_hash=%s\n' "$(printf '%s\n' "$cert" | openssl x509 -noout -subject_hash 2>/dev/null)"
expiry=$(printf '%s\n' "$cert" | openssl x509 -noout -enddate 2>/dev/null)
printf 'expires_epoch=%s\n' "$(date -u -d "${expiry#notAfter=}" +%s 2>/dev/null)"''',
        "dns": r'''if getent hosts localhost >/dev/null 2>&1; then echo resolver=yes; else echo resolver=no; fi''',
        "client": r'''for binary in xray mihomo sing-box; do if command -v "$binary" >/dev/null 2>&1; then printf '%s=yes\n' "$binary"; else printf '%s=no\n' "$binary"; fi; done''',
    })
    scripts["service"] += r'''
for unit in gowave gowave-node nginx fail2ban; do
state=$(systemctl is-enabled "$unit" 2>/dev/null) || :
printf '%s_enabled=%s\n' "$unit" "$state"
done'''
    scripts["network"] += r'''
state=$(ufw status 2>/dev/null) || state=''
case "$state" in 'Status: active'*) echo ufw=active;; 'Status: inactive'*) echo ufw=inactive;; *) echo ufw=unknown;; esac
policy=$(iptables -S INPUT 2>/dev/null) || policy=''
case "$policy" in
  '-P INPUT ACCEPT') echo input_policy=accept;;
  '-P INPUT DROP') echo input_policy=drop;;
  '-P INPUT REJECT') echo input_policy=reject;;
  *)
    default=$(ufw status verbose 2>/dev/null | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p')
    case "$default" in
      allow) echo input_policy=accept;;
      deny) echo input_policy=drop;;
      reject) echo input_policy=reject;;
      *) echo input_policy=unknown;;
    esac;;
esac'''
    try:
        proc = podman.exec_bash(container, scripts[area.name], check=False, timeout=PROBE_TIMEOUT_SECONDS)
    except RunAborted:
        # Best-effort collection stops here: the operator asked the run to end,
        # and an interrupt swallowed as "probe could not run" would keep it alive.
        raise
    except Exception:
        return "[probe could not run]"
    returncode = getattr(proc, "returncode", None)
    if returncode != 0:
        return "[probe failed]"
    allowed = {
        "service": {key: {"active", "inactive", "failed", "activating", "deactivating", "unknown"}
                    for key in ("gowave", "gowave-node", "nginx", "fail2ban")},
        "network": {f"tcp_{port}": {"yes", "no", "unknown"} for port in (22, 80, 443, 3000, 3002)},
        "endpoint": {"nginx_config": {"yes", "no"}, "panel_reachable": {"yes", "no"}},
        "operator": {"kernel": r"[0-9][A-Za-z0-9.+~-]{0,63}", "distribution": {"ubuntu", "debian"},
                     "distribution_version": r"[0-9][0-9.]{0,15}", "nginx_version": r"[0-9][A-Za-z0-9.+:~_-]{0,63}"},
        "systemd": {"system_state": {"running", "degraded", "starting", "stopping", "maintenance", "offline", "initializing"}},
        "tls": {"subject_hash": r"[0-9a-f]{8}", "expires_epoch": r"[0-9]{1,12}"},
        "dns": {"resolver": {"yes", "no"}},
        "client": {key: {"yes", "no"} for key in ("xray", "mihomo", "sing-box")},
    }[area.name]
    if area.name == "service":
        allowed.update({f"{key}_enabled": {"enabled", "disabled", "static", "masked", "indirect", "generated", "transient"}
                        for key in ("gowave", "gowave-node", "nginx", "fail2ban")})
    if area.name == "network":
        allowed.update({"ufw": {"active", "inactive"}, "input_policy": {"accept", "drop", "reject"}})
    facts = {}
    for line in (getattr(proc, "stdout", "") or "").splitlines():
        key, separator, value = line.partition("=")
        if separator and key in allowed and key not in facts:
            rule = allowed[key]
            if (isinstance(rule, set) and value in rule) or (isinstance(rule, str) and re.fullmatch(rule, value)):
                facts[key] = value
    return "\n".join(f"{key}={facts.get(key, 'unknown')}" for key in allowed)


def collect(
    context: RunContext,
    podman: Any,
    result: CaseResult,
    budget_seconds: float = BUNDLE_BUDGET_SECONDS,
    container_names: Tuple[str, ...] | None = None,
) -> List[str]:
    """Write the failure bundle for ``result`` and name the files it produced."""
    started = time.monotonic()
    deadline = started + budget_seconds

    listing_error = ""
    try:
        containers: List[Dict[str, str]] = list(podman.run_containers())
        if container_names is not None:
            containers = [container for container in containers if container.get("name") in container_names]
    except RunAborted:
        raise
    except Exception:
        containers = []
        listing_error = "unavailable"

    states = {}
    if containers:
        try:
            inspected = podman._run(
                ["container", "inspect", "--format",
                 "{{.Name}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                 *(item["name"] for item in containers)],
                check=False, timeout=min(PROBE_TIMEOUT_SECONDS, budget_seconds),
            )
            for line in inspected.stdout.splitlines():
                match = re.fullmatch(r"/?(\S+) (\w+) (-?\d+) (true|false)", line)
                if match:
                    code = match[3] if match[2] in ("exited", "stopped") else "unknown"
                    states[match[1]] = f"exit={code} oom_killed={match[4]}"
        except RunAborted:
            raise
        except Exception:
            pass

    directory = f"diagnostics/{_safe(result.id)}"
    written: List[str] = []
    skipped = 0
    probed = 0
    failures: List[str] = []

    for area in AREAS:
        header = [
            f"case: {_safe(result.id)}",
            f"status: {result.status if result.status in ('PASS', 'FAIL', 'INCOMPLETE', 'BLOCKED', 'SKIP') else 'UNKNOWN'}",
            f"area: {area.name} — {area.purpose}",
            f"containers: {len(containers)}",
        ]
        if listing_error:
            header.append(f"[container listing failed: {listing_error}]")
        chunks = ["\n".join(header), ""]
        truncated_here = 0
        for container in containers:
            name = str(container.get("name") or "")
            state = str(container.get("state") or "unknown")
            state = state if state in ("running", "exited", "created", "paused", "stopped") else "unknown"
            chunks.append(f"==== container ({state}) ====")
            if not name:
                chunks.append("[skipped: the container has no name]")
                truncated_here += 1
                continue
            if time.monotonic() > deadline:
                chunks.append("[skipped: the diagnostic bundle ran out of time]")
                truncated_here += 1
                continue
            probed += 1
            observation = _probe(podman, name, area)
            chunks.append(observation)
            if observation.startswith("[") or "=unknown" in observation:
                truncated_here += 1
            chunks.append("")
        if truncated_here:
            skipped += truncated_here
            failures.append(f"{area.name}: {truncated_here} probe(s) incomplete")
            chunks.append(f"[bundle incomplete: {truncated_here} probe(s)]")
        else:
            chunks.append(f"[bundle complete: {len(containers)} container(s) probed]")
        path = context.evidence_text(f"{directory}/{area.name}.txt", "\n".join(chunks))
        written.append(str(path.relative_to(context.artifact_dir)))

    index = [
        f"case: {_safe(result.id)}",
        f"status: {result.status if result.status in ('PASS', 'FAIL', 'INCOMPLETE', 'BLOCKED', 'SKIP') else 'UNKNOWN'}",
        "collector: tools/podman_e2e/diagnostics.py",
        f"bundle budget: {budget_seconds}s, probe timeout: {PROBE_TIMEOUT_SECONDS}s",
        f"duration: {time.monotonic() - started:.2f}s",
        f"probes attempted: {probed}, incomplete: {skipped}",
        "containers:",
    ]
    if listing_error:
        index.append(f"  [container listing failed: {listing_error}]")
    if not containers:
        index.append("  [none: the run owned no container when this case failed]")
    for container in containers:
        state = str(container.get("state") or "unknown")
        state = state if state in ("running", "exited", "created", "paused", "stopped") else "unknown"
        name = container.get("name", "")
        role = name.rsplit("-", 1)[0]
        if role not in ("acme-pebble", "aio", "panel", "client", "dns", "echo", "engines", "node", "untrusted"):
            role = "unknown"
        details = states.get(name, "exit=unknown oom_killed=unknown")
        index.append(f"  {state} role={role} {details}")
    index.append("areas:")
    for area, path in zip(AREAS, written):
        index.append(f"  {area.name}: {path}")
    if failures:
        index.append("incomplete:")
        index.extend(f"  {line}" for line in failures)
    path = context.evidence_text(f"{directory}/index.txt", "\n".join(index))
    written.insert(0, str(path.relative_to(context.artifact_dir)))
    return written
