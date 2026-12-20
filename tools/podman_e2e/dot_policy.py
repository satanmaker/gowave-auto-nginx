"""What an unusable encrypted resolver path does to each DNS-over-TLS policy.

`DOT-853` and `DOT-RESTORE` are the two halves of the requirement a host's
security report is only as good as: an optional control may degrade, but the
degradation must be visible, readiness must survive it only when the previous
resolver is proven to work again, and an unproven restoration must stop every
policy instead of being rounded into a pass.

Both cases run on an installed host rather than against a stubbed toolchain:
the encrypted path is closed with a real firewall rule on the host's own
outbound chain, the product's own `--prepare-dns` is what fails, and the verdict
is read from the product's own `--security-report`. The host is left exactly as
the install had it — the case compares the firewall rule set with the snapshot
it took before the first rule and re-establishes the installed policy at the end.
"""

from __future__ import annotations

import json
from typing import Any, Dict

from tools.podman_e2e import topology
from tools.podman_e2e.firewall_runtime import normalise_dump
from tools.podman_e2e.runner import require

DOT_BLOCKED_CASE_ID = "DOT-853"
DOT_RESTORE_CASE_ID = "DOT-RESTORE"
DOT_TRANSITION_CASE_ID = "DOT-TRANSITION"
DOT_TRANSITION_NODE_CASE_ID = "MN-DOT-TRANSITION"
DOT_CASE_TIMEOUT_SECONDS = 900
# Three real package installations plus a vendor download, so the budget is
# larger than the two failure cases that only reconfigure an installed host.
DOT_TRANSITION_TIMEOUT_SECONDS = 1800
_TRANSITION_POLICIES = ("off", "best-effort", "required")
_DROPIN_PATH = "/etc/systemd/resolved.conf.d/90-gowave-auto-nginx.conf"
# The same file the next install step downloads: a host whose resolver did not
# survive the package transition fails here, before the pin ever sees a key.
_VENDOR_KEY_URL = "https://nginx.org/keys/nginx_signing.key"

_MANAGED = f"{topology.REPO_IN_CONTAINER}/assets/security/managed.py"
# The chain the cases own, so the rules they add are removed as a unit: a
# case that edited the host's own chains would leave the next readback of the
# managed policy with an exception nobody applied.
_CHAIN = "GOWAVE-DOT-CASE"
# A blocked encrypted path is the shape a censored network produces: the TCP
# port a TLS resolver listens on is refused, everything else answers.
_ENCIPHERED_PORT = "853"
# The rollback's own proof that DNS works again is made to fail with a real
# network refusal: a drop-in on systemd-resolved activates a firewall chain
# that drops port 53 when the product restarts the service. Before each arm
# the jump rule is removed, so the preflight resolution the step makes before
# touching the host still answers; the restart inside the step puts it back.
_DNS_BLOCK_CHAIN = "GOWAVE-DOT-RESTORE"
_DNS_BLOCK_WATCHER_PID = "/run/gowave-dot-case-watcher.pid"


def _normalised_rules(product: Any, container: str, case_id: str, stage: str) -> Dict[str, str]:
    """The host's rule set without the counters that move on their own."""
    facts: Dict[str, str] = {}
    for tool in ("iptables-save", "ip6tables-save"):
        result = product.podman.exec_bash(container, f"{tool} 2>/dev/null", check=False, timeout=60)
        require(case_id,
                result.returncode == 0 and result.stdout.strip(),
                f"{stage}: {tool} answered nothing on {container}, so the case cannot prove "
                f"the rule set it started with came back")
        facts[tool] = normalise_dump(result.stdout)
    return facts


def _open_chain(product: Any, container: str, case_id: str) -> None:
    """Close the encrypted path on the host's own outbound chain."""
    rules = [
        f"iptables -N {_CHAIN}",
        f"iptables -I OUTPUT 1 -j {_CHAIN}",
        f"iptables -A {_CHAIN} -p tcp --dport {_ENCIPHERED_PORT} -j REJECT",
        f"iptables -A {_CHAIN} -p udp --dport {_ENCIPHERED_PORT} -j REJECT",
        f"ip6tables -N {_CHAIN}",
        f"ip6tables -I OUTPUT 1 -j {_CHAIN}",
        f"ip6tables -A {_CHAIN} -p tcp --dport {_ENCIPHERED_PORT} -j REJECT",
        f"ip6tables -A {_CHAIN} -p udp --dport {_ENCIPHERED_PORT} -j REJECT",
    ]
    script = "set -Eeuo pipefail\n" + "\n".join(rules) + "\nresolvectl flush-caches >/dev/null 2>&1 || true\n"
    result = product.podman.exec_bash(container, script, check=False, timeout=120)
    require(case_id,
            result.returncode == 0,
            f"the case could not close the encrypted path on {container}: "
            f"{(result.stderr or result.stdout or '')[-400:]}")


def _close_chain(product: Any, container: str) -> None:
    """Best-effort removal, safe to call whether or not the rules were added."""
    script = "set -u\n" + "\n".join([
        f"iptables -D OUTPUT -j {_CHAIN} 2>/dev/null || true",
        f"iptables -F {_CHAIN} 2>/dev/null || true",
        f"iptables -X {_CHAIN} 2>/dev/null || true",
        f"ip6tables -D OUTPUT -j {_CHAIN} 2>/dev/null || true",
        f"ip6tables -F {_CHAIN} 2>/dev/null || true",
        f"ip6tables -X {_CHAIN} 2>/dev/null || true",
        "resolvectl flush-caches >/dev/null 2>&1 || true",
        "true",
    ]) + "\n"
    product.podman.exec_bash(container, script, check=False, timeout=120)


def _install_dns_block(product: Any, container: str, case_id: str) -> None:
    """Arm the firewall chain that a real service restart will activate."""
    script = f"""set -Eeuo pipefail
for tool in iptables ip6tables; do
    $tool -N {_DNS_BLOCK_CHAIN} 2>/dev/null || true
    $tool -F {_DNS_BLOCK_CHAIN}
    $tool -A {_DNS_BLOCK_CHAIN} -p udp --dport 53 -j REJECT
    $tool -A {_DNS_BLOCK_CHAIN} -p tcp --dport 53 -j REJECT
done
"""
    result = product.podman.exec_bash(container, script, check=False, timeout=120)
    require(case_id, result.returncode == 0,
            f"the case could not arm its DNS refusal: "
            f"{(result.stderr or result.stdout or '')[-400:]}")


def _stop_dns_block_watcher(product: Any, container: str) -> None:
    script = f"""set -u
if [ -f {_DNS_BLOCK_WATCHER_PID} ]; then
    pid=$(cat {_DNS_BLOCK_WATCHER_PID} 2>/dev/null || true)
    if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; fi
    rm -f {_DNS_BLOCK_WATCHER_PID}
fi
true
"""
    product.podman.exec_bash(container, script, check=False, timeout=120)


def _arm_dns_block_watcher(product: Any, container: str, case_id: str) -> None:
    """A real process watches the service's start timestamp and inserts the jump."""
    script = f"""set -Eeuo pipefail
if [ -f {_DNS_BLOCK_WATCHER_PID} ]; then
    pid=$(cat {_DNS_BLOCK_WATCHER_PID} 2>/dev/null || true)
    if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || true; fi
fi
initial=$(systemctl show -p ExecMainStartTimestamp --value systemd-resolved.service 2>/dev/null || true)
setsid sh -c '
initial="$1"; chain="$2"; pidfile="$3"
i=0
while [ "$i" -lt 600 ]; do
    now=$(systemctl show -p ExecMainStartTimestamp --value systemd-resolved.service 2>/dev/null || true)
    if [ "$now" != "$initial" ]; then
        iptables -I OUTPUT 1 -j "$chain" 2>/dev/null || true
        ip6tables -I OUTPUT 1 -j "$chain" 2>/dev/null || true
        exit 0
    fi
    i=$((i + 1))
    sleep 0.05
done
' _ "$initial" {_DNS_BLOCK_CHAIN} {_DNS_BLOCK_WATCHER_PID} </dev/null >/dev/null 2>&1 &
echo $! > {_DNS_BLOCK_WATCHER_PID}
"""
    result = product.podman.exec_bash(container, script, check=False, timeout=120)
    require(case_id, result.returncode == 0,
            f"the case could not arm its DNS refusal watcher: "
            f"{(result.stderr or result.stdout or '')[-400:]}")


def _remove_dns_block(product: Any, container: str) -> None:
    _stop_dns_block_watcher(product, container)
    script = f"""set -u
for tool in iptables ip6tables; do
    while $tool -D OUTPUT -j {_DNS_BLOCK_CHAIN} 2>/dev/null; do :; done
    $tool -F {_DNS_BLOCK_CHAIN} 2>/dev/null || true
    $tool -X {_DNS_BLOCK_CHAIN} 2>/dev/null || true
done
rm -f /etc/systemd/system/systemd-resolved.service.d/99-gowave-dot-restore.conf
systemctl daemon-reload >/dev/null 2>&1 || true
resolvectl flush-caches >/dev/null 2>&1 || true
true
"""
    product.podman.exec_bash(container, script, check=False, timeout=120)


def _reset_dns_block(product: Any, container: str, case_id: str) -> None:
    """Remove the jump rule while the service is running: the next restart re-adds it."""
    _stop_dns_block_watcher(product, container)
    script = f"""set -Eeuo pipefail
for tool in iptables ip6tables; do
    while $tool -D OUTPUT -j {_DNS_BLOCK_CHAIN} 2>/dev/null; do :; done
done
resolvectl flush-caches >/dev/null 2>&1 || true
"""
    result = product.podman.exec_bash(container, script, check=False, timeout=120)
    require(case_id, result.returncode == 0,
            f"the case could not reset its DNS refusal: "
            f"{(result.stderr or result.stdout or '')[-400:]}")


def _dot_step(product: Any, container: str, case_id: str, policy: str) -> Dict[str, Any]:
    """Run the product's own DoT preparation and return its verdict."""
    # The step's stderr is kept: `2>/dev/null` discarded the product's own refusal
    # and the message that reports it printed an always-empty field.
    script = (f"GOWAVE_DOT_POLICY={policy} python3 {_MANAGED} --prepare-dns "
              f"</dev/null")
    result = product.podman.exec_bash(container, script, check=False, timeout=420)
    try:
        facts = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        facts = {}
    require(case_id,
            isinstance(facts, dict) and facts.get('status'),
            f"the {policy} DNS step printed no verdict on {container}: "
            f"stdout={result.stdout[-300:]!r} stderr={result.stderr[-300:]!r}")
    return facts


def _has_ipv6(product: Any, container: str, case_id: str) -> bool:
    """The same decision the install makes, read the same way it reads it.

    `[[ -s /proc/net/if_inet6 ]]` answers "empty" on a dual-stack host, because
    procfs reports a zero inode size however many addresses the table prints —
    the product reads the table and the sysctl instead, and a case that took the
    shortcut would hand the report a policy the host was never given.
    """
    result = product.podman.exec_bash(
        container,
        "if [ -f /proc/net/if_inet6 ] && grep -q '[^[:space:]]' /proc/net/if_inet6 2>/dev/null; then\n"
        "    disabled=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 0)\n"
        "    if [ \"$disabled\" = 1 ]; then echo false; else echo true; fi\n"
        "else\n"
        "    echo false\n"
        "fi",
        check=False, timeout=60,
    )
    answer = (result.stdout or "").strip().splitlines()
    require(case_id, result.returncode == 0 and answer and answer[-1] in ("true", "false"),
            f"could not read the host's IPv6 decision on {container}: "
            f"{(result.stderr or result.stdout or '')[-300:]!r}")
    return answer[-1] == "true"


def _node_port(product: Any, container: str, case_id: str) -> int:
    """The Node API port this host actually runs, so the report reads its own policy.

    The report re-derives the firewall policy from the role and this port; a
    hard-coded one would verify a policy no host was given as soon as a plan
    changes the port, and the case would fail on the report instead of on DoT.
    """
    result = product.podman.exec_bash(
        container,
        "systemctl show gowave-node.service -p Environment --value 2>/dev/null "
        "| tr ' ' '\\n' | sed -n 's/^NODE_PORT=//p' | head -1",
        check=False, timeout=60,
    )
    reported = (result.stdout or "").strip()
    require(case_id, not reported or reported.isdigit(),
            f"the host reports a Node API port that is not a number: {reported!r}")
    port = int(reported) if reported else 3002
    require(case_id, 1 <= port <= 65535,
            f"the host reports an unusable Node API port: {port}")
    return port


def _report(product: Any, container: str, case_id: str, policy: str,
            recovery: str, ipv6: bool, port: int, role: str = "aio") -> Dict[str, Any]:
    """Read the host's own report under the policy the step was asked for.

    The verdict comes from `--security-report`, and the document it wrote is
    read back with it: the readiness is the reduction, but the per-control
    status and recovery are what the Panel stores, and a report that conflated
    them would still reduce to the same word.
    """
    request = json.dumps({
        "role": role,
        "node_port": port,
        "panel_sources": [],
        "ipv6": ipv6,
        "dot_recovery": recovery,
    })
    script = f"""set -Eeuo pipefail
verdict=''
rc=0
verdict=$(printf '%s' '{request}' | GOWAVE_DOT_POLICY={policy} python3 {_MANAGED} --security-report) || rc=$?
printf '%s\\n' "$verdict"
path=$(printf '%s' "$verdict" | python3 -c 'import json,sys
print(json.load(sys.stdin).get("report", ""))' 2>/dev/null || true)
if [ -n "$path" ] && [ -f "$path" ]; then
    printf '%s\\n' "--- report ---"
    cat "$path"
fi
"""
    result = product.podman.exec_bash(container, script, check=False, timeout=300)
    verdict_text, _, document_text = (result.stdout or "").partition("--- report ---")
    try:
        facts = json.loads(verdict_text or "")
    except json.JSONDecodeError:
        facts = {}
    require(case_id,
            isinstance(facts, dict) and facts.get('readiness'),
            f"the {policy} report printed no verdict on {container}: "
            f"stdout={result.stdout[-400:]!r} stderr={result.stderr[-400:]!r}")
    try:
        document = json.loads(document_text or "")
    except json.JSONDecodeError:
        document = {}
    require(case_id,
            isinstance(document, dict) and 'controls' in document,
            f"the {policy} report was not written where its own verdict named it on "
            f"{container}, so its per-control outcome cannot be read")
    facts['document'] = document
    return facts


def _require_warning(case_id: str, facts: Dict[str, Any], needle: str, stage: str) -> None:
    warnings = " ".join(str(item) for item in facts.get("warnings") or [])
    require(case_id, needle in warnings,
            f"{stage}: the step did not name {needle!r} among its warnings, so this is a "
            f"different failure than the one the case is about: {warnings[-500:]!r}")


def _restore_installed_policy(product: Any, container: str, case_id: str,
                              ipv6: bool, port: int) -> Dict[str, Any]:
    """Put back what the install had and prove it with the product's own report."""
    restored = _dot_step(product, container, case_id, "best-effort")
    require(case_id,
            restored.get('status') == 'configured',
            f"the host was not left with the installed DNS-over-TLS policy: {restored!r}")
    report = _report(product, container, case_id, "best-effort",
                     str(restored.get('recovery') or 'not-needed'), ipv6, port)
    require(case_id,
            report.get('readiness') == 'ready',
            f"the restored host is not ready: {report.get('readiness')} "
            f"controls={report.get('controls')} warnings={(report.get('warnings') or [''])[0][:300]}")
    return restored


def case_blocked_encrypted_path(product: Any) -> Dict[str, Any]:
    """DOT-853: a blocked TLS resolver degrades best-effort and stops required."""
    case_id = DOT_BLOCKED_CASE_ID
    host = product.require_installed()
    container = host.target_name
    ipv6 = _has_ipv6(product, container, case_id)
    port = _node_port(product, container, case_id)
    before = _normalised_rules(product, container, case_id, "before the case")
    _close_chain(product, container)
    # The chain is opened inside the `try` whose `finally` closes it: a partial
    # `set -Eeuo pipefail` run left the port-853 REJECT rules on the shared
    # host's OUTPUT chain, and nothing ever took them off.
    try:
        _open_chain(product, container, case_id)
        optional = _dot_step(product, container, case_id, "best-effort")
        require(case_id,
                optional.get('status') == 'failed_rolled_back' and optional.get('recovery') == 'verified',
                f"with the encrypted path closed the optional policy reported "
                f"{optional.get('status')!r}/{optional.get('recovery')!r}, so either DoT was "
                f"called delivered while it could not be, or the previous resolver was not "
                f"proven: {optional.get('warnings')}")
        _require_warning(case_id, optional, "DNS-over-TLS verification",
                         "the optional run failed somewhere other than the TLS check")
        optional_report = _report(product, container, case_id, "best-effort",
                                  str(optional['recovery']), ipv6, port)
        require(case_id,
                optional_report.get('readiness') == 'ready-with-warnings',
                f"a failed optional control with a proven rollback must be a warning, not "
                f"{optional_report.get('readiness')!r}")
        dot = (optional_report.get('controls') or {}).get('dot')
        require(case_id, dot == 'failed',
                f"the report does not call the optional DoT control failed: {dot!r}")
        dot_control = (optional_report['document'].get('controls') or {}).get('dot') or {}
        require(case_id,
                (dot_control.get('status'), dot_control.get('recovery'), dot_control.get('policy'))
                == ('failed', 'verified', 'best-effort'),
                f"the report conflates the optional control with its recovery: {dot_control!r}")

        required = _dot_step(product, container, case_id, "required")
        require(case_id,
                required.get('status') == 'failed_rolled_back' and required.get('recovery') == 'verified',
                f"the required policy reported {required.get('status')!r}/"
                f"{required.get('recovery')!r} with the same blocked path")
        required_report = _report(product, container, case_id, "required",
                                  str(required['recovery']), ipv6, port)
        require(case_id,
                required_report.get('readiness') == 'failed',
                f"a failed required control with a proven rollback must block readiness, not "
                f"{required_report.get('readiness')!r}")
        require(case_id,
                (required_report.get('controls') or {}).get('dot') == 'failed',
                f"the required report does not call the DoT control failed: "
                f"{required_report.get('controls')}")
        required_control = (required_report['document'].get('controls') or {}).get('dot') or {}
        require(case_id,
                (required_control.get('status'), required_control.get('recovery'))
                == ('failed', 'verified'),
                f"the required report conflates the control with its recovery: {required_control!r}")
    finally:
        _close_chain(product, container)
    _restore_installed_policy(product, container, case_id, ipv6, port)
    after = _normalised_rules(product, container, case_id, "after the case")
    for key, value in before.items():
        require(case_id, after.get(key) == value,
                f"{key} changed across the case, so the host was not left as it was found")
    return {"optional": "failed_rolled_back/verified",
            "required": "failed_rolled_back/verified",
            "readiness": ["ready-with-warnings", "failed"],
            "rules": "unchanged"}


def case_unverifiable_restoration(product: Any) -> Dict[str, Any]:
    """DOT-RESTORE: an unproven restoration stops every policy.

    The encrypted path is closed for real, as in `DOT-853`. What makes the
    restoration unverifiable here is a real DNS refusal: a drop-in activates a
    firewall chain dropping port 53 whenever the product restarts
    `systemd-resolved`, so the rollback puts the previous resolver files back,
    restarts the service, and then cannot prove that names resolve. Before each
    arm the jump rule is removed while the service runs, so the preflight
    resolution the step makes before touching the host still answers.
    Nothing on the host is left broken: the drop-in, chain and rules are
    removed and the installed policy is re-established afterwards.
    """
    case_id = DOT_RESTORE_CASE_ID
    host = product.require_installed()
    container = host.target_name
    ipv6 = _has_ipv6(product, container, case_id)
    port = _node_port(product, container, case_id)
    before = _normalised_rules(product, container, case_id, "before the case")
    _close_chain(product, container)
    _remove_dns_block(product, container)
    # Both the DNS refusal and the encrypted-path chain are created inside the
    # `try` that removes them.
    try:
        _install_dns_block(product, container, case_id)
        _open_chain(product, container, case_id)
        for policy in ("best-effort", "required"):
            _reset_dns_block(product, container, case_id)
            _arm_dns_block_watcher(product, container, case_id)
            step = _dot_step(product, container, case_id, policy)
            require(case_id,
                    step.get('status') == 'failed_unverified' and step.get('recovery') == 'failed',
                    f"the {policy} policy reported {step.get('status')!r}/"
                    f"{step.get('recovery')!r} while the restoration could not be proven, "
                    f"so an unverified rollback was rounded into a pass: {step.get('warnings')}")
            _require_warning(case_id, step, "rollback", "the step did not report its rollback")
            report = _report(product, container, case_id, policy, str(step['recovery']),
                             ipv6, port)
            require(case_id,
                    report.get('readiness') == 'failed',
                    f"the {policy} report is {report.get('readiness')!r} although the "
                    f"restoration is unproven")
            require(case_id,
                    (report.get('controls') or {}).get('dot') == 'failed',
                    f"the {policy} report does not call the DoT control failed: "
                    f"{report.get('controls')}")
    finally:
        _close_chain(product, container)
        _remove_dns_block(product, container)
    _restore_installed_policy(product, container, case_id, ipv6, port)
    after = _normalised_rules(product, container, case_id, "after the case")
    for key, value in before.items():
        require(case_id, after.get(key) == value,
                f"{key} changed across the case, so the host was not left as it was found")
    return {"best-effort": "failed_unverified/failed",
            "required": "failed_unverified/failed",
            "readiness": "failed",
            "rules": "unchanged"}


def _transition_container(product: Any, role: str, case_id: str) -> str:
    """The container the transition runs on, named by the topology that owns it."""
    host = product.require_node() if role == "node" else product.require_installed()
    container = getattr(host, "node_name", None) if role == "node" else host.target_name
    require(case_id, bool(container), f"the {role} container is not named in this topology")
    return str(container)


def _strip_resolver_package(product: Any, container: str, case_id: str) -> None:
    """Put the host back to the state the package transition starts from.

    The target image ships without `systemd-resolved`, but the install under
    test has already added it, so the case removes the package and the managed
    drop-in instead of asserting that a host which never had them is clean.
    """
    script = f"""set -Eeuo pipefail
rm -rf /run/gowave-dot-transition
mkdir -p /run/gowave-dot-transition
if [ -f {_DROPIN_PATH} ]; then cp -a {_DROPIN_PATH} /run/gowave-dot-transition/dropin; fi
cp -a /etc/resolv.conf /run/gowave-dot-transition/resolv.conf 2>/dev/null || true
rm -f {_DROPIN_PATH}
apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef \\
    -o Dpkg::Options::=--force-confold -y purge systemd-resolved
if dpkg-query -W -f='${{Status}}' systemd-resolved 2>/dev/null | grep -q 'install ok installed'; then
    echo 'systemd-resolved is still installed' >&2
    exit 1
fi
"""
    result = product.podman.exec_bash(container, script, check=False, timeout=600)
    require(case_id,
            result.returncode == 0,
            f"the case could not remove the resolver package on {container}: "
            f"{(result.stderr or result.stdout or '')[-400:]}")


def _transition_probe(product: Any, container: str, case_id: str, policy: str) -> Dict[str, Any]:
    """Apply one policy and prove the next DNS-dependent step still works.

    The vendor key is the first download after the package transition in the
    shipped install, so the probe fetches it rather than a synthetic name.
    """
    step = _dot_step(product, container, case_id, policy)
    wanted = {"off": "absent", "best-effort": "opportunistic", "required": "yes"}[policy]
    allowed = ("configured",) if policy == "required" else ("configured", "failed_rolled_back")
    require(case_id,
            step.get('status') in allowed,
            f"the {policy} transition reported {step.get('status')!r}: {step.get('warnings')}")
    if step.get('status') == 'failed_rolled_back':
        require(case_id,
                step.get('recovery') == 'verified',
                f"the {policy} transition rolled back without proving the previous resolver works: "
                f"{step.get('warnings')}")
        # A verified rollback restores the state before the managed document,
        # and a first install leaves an inactive unit behind with the package.
        wanted = "absent"
    script = f"""set -Eeuo pipefail
if [ -f {_DROPIN_PATH} ]; then
    printf 'dropin=%s\\n' "$(sed -n 's/^DNSOverTLS=//p' {_DROPIN_PATH})"
else
    printf 'dropin=absent\\n'
fi
printf 'service=%s\\n' "$(systemctl is-active systemd-resolved)"
getent ahosts nginx.org >/dev/null
curl -fsS --max-time 60 -o /dev/null {_VENDOR_KEY_URL}
"""
    probe = product.podman.exec_bash(container, script, check=False, timeout=300)
    require(case_id,
            probe.returncode == 0,
            f"the {policy} host could not resolve or download the vendor key after the "
            f"transition: {(probe.stderr or probe.stdout or '')[-400:]}")
    facts = dict(line.split("=", 1) for line in (probe.stdout or "").splitlines() if "=" in line)
    require(case_id,
            facts.get("dropin") == wanted,
            f"the {policy} transition left drop-in {facts.get('dropin')!r}, expected {wanted!r}")
    if step.get('status') == 'configured':
        require(case_id,
                facts.get("service") == "active",
                f"the {policy} transition left systemd-resolved {facts.get('service')!r}")
    return {"status": step.get('status'), "dropin": facts.get("dropin"), "vendor": "downloaded"}


def case_package_transition(product: Any, role: str = "panel",
                            case_id: str = DOT_TRANSITION_CASE_ID) -> Dict[str, Any]:
    """DOT-TRANSITION / MN-DOT-TRANSITION: DNS survives the package install.

    A clean host has working DNS before the installer touches it. Installing
    `systemd-resolved` is the step that can move `/etc/resolv.conf` to a stub,
    so each policy is exercised as a real package installation followed by the
    shipped install's next download. Disabled must not leave a strict DoT
    document, best-effort may continue only after a verified restoration, and
    required must stop instead of claiming success.
    """
    container = _transition_container(product, role, case_id)
    ipv6 = _has_ipv6(product, container, case_id)
    port = _node_port(product, container, case_id)
    facts: Dict[str, Any] = {}
    try:
        for policy in _TRANSITION_POLICIES:
            _strip_resolver_package(product, container, case_id)
            baseline = product.podman.exec_bash(container, "getent ahostsv4 nginx.org",
                                                check=False, timeout=60)
            require(case_id, baseline.returncode == 0 and bool(baseline.stdout.strip()),
                    f"no working system DNS before the {policy} package transition on {container}")
            facts[policy] = _transition_probe(product, container, case_id, policy)
    finally:
        restored = _dot_step(product, container, case_id, "best-effort")
        require(case_id,
                restored.get('status') == 'configured',
                f"the host was not left with the installed DNS-over-TLS policy: {restored!r}")
        left = product.podman.exec_bash(
            container,
            f"grep -q '^DNSOverTLS=opportunistic$' {_DROPIN_PATH} && "
            "systemctl is-active --quiet systemd-resolved",
            check=False, timeout=60)
        require(case_id,
                left.returncode == 0,
                "the restored host does not serve the installed opportunistic policy")
        if role == "panel":
            # A Node report needs explicit Panel sources, and this case does
            # not own that policy; the Panel report is what the Panel stores.
            report = _report(product, container, case_id, "best-effort",
                             str(restored.get('recovery') or 'not-needed'), ipv6, port, role="aio")
            require(case_id,
                    report.get('readiness') == 'ready',
                    f"the restored host is not ready: {report.get('readiness')} "
                    f"controls={report.get('controls')} warnings={(report.get('warnings') or [''])[0][:300]}")
        product.podman.exec_bash(container, "rm -rf /run/gowave-dot-transition; true",
                                 check=False, timeout=60)
    facts["restored"] = "best-effort/configured"
    return facts
