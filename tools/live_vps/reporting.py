"""Test report generation and diagnostics collection with redact-on-write security.
Generates result.json, JUnit XML, summary.txt, and sanitized SSH diagnostic dumps.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from .redaction import redact
from .ssh import SSHClient
from . import advisories


def write_result_json(artifact_dir: Path, data: Dict[str, Any]) -> Path:
    """Write sanitized result.json with redact-on-write filtering and mode 0600."""
    artifact_dir.mkdir(parents=True, exist_ok=True)
    raw_json = json.dumps(data, indent=2)
    sanitized_json = redact(raw_json)

    out_path = artifact_dir / "result.json"
    out_path.write_text(sanitized_json, encoding="utf-8")
    out_path.chmod(0o600)
    return out_path


def write_junit_report(
    artifact_dir: Path,
    test_cases: List[Dict[str, Any]],
    suite_name: str = "LiveVPSE2E",
) -> Path:
    """Generate standardized JUnit XML report with redact-on-write protection."""
    artifact_dir.mkdir(parents=True, exist_ok=True)

    total_tests = len(test_cases)
    failures = sum(1 for c in test_cases if c.get("status") == "FAIL")
    errors = sum(1 for c in test_cases if c.get("status") in ("ERROR", "INCOMPLETE", "TEARDOWN_FAILED", "UNKNOWN", "RUNNING"))
    skipped = sum(1 for c in test_cases if c.get("status") == "SKIP")

    root = ET.Element(
        "testsuite",
        attrib={
            "name": suite_name,
            "tests": str(total_tests),
            "failures": str(failures),
            "errors": str(errors),
            "skipped": str(skipped),
        },
    )

    for case in test_cases:
        c_name = redact(case.get("name", "unnamed_case"))
        c_class = redact(case.get("classname", "live_vps"))
        c_time = str(case.get("duration", "0.0"))

        tc = ET.SubElement(
            root,
            "testcase",
            attrib={"name": c_name, "classname": c_class, "time": c_time},
        )

        status = case.get("status", "PASS")
        if status == "FAIL":
            msg = redact(case.get("message", "assertion failed"))
            fail_el = ET.SubElement(tc, "failure", attrib={"message": msg})
            fail_el.text = redact(case.get("details", msg))
        elif status in ("ERROR", "INCOMPLETE", "TEARDOWN_FAILED", "UNKNOWN", "RUNNING"):
            # Incomplete evidence and failed cleanup must never appear as a pass.
            msg = redact(case.get("message", status.lower()))
            err_el = ET.SubElement(tc, "error", attrib={"message": msg})
            err_el.text = redact(case.get("details", msg))
        elif status == "SKIP":
            msg = redact(case.get("message", "skipped"))
            ET.SubElement(tc, "skipped", attrib={"message": msg})

    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    sanitized_xml = redact(xml_bytes.decode("utf-8"))

    out_path = artifact_dir / "junit.xml"
    out_path.write_text(sanitized_xml, encoding="utf-8")
    out_path.chmod(0o600)
    return out_path


def path_verdicts_from(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The path verdicts this run measured, from the phase that recorded them.

    The traffic phase measures last and is the one classification reads, so it
    wins; a run that stopped after preflight still has a measurement to report.
    """
    results = data.get("results") or {}
    for phase in ("traffic", "preflight"):
        record = results.get(phase) or {}
        if not isinstance(record, dict):
            continue
        verdicts = record.get("udp_path")
        if isinstance(verdicts, dict) and verdicts:
            return verdicts
    return None


def unmeasured_cases(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every case the traffic phase recorded as unmeasured, both clients."""
    traffic = (data.get("results") or {}).get("traffic") or {}
    if not isinstance(traffic, dict):
        return []
    cases: List[Dict[str, Any]] = []
    cases.extend(case for case in traffic.get("xray_results") or [] if isinstance(case, dict))
    mihomo = traffic.get("mihomo_results") or {}
    if isinstance(mihomo, dict):
        cases.extend(case for case in mihomo.get("results") or [] if isinstance(case, dict))
    return cases


def write_summary_txt(artifact_dir: Path, data: Dict[str, Any]) -> Path:
    """Write human-readable summary.txt with test breakdown."""
    artifact_dir.mkdir(parents=True, exist_ok=True)

    overall = data.get("overall", "UNKNOWN")
    run_id = data.get("test_run_id", "unknown")
    acme_mode = data.get("trust", {}).get("acme_mode", "unknown")
    verdicts = path_verdicts_from(data)

    lines = [
        "==================================================================",
        f" GoWave Auto NGINX Live VPS E2E Test Summary",
        "==================================================================",
        f" Run ID:    {run_id}",
        f" Status:    {overall}",
        f" Commit:    {data.get('repository_commit', 'unknown')}",
        "------------------------------------------------------------------",
    ]

    # The two statements that decide how the rest may be read lead the report:
    # both are known before the phases they describe, and a reader who stops at
    # the status line still sees them.
    lines.extend(advisories.banner_lines(acme_mode, verdicts, color=False))
    lines.append("")
    if verdicts:
        not_direct = sum(
            1 for record in verdicts.values()
            if not isinstance(record, dict)
            or record.get("verdict") != "arrived"
            or record.get("attribution") != "direct"
        )
        lines.append(
            f" Path probe: {len(verdicts)} target(s) measured, {not_direct} not direct"
        )
    else:
        lines.append(" Path probe: not-run")
    lines.extend([
        "------------------------------------------------------------------",
        " Phases Breakdown:",
    ])

    results = data.get("results", {})
    for phase, res in results.items():
        p_status = res.get("status", "UNKNOWN") if isinstance(res, dict) else str(res)
        lines.append(f"   - {phase:<25} : {p_status}")

    buckets = advisories.unmeasured_counts(unmeasured_cases(data))
    if buckets:
        total = sum(len(names) for names in buckets.values())
        lines.append(f" Unmeasured cases: {total}")
        for reason in sorted(buckets):
            lines.append(f"   {reason}: {', '.join(buckets[reason])}")

    lines.extend([
        "------------------------------------------------------------------",
        f" Control Machine: {data.get('control_machine', {}).get('os', 'Linux')}",
        "==================================================================",
    ])

    raw_text = "\n".join(lines) + "\n"
    sanitized = redact(raw_text)

    out_path = artifact_dir / "summary.txt"
    out_path.write_text(sanitized, encoding="utf-8")
    out_path.chmod(0o600)
    return out_path


def collect_diagnostics(
    artifact_dir: Path,
    panel_ssh: Optional[SSHClient] = None,
    node_ssh: Optional[SSHClient] = None,
) -> None:
    """Collect bounded service and listener facts without exporting remote output."""
    commands = {
        "nginx_config": "nginx -t >/dev/null 2>&1",
        **{f"{unit}_active": f"systemctl is-active --quiet {unit}"
           for unit in ("gowave", "gowave-node", "nginx", "fail2ban")},
        **{f"tcp_{port}": f"out=$(ss -H -ltn 'sport = :{port}' 2>/dev/null) || exit 2; [ -n \"$out\" ]"
           for port in (22, 80, 443, 3000, 3002)},
        **{f"udp_{port}": f"out=$(ss -H -lun 'sport = :{port}' 2>/dev/null) || exit 2; [ -n \"$out\" ]"
           for port in (443,)},
        "panel_health": "curl --fail --silent --max-time 5 --output /dev/null http://127.0.0.1:3000/api/system/health",
        "firewall_active": "out=$(ufw status 2>/dev/null) || exit 2; case \"$out\" in 'Status: active'*) exit 0;; 'Status: inactive'*) exit 1;; *) exit 2;; esac",
        "credential_note_present": "test -f /root/gowave-credentials.txt && test ! -L /root/gowave-credentials.txt",
        "credential_service_present": "test -f /var/lib/gowave-auto-nginx/credentials.env && test ! -L /var/lib/gowave-auto-nginx/credentials.env",
        **{f"credential_{key}_present": "p=/root/gowave-credentials.txt; test -f \"$p\" && test ! -L \"$p\" && "
           f"grep -qE '^({labels}): .+' \"$p\"" for key, labels in
           (("ADMIN_USERNAME", "Логин|Username"), ("ADMIN_PASSWORD", "Начальный пароль|Initial password"))},
        **{f"credential_{key}_present": "p=/var/lib/gowave-auto-nginx/credentials.env; test -f \"$p\" && test ! -L \"$p\" && "
           f"grep -q '^{key}=.' \"$p\"" for key in ("MANAGEMENT_API_TOKEN", "SCOPED_API_TOKEN")},
    }
    for role, ssh in (("panel", panel_ssh), ("node", node_ssh)):
        directory = artifact_dir / "diagnostics" / role
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        facts = {}
        for name, command in commands.items():
            if ssh is None:
                facts[name] = "unavailable"
                continue
            try:
                result = ssh.run(command)
            except Exception:
                facts[name] = "unavailable"
                continue
            if getattr(result, "environment_error", None):
                facts[name] = "unavailable"
            elif result.returncode == 0:
                facts[name] = "yes"
            elif result.returncode in (1, 3):
                facts[name] = "no"
            else:
                facts[name] = "unavailable"
        versions = {
            "os_id": (". /etc/os-release && printf '%s' \"$ID\"", r"(?:debian|ubuntu)"),
            "os_version": (". /etc/os-release && printf '%s' \"$VERSION_ID\"", r"[0-9]{1,2}(?:\.[0-9]{1,2})?"),
            "kernel": ("uname -r", r"[0-9][A-Za-z0-9._+~-]{0,79}"),
            **{f"package_{package}": (f"dpkg-query -W -f='${{Version}}' {package}", r"[0-9][A-Za-z0-9.+:~_-]{0,79}")
               for package in ("nginx", "certbot", "python3", "ufw", "fail2ban")},
        }
        for name, (command, pattern) in versions.items():
            facts[name] = "unavailable"
            if ssh is None:
                continue
            try:
                result = ssh.run(command)
                value = result.stdout.strip()
                if not getattr(result, "environment_error", None) and result.returncode == 0 and re.fullmatch(pattern, value):
                    facts[name] = value
            except Exception:
                pass
        path = directory / "facts.json"
        path.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
        path.chmod(0o600)
