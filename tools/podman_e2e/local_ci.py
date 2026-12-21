#!/usr/bin/env python3
"""LOCAL-01: the controller runs without production access from ordinary CI.

The case audits the launch chain (the static ``tools.ci_audit`` over every
workflow and composite action, the four-distribution AIO matrix and the
catalog/gate entry) and then drives the product controller on a disposable
controller container with no default route, empty HOME and a scrubbed
environment. Two disposable targets hold global addresses from the stand data
subnet; two independent DNS fixtures answer on 1.1.1.1 and 8.8.8.8 inside that
namespace.

``load_config``, ``verify_all_domains``/``dig``, ``_bootstrap_one`` and
``_revoke_all`` are the product's own unchanged functions. The stand checks
that a private target address and a wrong answer from one resolver are each
refused before SSH with no new key or timer on either target, that the positive
path installs a restricted key and a two-hour timer through real sshd/systemd
and removes both on revocation, and that no test password reaches controller
output or the written report.
"""
from __future__ import annotations

import ipaddress
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import yaml

from tools.podman_e2e import controller_lifecycle as lifecycle
from tools.podman_e2e.runner import require

LOCAL_CASE_ID = "LOCAL-01"
REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
ACTIONS = REPO / ".github" / "actions"
CATALOG = REPO / "tests" / "cases" / "catalog.yaml"
GATES = REPO / "tests" / "cases" / "gates.yaml"
DISTRIBUTIONS = {"debian-12", "debian-13", "ubuntu-24.04", "ubuntu-26.04"}


def _static_audit() -> Dict[str, Any]:
    audit = subprocess.run(
        [sys.executable, "-m", "tools.ci_audit"], cwd=str(REPO),
        capture_output=True, text=True, timeout=120,
    )
    workflow = yaml.safe_load((WORKFLOWS / "podman-acceptance.yml").read_text(encoding="utf-8"))
    jobs = workflow.get("jobs", {})
    aio = jobs.get("aio-podman-acceptance", {})
    matrix = aio.get("strategy", {}).get("matrix", {}).get("distribution", [])
    aio_uses_cell = any(
        str(step.get("uses", "")) == "./.github/actions/podman-acceptance-cell"
        and (step.get("with") or {}).get("topology") == "aio"
        for step in aio.get("steps", [])
    )
    required_ok = jobs.get("aio-required", {}).get("name") == "All-in-One Podman Acceptance"
    catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    local = next((case for case in catalog["cases"] if case["id"] == LOCAL_CASE_ID), {})
    drivers = local.get("drivers", {})
    gates = yaml.safe_load(GATES.read_text(encoding="utf-8"))
    required_names = list((gates.get("ruleset") or {}).get("required_status_checks") or [])
    environment_keys = []
    def collect_environment(node, where):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "environment":
                    environment_keys.append(where)
                collect_environment(value, where)
        elif isinstance(node, list):
            for item in node:
                collect_environment(item, where)
    for path in list(WORKFLOWS.glob("*.y*ml")) + list(ACTIONS.rglob("*.y*ml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        collect_environment(document, path.name)
    return {
        "static_ci_audit_passed": audit.returncode == 0 and "PASS" in (audit.stdout or ""),
        "no_github_environment_in_chain": environment_keys == [],
        "aio_matrix_covers_four_distributions": (
            isinstance(matrix, list) and len(matrix) == 4 and set(matrix) == DISTRIBUTIONS
        ),
        "aio_cell_calls_isolated_action": aio_uses_cell,
        "aio_required_status_named": required_ok and "All-in-One Podman Acceptance" in required_names,
        "catalog_local_01_in_aio": (
            "aio" in (local.get("topology") or [])
            and local.get("environment") == "container"
            and local.get("driver_status") == "implemented"
            and (drivers.get("aio") or {}).get("driver") == "local_ci:case_ci_needs_no_credentials"
        ),
    }


def _target_clean_against_baseline(target: lifecycle.Target) -> bool:
    facts = target.facts()
    return (
        facts["authorized_digest"] == target.baseline["authorized_digest"]
        and facts["authorized_mode"] == target.baseline["authorized_mode"]
        and facts["timer_files"] == target.baseline["timer_files"]
        and facts["ssh_log_from_controller"] == target.baseline["ssh_log_from_controller"]
    )


def case_ci_needs_no_credentials(product: Any, context: Any) -> Dict[str, Any]:
    """``LOCAL-01``: CI proves the controller needs no production access."""
    static = _static_audit()
    with lifecycle.controller_lab(product, LOCAL_CASE_ID, "local01") as lab:
        host = lifecycle.environment_gate._host_of(product, LOCAL_CASE_ID)
        data_network = ipaddress.ip_network(str(host.plan.data_subnet), strict=False)
        addresses = [target.global_ip for target in lab.targets]
        distinct_global = (
            len(set(addresses)) == len(addresses)
            and all(ipaddress.ip_address(address).is_global for address in addresses)
            and all(ipaddress.ip_address(address) in data_network for address in addresses)
        )

        private_payload = lifecycle.payload_for(lab, include_passwords=False)
        private_payload["panel_override"] = lab.target("panel").gate.address
        private_facts = lab.run_driver("validate-private", private_payload)
        private_refused = (
            private_facts.get("config_parsed") is False
            and "not a public routable address" in (private_facts.get("config_error") or "")
            and private_facts.get("bootstrap_attempted") is False
        )
        private_clean = all(_target_clean_against_baseline(target) for target in lab.targets)

        wrong_ip = str(data_network.network_address + 61)
        dns_payload = lifecycle.payload_for(
            lab, dns_mode="wrong-node", wrong_ip=wrong_ip, include_passwords=False,
        )
        dns_facts = lab.run_driver("validate-dns", dns_payload)
        failures = " ".join(dns_facts.get("dns_failures") or [])
        wrong_dns_refused = (
            dns_facts.get("config_parsed") is True
            and dns_facts.get("dns_preflight_passed") is False
            and "8.8.8.8 returned" in failures
            and wrong_ip in failures
            and dns_facts.get("bootstrap_attempted") is False
        )
        dns_clean = all(_target_clean_against_baseline(target) for target in lab.targets)

        payload = lifecycle.payload_for(lab)
        boot = lab.run_driver("bootstrap", payload)
        targets = boot.get("targets") or []
        resolver_facts = boot.get("dns_resolvers") or {}
        configured = list(lifecycle.DOMAINS.values())
        two_resolvers = all(
            resolver_facts.get(address, {}).get("answered", 0) > 0
            and set(configured).issubset(set(resolver_facts.get(address, {}).get("names") or []))
            for address in ("1.1.1.1", "8.8.8.8")
        )
        bootstrap_ok = (
            boot.get("home_empty_at_start") is True
            and boot.get("environment_scrubbed") is True
            and boot.get("ssh_agent_absent") is True
            and boot.get("config_parsed") is True
            and boot.get("config_contains_only_allowed_addresses") is True
            and boot.get("dns_preflight_passed") is True
            and boot.get("bootstrap_attempted") is True
            and boot.get("bootstrap_outcome") == "ok"
            and len(targets) == len(lab.targets)
            and boot.get("password_echoed") is False
            and boot.get("password_prompted") is True
        )

        installed = {}
        for target, record in zip(lab.targets, targets):
            marker = record.get("marker", "")
            timer = record.get("timer", "")
            facts = target.facts(marker=marker, timer=timer)
            installed[target.label] = {"marker": marker, "timer": timer, "facts": facts}
        installed_ok = all(
            record["facts"]["marker_lines"] == "1"
            and record["facts"]["marker_restricted"] is True
            and record["facts"]["timer_active"] is True
            and len(record["facts"]["timer_files"]) == 3
            and record["facts"]["revoke_script_mode"] == "700"
            and "OnActiveSec=2h" in record["facts"]["timer_unit"]
            and "Persistent=true" in record["facts"]["timer_unit"]
            and "Unit=" in record["facts"]["timer_unit"]
            and record["facts"]["authorized_mode"] == "600"
            and target.baseline["authorized_keys"].strip() in record["facts"]["authorized_keys"]
            and record["facts"]["ssh_log_from_controller"] != target.baseline["ssh_log_from_controller"]
            for target, record in ((t, installed[t.label]) for t in lab.targets)
        )

        revoke = lab.run_driver("revoke", {"run_id": lab.run_id})
        after_full = {}
        for target in lab.targets:
            record = installed[target.label]
            after_full[target.label] = target.facts(
                marker=record["marker"], timer=record["timer"],
            )
        revocation_ok = (
            revoke.get("revocation_passed") is True
            and revoke.get("report_status") == "PASS"
            and revoke.get("report_mode") == "0o600"
            and revoke.get("report_directory_mode") == "0o700"
            and revoke.get("report_records_cleanup") is True
            and revoke.get("report_contains_private_key") is False
            and revoke.get("cleanup_message")
            == "temporary SSH access removed on every target; expiry timers disabled"
            and all(
                facts["marker_lines"] == "0"
                and facts["timer_files"] == []
                and facts["timer_active"] is False
                and facts["authorized_mode"] == "600"
                and facts["authorized_keys"] == target.baseline["authorized_keys"]
                and facts["authorized_digest"] == target.baseline["authorized_digest"]
                for target in lab.targets
                for facts in [after_full[target.label]]
            )
        )
        report_clean = all(
            target.password not in (revoke.get("report_text") or "")
            for target in lab.targets
        )

        evidence = {
            "static_ci_audit_passed": static["static_ci_audit_passed"],
            "no_github_environment_in_chain": static["no_github_environment_in_chain"],
            "aio_matrix_covers_four_distributions": static["aio_matrix_covers_four_distributions"],
            "aio_cell_calls_isolated_action": static["aio_cell_calls_isolated_action"],
            "aio_required_status_named": static["aio_required_status_named"],
            "catalog_local_01_in_aio": static["catalog_local_01_in_aio"],
            "targets_distinct_allowed_global_addresses": distinct_global,
            "controller_has_no_external_route": (
                lab.network_isolation.get("no_default_route") is True
                and lab.network_isolation.get("controller_ip_present") is True
                and lab.network_isolation.get("control_address_absent") is True
            ),
            "controller_home_empty_at_start": boot.get("home_empty_at_start") is True,
            "controller_environment_scrubbed": (
                boot.get("environment_scrubbed") is True
                and boot.get("ssh_agent_absent") is True
            ),
            "config_contains_only_allowed_addresses": boot.get("config_contains_only_allowed_addresses") is True,
            "two_local_resolvers_answered_both_domains": two_resolvers,
            "dns_preflight_passed": boot.get("dns_preflight_passed") is True,
            "private_ip_refused_before_ssh": private_refused,
            "private_ip_left_no_remote_change": private_clean,
            "wrong_resolver_refused_before_ssh": wrong_dns_refused,
            "wrong_resolver_left_no_remote_change": dns_clean,
            "positive_bootstrap_installed_key_and_timer": bootstrap_ok and installed_ok,
            "positive_bootstrap_used_real_sshd": all(
                installed[target.label]["facts"]["ssh_log_from_controller"]
                != target.baseline["ssh_log_from_controller"]
                for target in lab.targets
            ),
            "password_not_echoed_or_written": (
                boot.get("password_echoed") is False and report_clean
            ),
            "revocation_removed_keys_and_timers": revocation_ok,
            "revocation_restored_provider_authorized_keys": all(
                after_full[target.label]["authorized_keys"] == target.baseline["authorized_keys"]
                and after_full[target.label]["authorized_mode"] == target.baseline["authorized_mode"]
                for target in lab.targets
            ),
        }
        failed = [key for key, value in evidence.items() if not value]
        if failed:
            raise AssertionError(f"{LOCAL_CASE_ID}: real controller failed: {', '.join(failed)}")
        return evidence
