#!/usr/bin/env python3
"""Temporary access is revoked on real sshd/systemd targets, or the run is not PASS.

``REV-01`` and ``REV-02`` drive the product's own ``_revoke_all`` and
``_cleanup_access`` over a disposable controller container against real targets:
the entry it removes is a line the controller installed in a real
``authorized_keys``, the timer it disables is a real systemd timer, and when one
target becomes unreachable its key and timer are read back from the target's
own filesystem rather than from the controller's report.
"""
from __future__ import annotations

from typing import Any, Dict

from tools.podman_e2e import controller_lifecycle as lifecycle

REV_01 = "REV-01"
REV_02 = "REV-02"


def _facts(target: lifecycle.Target, record: Dict[str, Any]) -> Dict[str, Any]:
    return target.facts(marker=record.get("marker", ""), timer=record.get("timer", ""))


def case_revocation_succeeds(product: Any, context: Any = None) -> Dict[str, Any]:
    """``REV-01``: both real targets lose the temporary key and stop the timer."""
    with lifecycle.controller_lab(product, REV_01, "rev01") as lab:
        payload = lifecycle.payload_for(lab)
        boot = lab.run_driver("bootstrap", payload)
        records = boot.get("targets") or []
        before = {
            target.label: _facts(target, record)
            for target, record in zip(lab.targets, records)
        }
        revoke = lab.run_driver("revoke", {"run_id": lab.run_id})
        after = {
            target.label: _facts(target, record)
            for target, record in zip(lab.targets, records)
        }
        results = revoke.get("revocation_results") or {}
        evidence = {
            "revocation_passed": revoke.get("revocation_passed") is True,
            "cleanup_message": revoke.get("cleanup_message") == (
                "temporary SSH access removed on every target; expiry timers disabled"
            ),
            "panel_key_absent": after["panel"]["marker_lines"] == "0",
            "panel_timer_inactive": (
                after["panel"]["timer_active"] is False
                and after["panel"]["timer_files"] == []
            ),
            "node_key_absent": after["node"]["marker_lines"] == "0",
            "node_timer_inactive": (
                after["node"]["timer_active"] is False
                and after["node"]["timer_files"] == []
            ),
            "provider_keys_preserved": all(
                after[target.label]["authorized_keys"] == target.baseline["authorized_keys"]
                and after[target.label]["authorized_digest"] == target.baseline["authorized_digest"]
                for target in lab.targets
            ),
            "revoke_script_ran_on_every_target": all(
                entry.get("revocation_script_present") is True
                and entry.get("status") == "PASS"
                for entry in results.values()
            ) and len(results) == len(lab.targets),
            "bootstrap_installed_before_revocation": all(
                before[label]["marker_lines"] == "1"
                and before[label]["timer_active"] is True
                for label in ("panel", "node")
            ),
            "report_mode": revoke.get("report_mode") == "0o600",
            "report_directory_mode": revoke.get("report_directory_mode") == "0o700",
            "report_records_cleanup": revoke.get("report_records_cleanup") is True,
            "report_carries_no_private_key": revoke.get("report_contains_private_key") is False,
            "password_not_echoed_or_reported": (
                boot.get("password_echoed") is False
                and all(
                    target.password not in (revoke.get("report_text") or "")
                    for target in lab.targets
                )
            ),
        }
        failed = [key for key, ok in evidence.items() if not ok]
        if failed:
            raise AssertionError(f"{REV_01}: revocation failed: {', '.join(failed)}")
        return evidence


def case_revocation_cannot_be_verified(product: Any, context: Any = None) -> Dict[str, Any]:
    """``REV-02``: one unreachable real target makes the cleanup INCOMPLETE."""
    with lifecycle.controller_lab(product, REV_02, "rev02") as lab:
        payload = lifecycle.payload_for(lab)
        boot = lab.run_driver("bootstrap", payload)
        records = boot.get("targets") or []
        node = lab.target("node")
        node_record = next(
            (record for record in records if record.get("host") == node.global_ip), {},
        )
        node.gate.podman.exec_bash(node.gate.name, "systemctl stop ssh.service", timeout=60)
        try:
            revoke = lab.run_driver("revoke", {"run_id": lab.run_id})
            results = revoke.get("revocation_results") or {}
            panel_label = "root@" + lab.targets[0].global_ip
            node_label = "root@" + node.global_ip
            residue = lifecycle._podman_target_facts(
                node, node_record.get("marker", ""), node_record.get("timer", ""),
            )
            panel_after = _facts(
                lab.targets[0],
                next((record for record in records if record.get("host") == lab.targets[0].global_ip), {}),
            )
            evidence = {
                "overall_incomplete_when_one_host_unreachable": (
                    revoke.get("revocation_passed") is False
                    and revoke.get("report_status") == "INCOMPLETE"
                ),
                "clean_host_reported_pass": (results.get(panel_label) or {}).get("status") == "PASS",
                "stuck_host_recorded_incomplete": (results.get(node_label) or {}).get("status") == "INCOMPLETE",
                "cleanup_message_names_stuck_host": (
                    node.global_ip in (revoke.get("cleanup_message") or "")
                    and "cleanup could not be verified" in (revoke.get("cleanup_message") or "")
                ),
                "clean_host_key_and_timer_removed": (
                    panel_after["marker_lines"] == "0" and panel_after["timer_files"] == []
                ),
                "stuck_host_residue_recorded": residue["marker_lines"] == "1",
                "expiry_fallback_remains": (
                    residue["timer_file"] is True
                    and residue["script_file"] is True
                    and residue["timer_active"] is True
                ),
                "report_mode": revoke.get("report_mode") == "0o600",
                "report_directory_mode": revoke.get("report_directory_mode") == "0o700",
                "report_records_cleanup": revoke.get("report_records_cleanup") is True,
                "report_carries_no_private_key": revoke.get("report_contains_private_key") is False,
                "password_not_echoed_or_reported": (
                    boot.get("password_echoed") is False
                    and all(
                        target.password not in (revoke.get("report_text") or "")
                        for target in lab.targets
                    )
                ),
            }
        finally:
            node.gate.podman.exec_bash(
                node.gate.name,
                "systemctl start ssh.service; sleep 1; "
                "for script in /usr/local/sbin/gowave-e2e-key-expiry-*.sh; do "
                "[ -x \"$script\" ] && /bin/sh \"$script\" || true; done; "
                "systemctl daemon-reload || true",
                check=False, timeout=120,
            )
        failed = [key for key, ok in evidence.items() if not ok]
        if failed:
            raise AssertionError(f"{REV_02}: revocation failure handling failed: {', '.join(failed)}")
        return evidence
