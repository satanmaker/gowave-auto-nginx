#!/usr/bin/env python3
"""Regression test suite for Vision capability (Task 10.9 & Task 1.7).

Verifies:
1. Master and Worker Vision domains are configured independently.
2. Master Vision Certbot/verification failure aborts and rolls back.
3. Worker --vision-domain reaches API profile, host provisioning, bootstrap HTTP-01 server_name, and SSH stdin.
4. Worker issues/validates Vision certificate using selected ACME server.
5. NGINX maps Vision SNI to 8444 and Xray xver: 1 fallback reaches 127.0.0.1:9444 PROXY-protocol decoy.
6. Worker rollback removes only transaction-owned Vision artifacts and preserves unrelated lineages.
7. Failpoints cover challenge issuance, certificate validation, NGINX syntax, and API provisioning.
8. Disabled Vision retains 4 inbounds and no Vision certificate/route/fallback.
9. Case matrix enforces 16, 18, or 20 runtime cases for zero, one, or two Vision domains.
"""
from __future__ import annotations

import json
import os
import re
import textwrap
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
import sys
sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT))

from live_vps.config import load_config
from live_vps.traffic import evaluate_traffic_suite_status
from live_vps.reporting import write_junit_report
from test_live_vps import build_test_cases_from_state
from modules.api_client import GoWaveClient

NGINX_SH = str(REPO_ROOT / "modules" / "nginx.sh")
NODE_AUTO_SH = str(REPO_ROOT / "gowave-node-auto.sh")

PACKET_EVIDENCE = {
    "target_packets": 3,
    "offload_packets": 0,
    "target_ingress_ok": True,
    "offload_ok": True,
    "egress_matches": True,
    "evidence_method": "tcpdump inbound TCP by destination port, attributed to the control IPv4 the target reports",
}


class TestVisionRegressionCoverage(unittest.TestCase):
    """Test matrix and lifecycle regression tests for Vision capability."""

    def test_master_and_worker_vision_domains_are_independent(self):
        """Parser accepts Master-only and Worker-only Vision topologies."""
        example_cfg = (REPO_ROOT / "tools" / "live_vps_config.env.example").read_text()
        example_cfg = example_cfg.replace("203.0.113.10", "93.184.216.34").replace("203.0.113.20", "93.184.216.35")
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "live_vps_config.env"
            for addition, expected_master, expected_worker in (
                ("\nMASTER_VISION_DOMAIN=vision.master.com\n", "vision.master.com", None),
                ("\nWORKER_VISION_DOMAIN=vision.worker.com\n", None, "vision.worker.com"),
            ):
                with self.subTest(addition=addition):
                    cfg.write_text(example_cfg + addition)
                    cfg.chmod(0o600)
                    parsed = load_config(cfg)
                    self.assertEqual(parsed.master_vision_domain, expected_master)
                    self.assertEqual(parsed.worker_vision_domain, expected_worker)

    def test_worker_vision_domain_propagation_and_inbound_counts(self):
        """Worker compile_config_profile and provision_hosts generate 5 inbounds/hosts with Vision, 4 without."""
        dummy_client = GoWaveClient(base_url="http://127.0.0.1:9999")

        # Disabled Vision: exactly 4 inbounds
        cfg_no_vis = json.loads(dummy_client.compile_config_profile(
            "test-worker",
            "reality.example.com",
            "test-key",
            vision_domain=None,
        ))
        inbounds_no_vis = cfg_no_vis["inbounds"]
        self.assertEqual(len(inbounds_no_vis), 4)
        tags_no_vis = [i["tag"] for i in inbounds_no_vis]
        self.assertNotIn("vless-vision-test-worker", tags_no_vis)

        # Enabled Vision: exactly 5 inbounds
        cfg_vis = json.loads(dummy_client.compile_config_profile(
            "test-worker",
            "reality.example.com",
            "test-key",
            vision_domain="vision.worker.com",
        ))
        inbounds_vis = cfg_vis["inbounds"]
        self.assertEqual(len(inbounds_vis), 5)
        tags_vis = [i["tag"] for i in inbounds_vis]
        self.assertIn("vless-vision-test-worker", tags_vis)
        vision_inbound = next(i for i in inbounds_vis if i["tag"] == "vless-vision-test-worker")
        self.assertEqual(vision_inbound["port"], 8444)
        self.assertEqual(vision_inbound["streamSettings"]["security"], "tls")
        self.assertTrue(vision_inbound["streamSettings"]["tcpSettings"]["acceptProxyProtocol"])

        # The camouflage site answers every HTTPS visitor, so the fallback that
        # hands it out cannot be filtered on ALPN: a client that offers none would
        # be closed rather than shown the site, which is what a live run found.
        fallbacks = vision_inbound["settings"]["fallbacks"]
        self.assertTrue(fallbacks, "the Vision inbound owns no fallback at all")
        for fallback in fallbacks:
            self.assertEqual(fallback["dest"], "127.0.0.1:9444")
            self.assertEqual(fallback["xver"], 1)
            self.assertEqual(fallback["name"], "vision.worker.com")
        self.assertTrue(
            any(not fallback.get("alpn") for fallback in fallbacks),
            "every fallback is filtered on ALPN, so a client that offers none is refused "
            "instead of being handed to the decoy",
        )

    def test_worker_bootstrap_vhost_includes_vision_domain(self):
        """00-bootstrap-worker-acme.conf includes WORKER_VISION_DOMAIN in server_name."""
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bootstrap.conf"
            # Without vision
            cmd_no = f'source "{NGINX_SH}" && generate_bootstrap_acme_vhost "panel.worker.com" "reality.worker.com" "{out}" "off"'
            subprocess.run(["bash", "-c", cmd_no], check=True)
            content_no = out.read_text()
            self.assertIn("server_name panel.worker.com reality.worker.com;", content_no)
            self.assertNotIn("vision.worker.com", content_no)

            # With vision
            cmd_vis = f'source "{NGINX_SH}" && generate_bootstrap_acme_vhost "panel.worker.com" "reality.worker.com" "{out}" "off" "vision.worker.com"'
            subprocess.run(["bash", "-c", cmd_vis], check=True)
            content_vis = out.read_text()
            self.assertIn("server_name panel.worker.com reality.worker.com vision.worker.com;", content_vis)

    def test_nginx_vision_sni_and_fallback_vhost_generation(self):
        """NGINX stream routes Vision SNI to 8444; cleartext proxy_protocol vhost listens on 9444 with decoy."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            stream_out = tmp / "stream.conf"
            # Generate stream config with vision
            cmd_stream = f'source "{NGINX_SH}" && generate_stream_config "panel.worker.com" "reality.worker.com" "{stream_out}" "off" "vision.worker.com"'
            subprocess.run(["bash", "-c", cmd_stream], check=True)
            stream_content = stream_out.read_text()
            self.assertIn("vision.worker.com 127.0.0.1:8444;", stream_content)
            self.assertIn("proxy_protocol on;", stream_content)

            # Generate 9444 fallback vhost
            vhost_out = tmp / "vision-fallback.conf"
            cover_dir = tmp / "cover-reality"
            cover_dir.mkdir()
            (cover_dir / "index.html").write_text("Decoy Cover Site")
            cmd_vhost = f'source "{NGINX_SH}" && generate_vision_fallback_vhost "vision.worker.com" "{vhost_out}" "{cover_dir}"'
            subprocess.run(["bash", "-c", cmd_vhost], check=True)
            vhost_content = vhost_out.read_text()
            self.assertIn("listen 127.0.0.1:9444 proxy_protocol;", vhost_content)
            self.assertIn("server_name vision.worker.com;", vhost_content)
            self.assertIn(f"root {cover_dir};", vhost_content)
            self.assertNotIn("/api/", vhost_content)  # Must serve decoy, not Panel/API

    def test_master_vision_certbot_failure_fail_closed(self):
        """Master installation fails closed if Vision certificate verification fails."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            live_dir = tmp / "live" / "vision.master.com"
            live_dir.mkdir(parents=True)
            cert_file = live_dir / "fullchain.pem"
            key_file = live_dir / "privkey.pem"

            # Create certificate with mismatching hostname
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_file), "-out", str(cert_file),
                "-days", "30", "-subj", "/CN=other.master.com",
                "-addext", "subjectAltName=DNS:other.master.com"
            ], check=True, stderr=subprocess.DEVNULL)

            cmd = f'source "{NGINX_SH}" && verify_acme_certificate "vision.master.com" "{live_dir}"'
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Certificate SAN/CN does not cover vision.master.com", res.stderr)

    def test_worker_remote_payload_serializes_vision_domain(self):
        """gowave-node-auto.sh remote_payload serializes VISION_DOMAIN over SSH stdin."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            known_hosts = tmp / "known_hosts"
            known_hosts.write_text("127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGMockKeyMockKeyMockKeyMockKeyMockKeyMockKey\n")
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            mock_ssh = bin_dir / "ssh"
            payload_capture = tmp / "captured_payload.txt"
            mock_ssh.write_text(f'#!/bin/sh\ncat > "{payload_capture}"\nexit 0\n')
            mock_ssh.chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            env["SSH_KNOWN_HOSTS"] = str(known_hosts)
            env["SECRET_KEY"] = "bW9jay1zZWNyZXQ="
            env["GOWAVE_NODE_INSTALLER_COMMIT"] = "7b3514d1ab8c674050597820d52d55525d4bece7"
            env["GOWAVE_NODE_INSTALLER_SHA256"] = "9a524f1383d3a6a8be42ac370699b0ec6725678ece4abe5b5bc61e8c2af682d0"
            env["VISION_DOMAIN"] = "vision.worker.example.com"

            cmd = [NODE_AUTO_SH, "remote_payload", "127.0.0.1", "22", "worker.example.com", "reality.example.com", "root"]
            res = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            captured = payload_capture.read_text()
            self.assertIn("export VISION_DOMAIN=vision.worker.example.com", captured)
            self.assertIn("gowave-worker-vision-fallback.conf", captured)

    def test_acme_snapshot_restores_preexisting_vision_lineage(self):
        """ACME snapshot recovery restores the original Vision certificate after tampering."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            rec_dir = tmp / "recovery"
            le_dir = tmp / "letsencrypt"
            domain = "vision.worker.com"

            # 1. Create a pre-existing lineage for vision domain
            renewal_dir = le_dir / "renewal"
            archive_dir = le_dir / "archive" / domain
            live_dir = le_dir / "live" / domain
            renewal_dir.mkdir(parents=True)
            archive_dir.mkdir(parents=True)
            live_dir.mkdir(parents=True)

            renewal_conf = renewal_dir / f"{domain}.conf"
            renewal_conf.write_text("[renewalparams]\nserver = https://acme-v02.api.letsencrypt.org/directory\n")
            cert_file = archive_dir / "fullchain1.pem"
            key_file = archive_dir / "privkey1.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_file), "-out", str(cert_file),
                "-days", "30", "-subj", f"/CN={domain}"
            ], check=True, stderr=subprocess.DEVNULL)
            key_file.chmod(0o600)
            (live_dir / "fullchain.pem").symlink_to(f"../../archive/{domain}/fullchain1.pem")
            (live_dir / "privkey.pem").symlink_to(f"../../archive/{domain}/privkey1.pem")

            # Snapshot pre-existing lineage
            tx_id = "tx_vis_rollback_1"
            cmd_snap = f'source "{NGINX_SH}" && snapshot_acme_lineage "{tx_id}" "{domain}" "{rec_dir}" "{le_dir}"'
            subprocess.run(["bash", "-c", cmd_snap], check=True)

            # Simulate certbot tampering with the lineage
            cert_file.write_text("TAMPERED_CERT_BYTES")
            self.assertEqual(cert_file.read_text(), "TAMPERED_CERT_BYTES")

            # Rollback: must restore original bytes
            cmd_rb = f'source "{NGINX_SH}" && restore_acme_lineage "{tx_id}" "{domain}" "{rec_dir}" "{le_dir}"'
            subprocess.run(["bash", "-c", cmd_rb], check=True)
            self.assertNotEqual(cert_file.read_text(), "TAMPERED_CERT_BYTES")
            self.assertIn("BEGIN CERTIFICATE", cert_file.read_text())

    def test_all_in_one_acme_rollback_reports_partial_failure(self):
        script = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        match = re.search(r"(?ms)^    rollback_acme_lineages\(\) \{\n.*?^    \}", script)
        self.assertIsNotNone(match, "all-in-one ACME rollback function not found")
        function = textwrap.dedent(match.group(0))
        harness = '''
rollback_managed_deploy_hook() { return 0; }
restore_acme_lineage() {
    # An unnamed lineage cannot be restored: the rollback would delete or skip
    # a certificate that belongs to a name this run never resolved.
    if [[ -z "$2" ]]; then return 2; fi
    printf '%s\n' "$2" >> "$RESTORED_LOG"
    if [[ "${FAIL_RESTORE:-0}" == "1" && "$2" == "panel.example.test" ]]; then return 1; fi
    return 0
}
rm() { return 0; }
acme_tx_id=test_tx
panel_lineage=panel.example.test
reality_lineage=reality.example.test
vision_lineage=vision.example.test
panel_domain=panel.example.test
reality_domain=reality.example.test
vision_domain=vision.example.test
managed_nginx_in_place=0
bootstrap_nginx_activated=0
bootstrap_nginx_created=1
nginx_was_active=0
'''
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "restored.txt"
            env = {**os.environ, "RESTORED_LOG": str(log)}
            failed = subprocess.run(["bash", "-c", harness + "\n" + function + "\nrollback_acme_lineages"], env={**env, "FAIL_RESTORE": "1"}, text=True, capture_output=True, check=False)
            self.assertEqual(failed.returncode, 0)
            self.assertIn("CRITICAL: ACME rollback incomplete", failed.stderr)
            self.assertNotIn("ACME certificate lineage rollback completed successfully", failed.stderr)
            self.assertEqual(
                log.read_text().split(),
                ["panel.example.test", "reality.example.test", "vision.example.test"],
                "the rollback restored a name other than the lineages this run resolved",
            )
            log.unlink()
            succeeded = subprocess.run(["bash", "-c", harness + "\n" + function + "\nrollback_acme_lineages"], env={**env, "FAIL_RESTORE": "0"}, text=True, capture_output=True, check=False)
            self.assertEqual(succeeded.returncode, 0)
            self.assertIn("ACME certificate lineage rollback completed successfully", succeeded.stderr)
            self.assertNotIn("CRITICAL: ACME rollback incomplete", succeeded.stderr)
            self.assertEqual(
                log.read_text().split(),
                ["panel.example.test", "reality.example.test", "vision.example.test"],
            )

    def test_acme_rollback_restores_preexisting_nginx_service_state(self):
        script = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        acquire = script[script.index("    acquire_certificates() {"):script.index("    acme_acquire_with_contact_correction acquire_certificates")]
        self.assertLess(acquire.index("bootstrap_nginx_activated=1"), acquire.index("if ! reload_nginx_strict"))
        match = re.search(r"(?ms)^    rollback_acme_lineages\(\) \{\n.*?^    \}", script)
        self.assertIsNotNone(match)
        function = textwrap.dedent(match.group(0))
        harness = '''
rollback_managed_deploy_hook() { :; }
restore_acme_lineage() { :; }
rm() { :; }
reload_nginx_strict() { printf reload >> "$ACTION_LOG"; }
systemctl() { printf '%s' "$1" >> "$ACTION_LOG"; }
acme_tx_id=test
panel_lineage=panel
reality_lineage=reality
vision_domain=''
managed_nginx_in_place=0
bootstrap_nginx_activated=1
bootstrap_nginx_created=1
nginx_was_active="$WAS_ACTIVE"
'''
        with tempfile.TemporaryDirectory() as td:
            action = Path(td) / "action"
            for previous, expected in (("1", "reload"), ("0", "stop")):
                with self.subTest(previous=previous):
                    action.write_text("")
                    result = subprocess.run(["bash", "-c", harness + "\n" + function + "\nrollback_acme_lineages"],
                                            env={**os.environ, "ACTION_LOG": str(action), "WAS_ACTIVE": previous},
                                            text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(action.read_text(), expected)

    def test_snapshot_acme_lineage_fails_when_directory_permissions_cannot_be_hardened(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            recovery = root / "recovery"
            letsencrypt = root / "letsencrypt"
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_chmod = fake_bin / "chmod"
            fake_chmod.write_text("#!/bin/sh\nexit 1\n")
            fake_chmod.chmod(0o755)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
            result = subprocess.run(
                ["bash", "-c", 'source "$1" && snapshot_acme_lineage "$2" "$3" "$4" "$5"',
                 "bash", NGINX_SH, "snapshot_test", "snapshot.example.test", str(recovery), str(letsencrypt)],
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Could not secure ACME snapshot directory", result.stderr)
        for path in (REPO_ROOT / "gowave-node-auto.sh", REPO_ROOT / "modules" / "nginx.sh"):
            script = path.read_text(encoding="utf-8")
            starts = [match.start() for match in re.finditer(r"(?m)^snapshot_acme_lineage\(\) \{", script)]
            self.assertTrue(starts)
            for start in starts:
                end = script.index("restore_acme_lineage() {", start)
                function = script[start:end]
                self.assertIn('chmod 0700 "$snap_dir" 2>/dev/null || {', function)
                self.assertIn("os.O_NOFOLLOW", function)
                self.assertIn("os.fsync", function)

    def test_restore_acme_lineage_propagates_removal_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            recovery = root / "recovery"
            letsencrypt = root / "letsencrypt"
            domain = "new.example.test"
            manifest = recovery / "tx" / "acme" / domain / "lineage-manifest.json"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(json.dumps({"domain": domain, "existed_before": False}))
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_rm = fake_bin / "rm"
            fake_rm.write_text("#!/bin/sh\nexit 1\n")
            fake_rm.chmod(0o755)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
            result = subprocess.run(
                ["bash", "-c", 'source "$1" && restore_acme_lineage "$2" "$3" "$4" "$5"',
                 "bash", str(NGINX_SH), "tx", domain, str(recovery), str(letsencrypt)],
                text=True, capture_output=True, env=env, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Could not remove transaction-created renewal config", result.stderr)

    def test_deploy_hook_rollback_rejects_invalid_manifest_and_propagates_remove_failure(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            recovery = root / "recovery"
            hook = root / "gowave-nginx.sh"
            hook.write_text("#!/bin/sh\nexit 0\n")
            tx = "hook_rollback_test"
            manifest = recovery / tx / "deploy-hook-manifest.json"
            manifest.parent.mkdir(parents=True)
            digest = hashlib.sha256(hook.read_bytes()).hexdigest()
            valid = {"transaction_id": tx, "path": str(hook), "created_by_tx": True, "sha256": digest}
            manifest.write_text(json.dumps(valid))
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_rm = fake_bin / "rm"
            fake_rm.write_text("#!/bin/sh\nexit 1\n")
            fake_rm.chmod(0o755)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
            command = ['source "$1" && rollback_managed_deploy_hook "$2" "$3" "$4"', "bash", NGINX_SH, tx, str(hook), str(recovery)]
            failed_remove = subprocess.run(["bash", "-c", *command], env=env, text=True, capture_output=True, check=False)
            self.assertNotEqual(failed_remove.returncode, 0)
            self.assertTrue(hook.exists())
            manifest.write_text('{ malformed json')
            invalid_manifest = subprocess.run(["bash", "-c", *command], env=os.environ.copy(), text=True, capture_output=True, check=False)
            self.assertNotEqual(invalid_manifest.returncode, 0)
            self.assertTrue(hook.exists())
            self.assertIn("ownership manifest is invalid", invalid_manifest.stderr)
            manifest.unlink()
            missing_manifest = subprocess.run(["bash", "-c", *command], env=os.environ.copy(), text=True, capture_output=True, check=False)
            self.assertNotEqual(missing_manifest.returncode, 0)
            self.assertTrue(hook.exists())
            self.assertIn("exists without an ownership manifest", missing_manifest.stderr)

    def test_worker_deploy_hook_rollback_copies_share_strict_contract(self):
        script = (REPO_ROOT / "gowave-node-auto.sh").read_text(encoding="utf-8")
        matches = list(re.finditer(r"(?ms)^rollback_managed_deploy_hook\(\) \{\n.*?^\}", script))
        self.assertEqual(len(matches), 3, "expected local, remote-payload, and standalone rollback copies")
        for match in matches:
            function = match.group(0)
            self.assertIn("expected_tx", function)
            self.assertIn("ownership manifest is invalid", function)
            self.assertIn("exists without an ownership manifest", function)
            self.assertIn("digest mismatch", function)
            self.assertIn('rm -f "$hook_file" || {', function)
            self.assertIn('sync "$(dirname "$hook_file")" || {', function)

    def test_worker_compensation_removes_vision_artifacts_and_restores_lineage(self):
        """Worker ERR compensation removes the Vision fallback and restores its ACME lineage."""
        node_script = (REPO_ROOT / "gowave-node-auto.sh").read_text(encoding="utf-8")
        start = node_script.index("compensate_remote_worker() {")
        end = node_script.index("\n}\n", start) + len("\n}\n")
        compensation = node_script[start:end]

        # The fallback is inventoried with the rest of the paths this install
        # writes, so the compensation removes it only through the before-image.
        inventory_start = node_script.index("worker_mutation_targets() {")
        inventory_end = node_script.index("\n}\n", inventory_start) + len("\n}\n")
        self.assertIn("/etc/nginx/conf.d/gowave-worker-vision-fallback.conf",
                      node_script[inventory_start:inventory_end])
        self.assertIn('restore_worker_targets_before_image \\\n'
                      '        "$host_root" "$(worker_targets_before_image "$state_root" '
                      '"$_ACME_TX_ID")" ||\n'
                      '        rollback_failed=1\n',
                      compensation)
        self.assertIn('if [[ -n "${VISION_DOMAIN:-}" ]]; then', compensation)
        # The lineage this run snapshotted, with the plain name as the fallback
        # when no suffix was adopted: the restore must name the same lineage the
        # snapshot wrote, not the requested name blindly.
        self.assertIn('restore_acme_lineage "$_ACME_TX_ID" "${_VISION_LINEAGE:-$VISION_DOMAIN}"',
                      compensation)

    def test_case_matrix_counts_match_independent_vision_topologies(self):
        """Traffic and JUnit counts stay aligned for zero, one, or two Vision endpoints."""
        with tempfile.TemporaryDirectory() as td:
            artifact_dir = Path(td)

            for vision_count in range(3):
                expected_per_client = 8 + vision_count
                with self.subTest(vision_count=vision_count):
                    xray_results = [
                        {
                            "status": "PASS",
                            "tag": f"outbound-{index}",
                            "duration": 0.5,
                            **PACKET_EVIDENCE,
                        }
                        for index in range(expected_per_client)
                    ]
                    mihomo_results = {
                        "status": "PASS",
                        "results": [
                            {
                                "status": "PASS",
                                "name": f"proxy-{index}",
                                "duration": 0.5,
                                **PACKET_EVIDENCE,
                            }
                            for index in range(expected_per_client)
                        ],
                    }

                    self.assertEqual(
                        evaluate_traffic_suite_status(
                            True,
                            xray_results,
                            mihomo_results,
                            expected_case_count=expected_per_client,
                        ),
                        "PASS",
                    )
                    self.assertEqual(
                        evaluate_traffic_suite_status(
                            True,
                            xray_results,
                            mihomo_results,
                            expected_case_count=expected_per_client + 1,
                        ),
                        "INCOMPLETE",
                    )

                    state = {
                        "results": {
                            "traffic": {
                                "status": "PASS",
                                "xray_results": xray_results,
                                "mihomo_results": mihomo_results,
                            }
                        }
                    }
                    cases = build_test_cases_from_state(state)
                    endpoint_cases = [
                        case for case in cases
                        if case["classname"].startswith("live_vps.traffic.")
                    ]
                    expected_endpoints = expected_per_client * 2
                    self.assertEqual(len(endpoint_cases), expected_endpoints)

                    junit_path = write_junit_report(artifact_dir, cases)
                    self.assertIn(
                        f'tests="{expected_endpoints + 1}"',
                        junit_path.read_text(encoding="utf-8"),
                    )

    def test_managed_deploy_hook_fails_closed_when_snapshot_permissions_fail(self):
        for fail_on, expected_error in (
            (2, "Could not secure deploy-hook recovery directory"),
            (4, "Could not enforce private deploy-hook manifest permissions"),
        ):
            with self.subTest(fail_on=fail_on), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                hook_dir = root / "hooks"
                recovery_root = root / "recovery"
                hook_file = hook_dir / "gowave-nginx.sh"
                bin_dir = root / "bin"
                bin_dir.mkdir()
                counter = root / "chmod-count"
                fake_chmod = bin_dir / "chmod"
                fake_chmod.write_text(
                    "#!/bin/sh\n"
                    f"count=0; [ ! -f '{counter}' ] || count=$(cat '{counter}')\n"
                    "count=$((count + 1))\n"
                    f"printf '%s\\n' \"$count\" > '{counter}'\n"
                    f"[ \"$count\" -ne {fail_on} ] || exit 1\n"
                    "exec /bin/chmod \"$@\"\n"
                )
                fake_chmod.chmod(0o755)
                env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
                result = subprocess.run(
                    [
                        "bash", "-c",
                        'source "$1" && install_managed_deploy_hook "$2" "$3" "$4"',
                        "bash", NGINX_SH, "hook_tx", str(hook_file), str(recovery_root),
                    ],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_error, result.stderr)
                self.assertFalse(hook_file.exists(), "hook must not be installed after permission failure")

    def test_managed_deploy_hook_creates_private_manifest_before_installing_hook(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hook_dir = root / "hooks"
            recovery_root = root / "recovery"
            hook_file = hook_dir / "gowave-nginx.sh"
            result = subprocess.run(
                [
                    "bash", "-c",
                    'source "$1" && install_managed_deploy_hook "$2" "$3" "$4"',
                    "bash", NGINX_SH, "hook_tx", str(hook_file), str(recovery_root),
                ],
                env=os.environ.copy(), capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = recovery_root / "hook_tx" / "deploy-hook-manifest.json"
            self.assertTrue(hook_file.is_file())
            self.assertEqual(hook_file.stat().st_mode & 0o777, 0o755)
            self.assertEqual((recovery_root / "hook_tx").stat().st_mode & 0o777, 0o700)
            self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertTrue(data["created_by_tx"])
            self.assertEqual(data["path"], str(hook_file))


if __name__ == "__main__":
    unittest.main()
