#!/usr/bin/env python3
"""Contract tests for server routing wizard/draft/menu/lifecycle boundaries (tasks 3.2, 5.6)."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
GOWAVE_AUTO = REPO_ROOT / "gowave-auto.sh"
WIZARD_SH = REPO_ROOT / "modules" / "wizard.sh"
DRAFT_SH = REPO_ROOT / "modules" / "draft.sh"
RECOVERY_SH = REPO_ROOT / "modules" / "recovery.sh"

sys.path.insert(0, str(REPO_ROOT))
from modules import api_client, deployment_state  # noqa: E402


def _direct_cleanup_request(self, method, endpoint, data=None, **kwargs):
    """Offline transport for the real cleanup heredoc; record requests, never passwords."""
    with Path(os.environ["PANEL_CALLS"]).open("a", encoding="utf-8") as log:
        print(json.dumps([method, endpoint, None if endpoint == "/api/auth/login" else data]), file=log)
    if (method, endpoint) == ("POST", "/api/auth/login") and data == {"username": "admin", "password": "fixture"}:
        return {"response": {"accessToken": "fixture-token"}}
    if (method, endpoint) == ("GET", "/api/internal-squads"):
        return {"response": {"internalSquads": [{"uuid": "target", "name": "Direct: eu-1"}]}}
    if (method, endpoint) == ("GET", "/api/users/by-username/default-user"):
        return {"response": {"uuid": "default-id", "activeInternalSquads": [{"uuid": "target"}, "unrelated"]}}
    if (method, endpoint) == ("PATCH", "/api/users/default-id"):
        return {}
    if (method, endpoint) == ("DELETE", "/api/internal-squads/target"):
        if os.environ["PANEL_SCENARIO"] == "delete-failure":
            raise api_client.GoWaveAPIError("fixture delete failure")
        return {}
    raise AssertionError(f"unexpected request: {method} {endpoint}")


class TestServerRoutingWizard(unittest.TestCase):
    def _run_bash(self, script, *, stdin="", env=None):
        merged = dict(os.environ)
        merged["GOWAVE_WIZARD_LANG"] = "en"
        if env:
            merged.update(env)
        return subprocess.run(
            ["bash", "-c", script],
            input=stdin,
            capture_output=True,
            text=True,
            env=merged,
            timeout=60,
        )

    def test_deployment_state_contract_preserves_old_digest_and_rejects_panel_only(self):
        self.assertIn("server_routing_preset", deployment_state.ANSWER_FIELDS)

        old_doc = {
            "schema_version": 2,
            "revision": 1,
            "installer_revision": "d-aaaaaaaaaaaa",
            "operation_id": "op-legacy-1",
            "kind": "install",
            "topology": "aio",
            "language": "en",
            "answers": {
                "primary_domain": "panel.example.com",
                "reality_domain": "cdn.example.com",
                "email": "admin@example.com",
                "routing_preset": "none",
            },
            "nodes": {},
            "reviewed_digest": None,
            "checkpoints": {},
        }
        old_digest = deployment_state.plan_digest(old_doc)
        old_doc["reviewed_digest"] = old_digest
        validated = deployment_state.validate(old_doc)
        self.assertNotIn("server_routing_preset", validated["answers"])
        self.assertEqual(deployment_state.plan_digest(validated), old_digest)

        with tempfile.TemporaryDirectory() as tmpdir:
            draft_path = Path(tmpdir) / "deployment" / "active.json"
            store = deployment_state.DeploymentStore(draft_path, owner_uid=os.getuid())
            saved = store.save({**old_doc, "revision": 0}, expected_revision=0)
            self.assertEqual(saved["reviewed_digest"], old_digest)
            loaded = store.load()
            self.assertEqual(loaded["reviewed_digest"], old_digest)

        bad_kind = dict(old_doc, kind="server_routing")
        with self.assertRaises(deployment_state.StateError):
            deployment_state.validate(bad_kind)

        bad_preset = json.loads(json.dumps(old_doc))
        bad_preset["reviewed_digest"] = None
        bad_preset["answers"]["server_routing_preset"] = "US"
        with self.assertRaises(deployment_state.StateError):
            deployment_state.validate(bad_preset)

        panel_only_bad = json.loads(json.dumps(old_doc))
        panel_only_bad["topology"] = "panel-only"
        panel_only_bad["reviewed_digest"] = None
        panel_only_bad["answers"]["server_routing_preset"] = "RU"
        with self.assertRaises(deployment_state.StateError) as ctx:
            deployment_state.validate(panel_only_bad)
        self.assertIn("panel-only", str(ctx.exception))

        panel_only_remote = json.loads(json.dumps(old_doc))
        panel_only_remote["topology"] = "panel-only"
        panel_only_remote["reviewed_digest"] = None
        panel_only_remote["nodes"] = {
            "node-1": {"primary_domain": "n1.example.com", "server_routing_preset": "RU"}
        }
        deployment_state.validate(panel_only_remote)

    def test_draft_roundtrip_panel_only_and_independent_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            draft_path = Path(tmpdir) / "deployment" / "active.json"
            # Even if preset is pre-seeded in shell env, panel-only clears it on plan/apply
            po = self._run_bash(
                f"source {shlex.quote(str(WIZARD_SH))}\n"
                "GOWAVE_PLAN_VARIANT=panel-only\n"
                "GOWAVE_PLAN_PANEL_NAME=panel.example.com\n"
                "GOWAVE_PLAN_REALITY_NAME=cdn.example.com\n"
                "GOWAVE_PLAN_EMAIL=admin@example.com\n"
                "GOWAVE_PLAN_ROUTING_PRESET=none\n"
                "GOWAVE_PLAN_SERVER_ROUTING_PRESET=RU\n"
                "GOWAVE_PLAN_NODE_NAMES=(n1.example.com)\n"
                "GOWAVE_PLAN_NODE_REALITY=(cdn1.example.com)\n"
                "GOWAVE_PLAN_NODE_VISION=(\"\")\n"
                "GOWAVE_PLAN_NODE_SERVER_ROUTING=(CN)\n"
                "GOWAVE_PLAN_NODE_COUNT=1\n"
                "draft_save_plan\n"
                "wizard_apply_plan\n"
                "printf 'LOCAL=%s\\n' \"${GOWAVE_SERVER_ROUTING_PRESET:-EMPTY}\"\n"
                "wizard_plan_summary\n",
                env={"GOWAVE_DRAFT_PATH": str(draft_path)},
            )
            self.assertEqual(po.returncode, 0, po.stderr)
            self.assertIn("LOCAL=EMPTY", po.stdout)
            saved_doc = json.loads(draft_path.read_text(encoding="utf-8"))
            self.assertNotIn("server_routing_preset", saved_doc["answers"])
            self.assertEqual(saved_doc["nodes"]["node-1"]["server_routing_preset"], "CN")
            self.assertIn("Client routing: Panel templates left unchanged", po.stdout)
            self.assertIn("Server routing (n1.example.com): preset CN", po.stdout)
            self.assertNotIn("Server routing (the local node name)", po.stdout)

            # All-in-One RU summary includes 10 RU suffixes, exit note, cascade scope, ads block, SNI warning
            aio_draft = Path(tmpdir) / "aio" / "active.json"
            aio = self._run_bash(
                f"source {shlex.quote(str(WIZARD_SH))}\n"
                "GOWAVE_PLAN_VARIANT=all-in-one\n"
                "GOWAVE_PLAN_PANEL_NAME=panel.example.com\n"
                "GOWAVE_PLAN_REALITY_NAME=cdn.example.com\n"
                "GOWAVE_PLAN_EMAIL=admin@example.com\n"
                "GOWAVE_PLAN_ROUTING_PRESET=none\n"
                "GOWAVE_PLAN_SERVER_ROUTING_PRESET=RU\n"
                "draft_save_plan\n"
                "wizard_reset_plan\n"
                "draft_restore_saved\n"
                "printf 'RESTORED=%s\\n' \"$GOWAVE_PLAN_SERVER_ROUTING_PRESET\"\n"
                "wizard_plan_summary\n",
                env={"GOWAVE_DRAFT_PATH": str(aio_draft)},
            )
            self.assertEqual(aio.returncode, 0, aio.stderr)
            self.assertIn("RESTORED=RU", aio.stdout)
            for expected in (
                ".ru, .su, .xn--p1ai",
                ".moscow",
                ".xn--80adxhks",
                ".tatar",
                ".yandex",
                ".vk",
                ".sber",
                ".ru.com",
                "geosite:category-ru",
                "geoip:ru",
                "normal outbound or selected trunk",
                "all cascades configured on this node",
                "geosite:category-ads-all -> BLOCK remains enabled separately",
                "TLS SNI or plaintext hostnames",
                "Client routing: Panel templates left unchanged",
            ):
                self.assertIn(expected, aio.stdout)

    def test_wizard_collection_guard_never_asks_local_panel_only_question(self):
        wizard_src = WIZARD_SH.read_text(encoding="utf-8")
        self.assertIn(
            'if [[ "$GOWAVE_PLAN_VARIANT" != "panel-only" && -z "${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}" && -t 0 ]]',
            wizard_src,
        )
        # Verify interactive reader accepts numbers and preset names and defaults to off
        reader = self._run_bash(
            f"source {shlex.quote(str(WIZARD_SH))}\n"
            "res=$(wizard_read_server_routing_preset 'eu-1' 'off')\n"
            "printf 'PRESET=%s\\n' \"$res\"\n",
            stdin="invalid\n2\n",
        )
        self.assertEqual(reader.returncode, 0, reader.stderr)
        self.assertIn("PRESET=RU", reader.stdout)
        self.assertIn("Enter 1 to 4, or off, RU, CN, IR.", reader.stderr)

    def test_menu_routing_uses_shared_dialog_without_draft_and_uses_ssh_bootstrap(self):
        auto_src = GOWAVE_AUTO.read_text(encoding="utf-8")
        menu_fn_start = auto_src.index("menu_routing_action() {")
        menu_fn_end = auto_src.index("\ncmd_domain_change()", menu_fn_start)
        menu_body = auto_src[menu_fn_start:menu_fn_end]
        for helper in (
            "wizard_read_server_routing_preset",
            "wizard_server_routing_summary",
            "wizard_read_yes_no",
            "_menu_routing_run_with_ssh_bootstrap",
        ):
            self.assertIn(helper, menu_body)
        self.assertNotIn("draft_save_plan", menu_body)
        self.assertNotIn("draft_load", menu_body)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            draft_path = root / "deployment" / "active.json"
            state_path = root / "state.json"
            calls_log = root / "calls.log"
            state_path.write_text(
                json.dumps({
                    "schemaVersion": 2,
                    "nodes": [
                        {
                            "name": "eu-remote",
                            "uuid": "uuid-remote-1",
                            "profileUuid": "prof-remote-1",
                            "address": "203.0.113.55",
                            "port": 3002,
                        }
                    ],
                }),
                encoding="utf-8",
            )
            proc = self._run_bash(
                f"source {shlex.quote(str(GOWAVE_AUTO))}\n"
                "trap - ERR\nset +e\n"
                "STATE_FILE=" + shlex.quote(str(state_path)) + "\n"
                "CALLS_LOG=" + shlex.quote(str(calls_log)) + "\n"
                "ssh_bootstrap_prepare_key() { GOWAVE_SSH_TEMP_ROOT=" + shlex.quote(str(root)) + "; GOWAVE_SSH_KEY=" + shlex.quote(str(root / 'k')) + "; GOWAVE_SSH_KNOWN_HOSTS=" + shlex.quote(str(root / 'kh')) + "; printf 'prep_key\\n' >> \"$CALLS_LOG\"; }\n"
                "ssh_bootstrap_scan() { printf '203.0.113.55 ssh-ed25519 AAAA\\n'; }\n"
                "ssh_bootstrap_fingerprint() { printf 'SHA256:testfp\\n'; }\n"
                "ssh_bootstrap_confirm_fingerprint() { printf 'confirm_fp\\n' >> \"$CALLS_LOG\"; return 0; }\n"
                "ssh_bootstrap_pin_host_key() { printf 'pin_kh\\n' >> \"$CALLS_LOG\"; }\n"
                "ssh_bootstrap_prepare_password() { printf '/dev/null'; }\n"
                "ssh_bootstrap_authorise() { printf 'authorise\\n' >> \"$CALLS_LOG\"; return 0; }\n"
                "ssh_bootstrap_start_agent() { printf 'start_agent\\n' >> \"$CALLS_LOG\"; return 0; }\n"
                "ssh_bootstrap_revoke() { printf 'revoke\\n' >> \"$CALLS_LOG\"; return 0; }\n"
                "ssh_bootstrap_stop_agent() { printf 'stop_agent\\n' >> \"$CALLS_LOG\"; }\n"
                "release_temp_dir() { printf 'release_temp\\n' >> \"$CALLS_LOG\"; }\n"
                "cmd_routing() { printf 'cmd_routing:%s\\n' \"$*\" >> \"$CALLS_LOG\"; return 0; }\n"
                "menu_routing_action\n",
                stdin="set\neu-remote\n2\n\ny\ny\n22\n",
                env={"GOWAVE_DRAFT_PATH": str(draft_path)},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(draft_path.exists(), "menu routing must never create a deployment draft")
            events = calls_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("authorise", events)
            self.assertIn("revoke", events)
            self.assertIn("stop_agent", events)
            cmd_lines = [line for line in events if line.startswith("cmd_routing:set ")]
            self.assertEqual(len(cmd_lines), 1)
            self.assertIn("set eu-remote --preset RU --yes --ssh-user root --ssh-port 22 --ssh-key", cmd_lines[0])

    def test_removed_node_direct_cleanup_and_compensation(self):
        # Execute the shell function and its actual Python payload, replacing only Panel I/O.
        bootstrap = (
            'import sys; from modules.api_client import GoWaveClient; '
            'from tests.test_server_routing_wizard import _direct_cleanup_request; '
            'GoWaveClient.request = _direct_cleanup_request; '
            'exec(compile(sys.stdin.read(), "<cleanup>", "exec"))'
        )
        script = (
            f'source {shlex.quote(str(GOWAVE_AUTO))}\n'
            f'python3() {{ command python3 -c {shlex.quote(bootstrap)} "${{@:2}}"; }}\n'
            'cleanup_removed_node_server_routing "$CLEANUP_STATE" "203.0.113.10"\n'
        )
        for scenario in ("success", "delete-failure", "no-credentials"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmpdir:
                root = Path(tmpdir)
                creds, calls, state = root / "creds", root / "calls", root / "state.json"
                calls.touch()
                if scenario != "no-credentials":
                    creds.touch(mode=0o600)
                    creds.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=fixture\n", encoding="utf-8")
                state.write_text(json.dumps({"nodes": [
                    {"uuid": "node-id", "name": "eu-1", "address": "203.0.113.10"},
                ]}), encoding="utf-8")
                proc = self._run_bash(script, env={
                    "PANEL_SCENARIO": scenario, "PANEL_CALLS": str(calls),
                    "GOWAVE_CREDENTIALS_FILE": str(creds), "CLEANUP_STATE": str(state),
                })
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(state.read_text(encoding="utf-8"))["nodes"], [])
                requests = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
                if scenario == "no-credentials":
                    self.assertEqual(requests, [])
                    self.assertEqual(proc.stderr, "")
                    continue
                expected = [
                    ["POST", "/api/auth/login", None],
                    ["PATCH", "/api/users/default-id", {"activeInternalSquads": ["unrelated"]}],
                    ["DELETE", "/api/internal-squads/target", None],
                ]
                if scenario == "delete-failure":
                    expected.append(["PATCH", "/api/users/default-id", {"activeInternalSquads": ["target", "unrelated"]}])
                    self.assertIn("Warning: could not remove Direct access group for node eu-1: fixture delete failure", proc.stderr)
                else:
                    self.assertEqual(proc.stderr, "")
                self.assertEqual([req for req in requests if req[0] != "GET"], expected)

    def test_remove_and_rollback_clean_only_removed_node_server_routing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            state_path = root / "state.json"
            journal_path = root / "journal.json"
            creds_path = root / "creds.txt"
            creds_path.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=secret\n", encoding="utf-8")

            state_path.write_text(
                json.dumps({
                    "schemaVersion": 2,
                    "localNodeUuid": "uuid-local",
                    "nodes": [
                        {"name": "local-node", "uuid": "uuid-local", "address": "127.0.0.1", "port": 3002},
                        {"name": "eu-1", "uuid": "uuid-rem-1", "address": "203.0.113.10", "port": 3002},
                        {"name": "eu-2", "uuid": "uuid-rem-2", "address": "203.0.113.20", "port": 3002},
                    ],
                    "serverRouting": {
                        "uuid-local": api_client.build_server_routing_state_entry({"preset": "off"}, "prof-local"),
                        "uuid-rem-1": api_client.build_server_routing_state_entry({"preset": "RU"}, "prof-rem-1"),
                        "uuid-rem-2": api_client.build_server_routing_state_entry({"preset": "CN"}, "prof-rem-2"),
                    },
                }),
                encoding="utf-8",
            )
            state_path.chmod(0o600)

            res = self._run_bash(
                f"source {shlex.quote(str(GOWAVE_AUTO))}\n"
                "trap - ERR\nset +e\n"
                f"STATE_FILE={shlex.quote(str(state_path))}\n"
                'cleanup_removed_node_server_routing "$STATE_FILE" "203.0.113.10"\n'
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            after_remove = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("uuid-rem-1", after_remove["serverRouting"])
            self.assertIn("uuid-local", after_remove["serverRouting"])
            self.assertEqual(after_remove["serverRouting"]["uuid-rem-2"]["preset"], "CN")

            journal_path.write_text(
                json.dumps({
                    "transaction_id": "node_add_eu2",
                    "op": "node_add",
                    "state": "NODE_ADD_VERIFYING",
                    "timestamp": "2026-12-15T00:00:00Z",
                    "node_name": "eu-2",
                    "entities": [{"type": "node", "action": "created", "uuid": "uuid-rem-2"}],
                }),
                encoding="utf-8",
            )
            ok = api_client.rollback_provisioning(
                str(journal_path),
                str(state_path),
                str(creds_path),
                base_url="http://127.0.0.1:9",  # triggers node cleanup regardless of API deletion mock; patch delete_node
            )
            # Without API server delete_node fails; verify targeted deletion with mocked GoWaveClient
            self.assertFalse(ok)
            with mock.patch.object(api_client.GoWaveClient, "login"), \
                 mock.patch.object(api_client.GoWaveClient, "delete_node", return_value=True):
                ok2 = api_client.rollback_provisioning(str(journal_path), str(state_path), str(creds_path))
            self.assertTrue(ok2)
            after_rb = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("uuid-rem-2", after_rb["serverRouting"])
            self.assertIn("uuid-local", after_rb["serverRouting"])

    def test_compiler_reads_real_inbound_tags_and_channel_update_preserves_profile(self):
        custom_cfg = {
            "inbounds": [
                {"tag": "GOWAVE_NODE_API_INBOUND", "protocol": "dokodemo-door"},
                {"tag": "edge-custom-xhttp", "protocol": "vless", "sniffing": {"enabled": True}},
                {"tag": "edge-custom-trojan", "protocol": "trojan", "sniffing": {"enabled": True}},
            ],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["GOWAVE_NODE_API_INBOUND"], "outboundTag": "GOWAVE_NODE_API"}]},
        }
        compiled = api_client.apply_server_routing_to_config(
            custom_cfg,
            {"preset": "RU", "directDomains": ["domain:example.com"]},
            include_ads_block=True,
        )
        direct_rules = [r for r in compiled["routing"]["rules"] if r.get("outboundTag") == "DIRECT"]
        self.assertTrue(direct_rules)
        for rule in direct_rules:
            self.assertEqual(rule.get("inboundTag"), ["edge-custom-xhttp", "edge-custom-trojan"])
        ads_rules = [r for r in compiled["routing"]["rules"] if r.get("domain") == [api_client.ADS_BLOCK_DOMAIN_RULE]]
        self.assertEqual(len(ads_rules), 1)
        self.assertEqual(ads_rules[0]["inboundTag"], ["edge-custom-xhttp", "edge-custom-trojan"])

        auto_src = GOWAVE_AUTO.read_text(encoding="utf-8")
        router_start = auto_src.index("case \"${1:-}\" in")
        router_block = auto_src[router_start:]
        self.assertNotIn("update)", router_block, "No standalone update subcommand may be added")

        recovery_src = RECOVERY_SH.read_text(encoding="utf-8")
        sc_start = recovery_src.index("switch_channel() {")
        sc_end = recovery_src.index("\n}\n", sc_start)
        sc_body = recovery_src[sc_start:sc_end]
        self.assertNotIn("patch_config_profile", sc_body)
        self.assertNotIn("server_routing", sc_body)


if __name__ == "__main__":
    unittest.main()
