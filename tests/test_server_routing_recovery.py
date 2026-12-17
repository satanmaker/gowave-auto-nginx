#!/usr/bin/env python3
"""Suite nonroot: `server_routing` crash recovery, boot-provision, snapshot pruning, and guard (Tasks 3.3, 5.3)."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from modules.api_client import rollback_provisioning, rollback_server_routing  # noqa: E402
from modules.recovery import is_journal_incomplete, prune_snapshots, validate_journal  # noqa: E402

RECOVERY_SH = REPO_ROOT / "modules" / "recovery.sh"


class _FakePanelStore:
    def __init__(self, prof_uuid: str, before_name: str, before_cfg: str, mutated_cfg: str):
        self.profiles = {prof_uuid: {"name": before_name, "config": mutated_cfg}}
        self.patches = []
        self.before_name = before_name
        self.before_cfg = before_cfg


def _make_handler(store: _FakePanelStore):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code: int, body: dict):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(n) if n else b""
            if self.path == "/api/auth/login":
                self._send(200, {"response": {"accessToken": "tok"}})
            else:
                self._send(404, {"message": "not found"})

        def do_PATCH(self):
            n = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            if self.path.startswith("/api/config-profiles/"):
                uid = self.path.split("/")[3]
                store.profiles[uid] = {"name": payload["name"], "config": payload["config"]}
                store.patches.append((uid, payload["name"]))
                self._send(200, {"response": {"uuid": uid}})
            else:
                self._send(404, {"message": "not found"})

        def do_GET(self):
            if self.path.startswith("/api/config-profiles/") and self.path.endswith("/computed-config"):
                uid = self.path.split("/")[3]
                self._send(200, {"response": {"config": store.profiles[uid]["config"]}})
            else:
                self._send(404, {"message": "not found"})

    return _Handler


class TestServerRoutingRecovery(unittest.TestCase):
    def _seed_interrupted_tx(self, root: Path, *, is_local: bool, prof_uuid="prof-1"):
        rec_dir = root / "recovery"
        snap_dir = rec_dir / "server-routing-tx1"
        snap_dir.mkdir(parents=True)
        jpath = rec_dir / "journal.json"
        spath = root / "state.json"
        cpath = root / "creds.txt"
        cpath.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=secret\n", encoding="utf-8")

        before_cfg = {"outbounds": [{"tag": "DIRECT", "protocol": "freedom"}], "routing": {"domainStrategy": "IPIfNonMatch", "rules": []}}
        mutated_cfg = {"outbounds": [{"tag": "DIRECT", "protocol": "freedom"}], "routing": {"domainStrategy": "AsIs", "rules": []}}
        (snap_dir / "before-profile.json").write_text(
            json.dumps({"uuid": prof_uuid, "name": "NodeProfile", "config": json.dumps(before_cfg)}),
            encoding="utf-8",
        )
        before_state = {"schemaVersion": 2, "nodes": [{"uuid": "n1", "name": "Node 1", "address": "127.0.0.1" if is_local else "203.0.113.10"}]}
        (snap_dir / "before-state.json").write_text(json.dumps(before_state), encoding="utf-8")
        spath.write_text(json.dumps({"schemaVersion": 2, "nodes": []}), encoding="utf-8")

        journal = {
            "transaction_id": "tx1",
            "op": "server_routing",
            "state": "SERVER_ROUTING_APPLYING",
            "timestamp": "2026-12-15T00:00:00Z",
            "snapshot_dir": str(snap_dir),
            "node_uuid": "n1",
            "profile_uuid": prof_uuid,
            "is_local": is_local,
        }
        validate_journal(journal)
        jpath.write_text(json.dumps(journal), encoding="utf-8")
        store = _FakePanelStore(prof_uuid, "NodeProfile", json.dumps(before_cfg), json.dumps(mutated_cfg))
        return rec_dir, snap_dir, jpath, spath, cpath, before_cfg, store

    def test_boot_files_ignores_server_routing_and_local_rollback_verifies_both_sides(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rec_dir, snap_dir, jpath, spath, cpath, before_cfg, store = self._seed_interrupted_tx(root, is_local=True)
            lock_file = root / "lock"

            # recover_boot_files does NOT touch SERVER_ROUTING_* states
            res = subprocess.run(
                ["bash", "-c", f'source "{RECOVERY_SH}" && RECOVERY_DIR="{rec_dir}" JOURNAL_FILE="{jpath}" MUTATION_LOCK_FILE="{lock_file}" recover_boot_files'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(jpath.read_text())["state"], "SERVER_ROUTING_APPLYING")

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(store))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                base_url = f"http://127.0.0.1:{server.server_port}"
                # Failed local verifier leaves SERVER_ROUTING_ROLLBACK_REQUIRED with node=INCOMPLETE
                bad_ok = rollback_server_routing(
                    str(jpath), str(spath), str(cpath), base_url=base_url,
                    local_verifier=lambda _cfg: (_ for _ in ()).throw(RuntimeError("readback broken")),
                )
                self.assertFalse(bad_ok)
                jbad = json.loads(jpath.read_text())
                self.assertEqual(jbad["state"], "SERVER_ROUTING_ROLLBACK_REQUIRED")
                self.assertEqual(jbad["rollback_sides"], {"node": "INCOMPLETE", "api": "ROLLED_BACK"})

                # Successful local verifier -> SERVER_ROUTING_ROLLED_BACK and prior profile/state restored
                verified = []
                good_ok = rollback_server_routing(
                    str(jpath), str(spath), str(cpath), base_url=base_url,
                    local_verifier=lambda cfg: verified.append(cfg),
                )
                self.assertTrue(good_ok)
                self.assertEqual(len(verified), 1)
                jgood = json.loads(jpath.read_text())
                self.assertEqual(jgood["state"], "SERVER_ROUTING_ROLLED_BACK")
                self.assertEqual(jgood["rollback_sides"], {"node": "ROLLED_BACK", "api": "ROLLED_BACK"})
                self.assertEqual(json.loads(store.profiles["prof-1"]["config"]), before_cfg)
                self.assertEqual(json.loads(spath.read_text())["nodes"][0]["uuid"], "n1")
            finally:
                server.shutdown()
                server.server_close()

    def test_remote_boot_provision_leaves_node_pending_and_prune_keeps_active_snapshot(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            rec_dir, snap_dir, jpath, spath, cpath, before_cfg, store = self._seed_interrupted_tx(root, is_local=False)
            for idx in range(5):
                d = rec_dir / f"update-100{idx}"
                d.mkdir()
                os.utime(d, (1000 + idx, 1000 + idx))

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(store))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                # Boot provision via rollback_provisioning (remote_verifier=None -> no SSH after reboot)
                ok = rollback_provisioning(str(jpath), str(spath), str(cpath), base_url=f"http://127.0.0.1:{server.server_port}")
                self.assertFalse(ok)
                jdata = json.loads(jpath.read_text())
                self.assertEqual(jdata["state"], "SERVER_ROUTING_ROLLBACK_REQUIRED")
                self.assertEqual(jdata["rollback_sides"], {"node": "PENDING", "api": "ROLLED_BACK"})
                self.assertEqual(json.loads(store.profiles["prof-1"]["config"]), before_cfg)

                # prune_snapshots deletes extra old update-* dirs but preserves active server-routing-* snapshot
                prune_snapshots(str(rec_dir), max_snapshots=2, journal_path=str(jpath))
                self.assertTrue(snap_dir.exists())
                remaining_updates = sorted(p.name for p in rec_dir.iterdir() if p.name.startswith("update-"))
                self.assertEqual(len(remaining_updates), 2)

                # Incomplete journal guard refuses mutations
                inc, _, _ = is_journal_incomplete(str(jpath))
                self.assertTrue(inc)
                guard_res = subprocess.run(
                    ["bash", "-c", f'source "{RECOVERY_SH}" && JOURNAL_FILE="{jpath}" require_no_incomplete_journal'],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(guard_res.returncode, 1)
                self.assertIn("recover", guard_res.stderr.lower())
            finally:
                server.shutdown()
                server.server_close()

    def test_require_no_incomplete_journal_fast_path_without_python3_when_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_bin = t / "bin"
            fake_bin.mkdir()
            absent_journal = t / "does-not-exist.json"
            clean_env = {"PATH": str(fake_bin), "HOME": str(t)}

            res_absent = subprocess.run(
                ["/bin/bash", "-c", f'source "{RECOVERY_SH}" && require_no_incomplete_journal "{absent_journal}"'],
                env=clean_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(res_absent.returncode, 0, res_absent.stderr)

            dangling = t / "dangling-journal.json"
            dangling.symlink_to(t / "missing-target.json")
            res_symlink = subprocess.run(
                ["/bin/bash", "-c", f'source "{RECOVERY_SH}" && SCRIPT_DIR="{REPO_ROOT}" require_no_incomplete_journal "{dangling}"'],
                env=clean_env, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(res_symlink.returncode, 0)

    def test_domain_change_pre_mutation_capture_failure_finalizes_prepared_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            state_path = t / "state.json"
            creds_path = t / "credentials.txt"
            journal_path = t / "recovery-journal.json"
            snap_dir = t / "snap"
            snap_dir.mkdir()
            state_path.write_text(json.dumps({
                "schemaVersion": 2,
                "deploymentMode": "all-in-one",
                "panelDomain": "old-panel.example.com",
                "realityDomain": "old-reality.example.com",
                "nodes": [],
            }), encoding="utf-8")
            creds_path.write_text("ADMIN_USERNAME=admin\nADMIN_PASSWORD=\n", encoding="utf-8")

            gowave_sh = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
            start = gowave_sh.index("cmd_domain_change() {")
            end = gowave_sh.index("\ncmd_user_links() {", start) if "\ncmd_user_links() {" in gowave_sh[start:] else gowave_sh.index("\nwizard_add_node_to_panel()", start)
            body = gowave_sh[start:end]

            prep = t / "prepare.sh"
            prep.write_text(
                f"""set -Eeuo pipefail
SCRIPT_DIR={str(REPO_ROOT)!r}
STATE_FILE={str(state_path)!r}
CREDENTIALS_FILE={str(creds_path)!r}
JOURNAL_FILE={str(journal_path)!r}
source "{RECOVERY_SH}"
PYTHONPATH="{REPO_ROOT}" python3 - <<'PY'
from modules.recovery import write_journal_atomically
write_journal_atomically({str(journal_path)!r}, {{
    "transaction_id": "tx-dc-1",
    "op": "update",
    "state": "PREPARED",
    "target_version": "domain-change",
    "snapshot_dir": {str(snap_dir)!r},
    "timestamp": "2026-12-16T00:00:00Z",
}})
PY
snap_dir={str(snap_dir)!r}
fail_branch() {{
""",
                encoding="utf-8",
            )
            block_start = body.index("if ! PYTHONPATH=\"$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}\" python3 - \\\n        \"$STATE_FILE\" \"$CREDENTIALS_FILE\" \"$snap_dir/panel-records.json\"")
            block_end = body.index("\n    PYTHONPATH=\"$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}\" python3 - \\\n        \"$JOURNAL_FILE\" \"$snap_dir\"", block_start)
            with prep.open("a", encoding="utf-8") as handle:
                handle.write(body[block_start:block_end])
                handle.write("\n}\nfail_branch\n")

            res = subprocess.run(["bash", str(prep)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 1)
            self.assertIn("could not be captured; nothing was changed", res.stderr)
            inc, jdata, _ = is_journal_incomplete(str(journal_path))
            self.assertFalse(inc)
            self.assertEqual((jdata or {}).get("state"), "ROLLED_BACK")
            guard_res = subprocess.run(
                ["bash", "-c", f'source "{RECOVERY_SH}" && require_no_incomplete_journal "{journal_path}"'],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(guard_res.returncode, 0, guard_res.stderr)


if __name__ == "__main__":
    unittest.main()
