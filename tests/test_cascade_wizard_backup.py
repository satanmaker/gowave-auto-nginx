#!/usr/bin/env python3
"""Contract tests for Cascade Setup Wizard, secret-free drafts, and Format v1 backup/restore (Tasks 6.1-6.3)."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKUP_SH = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"

sys.path.insert(0, str(REPO_ROOT))
from modules import cascade_cli, deployment_state as ds  # noqa: E402
from modules.cascade import compile_entry_cascade_profile  # noqa: E402
from modules.cascade_backup import (  # noqa: E402
    CascadeBackupPreflightError,
    preflight_panel_cascade_restore,
)


def _local_cascade_entry(
    *,
    ent_uuid="entry-uuid-11111111",
    exit_uuid="exit-uuid-22222222",
    ent_prof="prof-entry-1111",
    exit_prof="prof-exit-2222",
    ext_inb_uuid="inb-exit-rel",
    host_uuid="host-cas-1111",
    cli_sq_uuid="sq-cli-1111",
    svc_sq_uuid="sq-svc-2222",
    vless_route_id=1002,
):
    return {
        "id": "ru-nl",
        "entry_node": {"uuid": ent_uuid, "name": "ru-1", "profile_uuid": ent_prof, "country": "RU"},
        "exit_node": {"uuid": exit_uuid, "name": "nl-1", "profile_uuid": exit_prof, "country": "NL"},
        "composition": "cascade+direct-exit",
        "direct_entry": False,
        "direct_exit": True,
        "vless_route_id": vless_route_id,
        "trunk": {
            "service_user_uuid": "svc-user-uuid",
            "service_user_name": f"gw-cascade-trunk-{exit_uuid[:8]}",
            "service_squad_uuid": svc_sq_uuid,
            "exit_dial_address": "nl-reality.example.com",
            "exit_reality_inbound_tag": "vless-reality-nl-1",
            "exit_reality_inbound_uuid": ext_inb_uuid,
            "exit_reality_sni": "nl-reality.example.com",
            "exit_reality_public_key": "pub-key-exit-1",
            "exit_reality_short_id": "abcd1234",
        },
        "client_squad_uuid": cli_sq_uuid,
        "managed_host_uuids": [host_uuid],
        "direct_host_refs": {"entry": [], "exit": []},
    }


def _tar_bytes(meta, members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        meta_b = json.dumps(meta).encode("utf-8")
        ti_m = tarfile.TarInfo("meta.json")
        ti_m.size = len(meta_b)
        tar.addfile(ti_m, fileobj=io.BytesIO(meta_b))
        for rel, data in members:
            ti = tarfile.TarInfo(f"files/{rel}")
            ti.size = len(data)
            ti.mode = 0o644 if rel.endswith((".dat", ".json")) else 0o600
            tar.addfile(ti, fileobj=io.BytesIO(data))
    return buf.getvalue()


def _create_full_panel_sqlite(
    db_path: Path,
    *,
    nodes=(),
    profiles=(),
    inbounds=(),
    inbound_to_nodes=(),
    squads=(),
    squad_members=(),
    users=(),
    hosts=(),
    hosts_to_nodes=(),
    drop_table: str | None = None,
):
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 0;")
    if drop_table != "users":
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, uuid TEXT, username TEXT, vless_uuid TEXT);")
        for u in users:
            conn.execute("INSERT INTO users VALUES (?, ?, ?, ?);", u)
    if drop_table != "internal_squads":
        conn.execute("CREATE TABLE internal_squads (uuid TEXT PRIMARY KEY, name TEXT);")
        for sq in squads:
            conn.execute("INSERT INTO internal_squads VALUES (?, ?);", sq)
    if drop_table != "internal_squad_members":
        conn.execute("CREATE TABLE internal_squad_members (internal_squad_uuid TEXT, user_id INTEGER);")
        for sm in squad_members:
            conn.execute("INSERT INTO internal_squad_members VALUES (?, ?);", sm)
    if drop_table != "hosts":
        conn.execute("CREATE TABLE hosts (uuid TEXT PRIMARY KEY, remark TEXT, inbound_uuid TEXT, vless_route_id INTEGER);")
        for h in hosts:
            conn.execute("INSERT INTO hosts VALUES (?, ?, ?, ?);", h)
    if drop_table != "hosts_to_nodes":
        conn.execute("CREATE TABLE hosts_to_nodes (host_uuid TEXT, node_uuid TEXT);")
        for hn in hosts_to_nodes:
            conn.execute("INSERT INTO hosts_to_nodes VALUES (?, ?);", hn)
    if drop_table != "nodes":
        conn.execute("CREATE TABLE nodes (uuid TEXT PRIMARY KEY, name TEXT, address TEXT, active_config_profile_uuid TEXT);")
        for n in nodes:
            conn.execute("INSERT INTO nodes VALUES (?, ?, ?, ?);", n)
    if drop_table != "config_profiles":
        conn.execute("CREATE TABLE config_profiles (uuid TEXT PRIMARY KEY, name TEXT, config TEXT);")
        for p in profiles:
            conn.execute("INSERT INTO config_profiles VALUES (?, ?, ?);", (p[0], p[1], json.dumps(p[2]) if isinstance(p[2], dict) else p[2]))
    if drop_table != "config_profile_inbounds":
        conn.execute("CREATE TABLE config_profile_inbounds (uuid TEXT PRIMARY KEY, profile_uuid TEXT, tag TEXT);")
        for ib in inbounds:
            conn.execute("INSERT INTO config_profile_inbounds VALUES (?, ?, ?);", ib)
    if drop_table != "config_profile_inbounds_to_nodes":
        conn.execute("CREATE TABLE config_profile_inbounds_to_nodes (config_profile_inbound_uuid TEXT, node_uuid TEXT);")
        for ibn in inbound_to_nodes:
            conn.execute("INSERT INTO config_profile_inbounds_to_nodes VALUES (?, ?);", ibn)
    conn.commit()
    conn.close()


def _base_plan_doc(*, topology="aio", cascades=None):
    doc = {
        "kind": "install",
        "topology": topology,
        "language": "en",
        "installer_revision": "d-0123456789ab",
        "answers": {
            "primary_domain": "panel.example.com",
            "reality_domain": "reality.example.com",
            "cover_domain": "cover.example.com",
            "cover_www": False,
            "email": "admin@example.com",
            "shared_domain": "no",
            "routing_preset": "none",
            "server_routing_preset": "RU",
        },
        "nodes": {
            "node-1": {
                "primary_domain": "nl.example.com",
                "reality_domain": "nl-rel.example.com",
                "server_routing_preset": "off",
            }
        },
    }
    if cascades is not None:
        doc["cascades"] = cascades
    return doc


class TestCascadeDeploymentDraft(unittest.TestCase):
    def test_legacy_plan_digest_unchanged_without_cascades(self):
        legacy = {
            "schema_version": ds.SCHEMA_VERSION,
            "revision": 1,
            "installer_revision": "d-0123456789ab",
            "operation_id": "op-1",
            "kind": "install",
            "topology": "multi-node",
            "language": "en",
            "answers": {"primary_domain": "p.example.com"},
            "nodes": {"node-1": {"primary_domain": "n1.example.com"}},
            "reviewed_digest": None,
            "checkpoints": {},
        }
        expected_legacy_sha = hashlib.sha256(
            json.dumps(
                {k: legacy[k] for k in ("kind", "topology", "language", "answers", "nodes")},
                sort_keys=True,
                ensure_ascii=True,
            ).encode()
        ).hexdigest()
        self.assertEqual(ds.plan_digest(legacy), expected_legacy_sha)
        legacy["reviewed_digest"] = expected_legacy_sha
        self.assertIs(ds.validate(legacy), legacy)

    def test_cascade_draft_roundtrip_and_secret_bipartite_validation(self):
        cascades = [
            {
                "id": "cascade-1",
                "entry": "local-node",
                "exit": "node-1",
                "composition": "cascade+direct-exit",
                "direct_entry": False,
                "direct_exit": True,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            draft_path = Path(tmp) / "draft" / "active.json"
            plan = _base_plan_doc(topology="multi-node", cascades=cascades)
            rc = ds.main(["--path", str(draft_path), "--plan", "--reviewed"],) if False else None
            _ = rc
            proc = subprocess.run(
                [sys.executable, "-m", "modules.deployment_state", "--path", str(draft_path), "--plan", "--reviewed"],
                input=json.dumps(plan),
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            saved = json.loads(proc.stdout)
            self.assertEqual(saved["cascades"], cascades)

            # Secret field rejected strictly
            bad_secret = _base_plan_doc(topology="multi-node", cascades=[{**cascades[0], "vlessUuid": "secret-uuid"}])
            bad_proc = subprocess.run(
                [sys.executable, "-m", "modules.deployment_state", "--path", str(draft_path), "--plan"],
                input=json.dumps(bad_secret),
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 1)

            # Non-bipartite pair (node-1 used as both exit and entry) rejected
            bad_bip = _base_plan_doc(
                topology="multi-node",
                cascades=[
                    {"entry": "local-node", "exit": "node-1", "composition": "cascade+direct-exit"},
                    {"entry": "node-1", "exit": "local-node", "composition": "cascade-only"},
                ],
            )
            bip_proc = subprocess.run(
                [sys.executable, "-m", "modules.deployment_state", "--path", str(draft_path), "--plan"],
                input=json.dumps(bad_bip),
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bip_proc.returncode, 1)

    def test_draft_sh_roundtrip_and_legacy_draft_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            draft_path = Path(tmp) / "draft" / "active.json"
            script = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_DRAFT_PATH="{draft_path}"
GOWAVE_INSTALLER_REVISION="d-112233445566"
GOWAVE_WIZARD_LANG="en"
GOWAVE_PLAN_VARIANT="multi-node"
GOWAVE_PLAN_PANEL_NAME="panel.example.com"
GOWAVE_PLAN_REALITY_NAME="rel.example.com"
GOWAVE_PLAN_COVER_DOMAIN="cov.example.com"
GOWAVE_PLAN_COVER_WWW="no"
GOWAVE_PLAN_EMAIL="ops@example.com"
GOWAVE_PLAN_SHARED_DOMAIN="no"
GOWAVE_PLAN_ROUTING_PRESET="none"
GOWAVE_PLAN_SERVER_ROUTING_PRESET="RU"
GOWAVE_PLAN_NODE_COUNT=1
GOWAVE_PLAN_NODE_NAMES=("nl.example.com")
GOWAVE_PLAN_NODE_REALITY=("nl-rel.example.com")
GOWAVE_PLAN_NODE_VISION=("")
GOWAVE_PLAN_NODE_SERVER_ROUTING=("off")
GOWAVE_PLAN_CASCADE_COUNT=1
GOWAVE_PLAN_CASCADE_IDS=("cascade-1")
GOWAVE_PLAN_CASCADE_ENTRIES=("local-node")
GOWAVE_PLAN_CASCADE_EXITS=("node-1")
GOWAVE_PLAN_CASCADE_COMPOSITIONS=("custom")
GOWAVE_PLAN_CASCADE_DIRECT_ENTRY=("yes")
GOWAVE_PLAN_CASCADE_DIRECT_EXIT=("no")
draft_save_plan --reviewed
wizard_reset_plan
draft_restore_saved
printf 'COUNT=%s|ID=%s|ENT=%s|EXT=%s|COMP=%s|DE=%s|DX=%s\\n' \\
  "$GOWAVE_PLAN_CASCADE_COUNT" "${{GOWAVE_PLAN_CASCADE_IDS[0]}}" \\
  "${{GOWAVE_PLAN_CASCADE_ENTRIES[0]}}" "${{GOWAVE_PLAN_CASCADE_EXITS[0]}}" \\
  "${{GOWAVE_PLAN_CASCADE_COMPOSITIONS[0]}}" "${{GOWAVE_PLAN_CASCADE_DIRECT_ENTRY[0]}}" \\
  "${{GOWAVE_PLAN_CASCADE_DIRECT_EXIT[0]}}"
"""
            res = subprocess.run(["bash", "-c", script], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("COUNT=1|ID=cascade-1|ENT=local-node|EXT=node-1|COMP=custom|DE=yes|DX=no", res.stdout)
            stored = json.loads(draft_path.read_text(encoding="utf-8"))
            self.assertNotIn("vlessUuid", json.dumps(stored))

            # Verify legacy draft without `cascades` key loads cleanly via draft_restore_saved with empty cascades
            legacy_doc = {
                "schema_version": 2,
                "revision": 1,
                "installer_revision": "d-112233445566",
                "operation_id": "op-legacy",
                "kind": "install",
                "topology": "multi-node",
                "language": "en",
                "answers": {"primary_domain": "panel.example.com", "reality_domain": "rel.example.com", "email": "ops@example.com"},
                "nodes": {"node-1": {"primary_domain": "nl.example.com", "reality_domain": "nl-rel.example.com"}},
                "checkpoints": {},
            }
            legacy_doc["reviewed_digest"] = ds.plan_digest(legacy_doc)
            draft_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
            os.chmod(draft_path, 0o600)
            script_legacy = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_DRAFT_PATH="{draft_path}"
GOWAVE_WIZARD_LANG="en"
draft_restore_saved
printf 'LCOUNT=%s|VARIANT=%s\\n' "$GOWAVE_PLAN_CASCADE_COUNT" "$GOWAVE_PLAN_VARIANT"
"""
            res_l = subprocess.run(["bash", "-c", script_legacy], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
            self.assertEqual(res_l.returncode, 0, res_l.stderr)
            self.assertIn("LCOUNT=0|VARIANT=multi-node", res_l.stdout)


class TestCascadeWizard(unittest.TestCase):
    def test_wizard_cascade_prompts_local_entry_warning_custom_and_non_terminal_guard(self):
        # 1. Non-terminal without force skips without blocking
        script_non_tty = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_WIZARD_LANG="en"
GOWAVE_PLAN_VARIANT="multi-node"
GOWAVE_PLAN_PANEL_NAME="panel.example.com"
GOWAVE_PLAN_NODE_COUNT=1
GOWAVE_PLAN_NODE_NAMES=("nl.example.com")
wizard_collect_cascades </dev/null
printf 'NON_TTY_COUNT=%s\\n' "$GOWAVE_PLAN_CASCADE_COUNT"
"""
        res_nt = subprocess.run(["bash", "-c", script_non_tty], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        self.assertEqual(res_nt.returncode, 0, res_nt.stderr)
        self.assertIn("NON_TTY_COUNT=0", res_nt.stdout)

        # 2. Interactive prompts (forced): local-node Entry prints non-blocking warning + default cascade+direct-exit + summary + pure-API apply
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({
                "defaultUserId": 7,
                "localNodeUuid": "uuid-local-entry",
                "nodes": [{"uuid": "uuid-remote-exit", "name": "nl.example.com", "nodeDomain": "nl.example.com"}],
            }), encoding="utf-8")
            script_int = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_WIZARD_LANG="en"
GOWAVE_WIZARD_FORCE_CASCADE_PROMPTS=1
GOWAVE_PLAN_VARIANT="multi-node"
GOWAVE_PLAN_PANEL_NAME="panel.example.com"
GOWAVE_PLAN_REALITY_NAME="rel.example.com"
GOWAVE_PLAN_COVER_DOMAIN="cov.example.com"
GOWAVE_PLAN_EMAIL="ops@example.com"
GOWAVE_PLAN_SERVER_ROUTING_PRESET="RU"
GOWAVE_PLAN_NODE_COUNT=1
GOWAVE_PLAN_NODE_NAMES=("nl.example.com")
GOWAVE_PLAN_NODE_REALITY=("nl-rel.example.com")
GOWAVE_PLAN_NODE_SERVER_ROUTING=("off")
STATE_FILE="{state_p}"
mock_cascade() {{ printf 'APPLIED:%s\\n' "$*"; }}
GOWAVE_CASCADE_APPLY_CMD=mock_cascade
wizard_collect_cascades
wizard_cascade_summary
wizard_apply_cascades
"""
            # Answers: y (enable), 1 (local-node Entry), 1 (node-1 Exit), "" (default cascade+direct-exit)
            res_def = subprocess.run(
                ["bash", "-c", script_int],
                input="y\n1\n1\n\n",
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_def.returncode, 0, res_def.stderr)
            self.assertIn("Warning: Local Entry node selected", res_def.stdout)
            self.assertIn("composition=cascade+direct-exit, direct_entry=no, direct_exit=yes, entry_routing=RU", res_def.stdout)
            self.assertIn("Effective route permissions (cascade-1): Cascade, direct Exit (node-1)", res_def.stdout)
            self.assertIn("APPLIED:add --entry", res_def.stdout)
            self.assertIn("--default-user-id 7", res_def.stdout)
            self.assertNotIn("--ssh-", res_def.stdout)

            # 3. Custom composition chooses direct_entry=yes and direct_exit=no independently
            state_p.write_text(
                json.dumps({
                    "localNodeUuid": "uuid-local-entry",
                    "defaultUserId": 42,
                    "nodes": [{"uuid": "uuid-remote-exit", "name": "nl-1", "nodeDomain": "nl.example.com"}],
                }),
                encoding="utf-8",
            )
            script_custom = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_WIZARD_LANG="en"
GOWAVE_WIZARD_FORCE_CASCADE_PROMPTS=1
GOWAVE_PLAN_VARIANT="multi-node"
GOWAVE_PLAN_PANEL_NAME="panel.example.com"
GOWAVE_PLAN_SERVER_ROUTING_PRESET="off"
GOWAVE_PLAN_NODE_COUNT=1
GOWAVE_PLAN_NODE_NAMES=("nl.example.com")
GOWAVE_PLAN_NODE_SERVER_ROUTING=("off")
STATE_FILE="{state_p}"
mock_cascade() {{ printf 'APPLIED:%s\\n' "$*"; }}
GOWAVE_CASCADE_APPLY_CMD=mock_cascade
wizard_collect_cascades
wizard_cascade_summary
wizard_apply_cascades
"""
            res_c = subprocess.run(
                ["bash", "-c", script_custom],
                input="y\n1\n1\n3\ny\nn\n",
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_c.returncode, 0, res_c.stderr)
            self.assertIn("Effective route permissions (cascade-1): Cascade, direct Entry (local-node)", res_c.stdout)
            self.assertIn(
                "APPLIED:add --entry uuid-local-entry --exit uuid-remote-exit --id cascade-1 --composition custom --direct-entry --no-direct-exit --default-user-id 42 --yes",
                res_c.stdout,
            )

            # 4. Missing or malformed default user ID refuses before invoking cascade add
            for bad_state in ({}, {"defaultUserId": None}, {"defaultUserId": "7"}, {"defaultUserId": 0}, {"defaultUserId": True}):
                state_p.write_text(json.dumps(bad_state), encoding="utf-8")
                script_bad = f"""
set -Eeuo pipefail
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_WIZARD_LANG="en"
GOWAVE_WIZARD_FORCE_CASCADE_PROMPTS=1
GOWAVE_PLAN_VARIANT="multi-node"
GOWAVE_PLAN_PANEL_NAME="panel.example.com"
GOWAVE_PLAN_SERVER_ROUTING_PRESET="off"
GOWAVE_PLAN_NODE_COUNT=1
GOWAVE_PLAN_NODE_NAMES=("nl.example.com")
GOWAVE_PLAN_NODE_SERVER_ROUTING=("off")
STATE_FILE="{state_p}"
mock_cascade() {{ printf 'APPLIED:%s\\n' "$*"; }}
GOWAVE_CASCADE_APPLY_CMD=mock_cascade
wizard_collect_cascades
wizard_apply_cascades
"""
                res_bad = subprocess.run(
                    ["bash", "-c", script_bad],
                    input="y\n1\n1\n3\ny\nn\n",
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res_bad.returncode, 0, bad_state)
                self.assertNotIn("APPLIED:", res_bad.stdout, bad_state)
                self.assertIn("defaultUserId", res_bad.stderr, bad_state)


class TestCascadeBackupRestore(unittest.TestCase):
    def _compatible_fixture(self, db_path: Path):
        ent_uuid = "entry-uuid-11111111"
        exit_uuid = "exit-uuid-22222222"
        ent_prof_uuid = "prof-entry-1111"
        exit_prof_uuid = "prof-exit-2222"
        inb_ent_uuid = "inb-ent-rel"
        inb_ext_uuid = "inb-exit-rel"
        host_uuid = "host-cas-1111"
        svc_sq_uuid = "sq-svc-2222"
        cli_sq_uuid = "sq-cli-1111"

        cas_entry = _local_cascade_entry(
            ent_uuid=ent_uuid,
            exit_uuid=exit_uuid,
            ent_prof=ent_prof_uuid,
            exit_prof=exit_prof_uuid,
            ext_inb_uuid=inb_ext_uuid,
            host_uuid=host_uuid,
            cli_sq_uuid=cli_sq_uuid,
            svc_sq_uuid=svc_sq_uuid,
            vless_route_id=1002,
        )
        state = {
            "schemaVersion": 2,
            "installationMode": "multi-node",
            "nodes": [
                {"uuid": ent_uuid, "name": "ru-1", "address": "198.51.100.10"},
                {"uuid": exit_uuid, "name": "nl-1", "address": "203.0.114.20"},
            ],
            "cascades": {"ru-nl": cas_entry},
            "cascadeRetiredRoutes": {ent_uuid: [1001]},
        }

        inb_list = [
            {
                "uuid": inb_ent_uuid,
                "tag": "vless-reality-e1",
                "type": "vless",
                "port": 8443,
                "network": "tcp",
                "security": "reality",
                "rawInbound": {
                    "tag": "vless-reality-e1",
                    "port": 8443,
                    "protocol": "vless",
                    "settings": {"clients": [], "decryption": "none"},
                    "streamSettings": {"network": "tcp", "security": "reality"},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
                },
            }
        ]
        entry_raw = {
            "inbounds": [dict(inb_list[0]["rawInbound"])],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
            "routing": {"rules": []},
        }
        host_rec = {
            "uuid": host_uuid,
            "remark": "RU -> NL",
            "inbound": {"configProfileUuid": ent_prof_uuid, "configProfileInboundUuid": inb_ent_uuid},
            "nodes": [ent_uuid],
            "vlessRouteId": 1002,
            "internalSquads": {"mode": "ALLOW_ONLY", "squads": [cli_sq_uuid]},
        }
        users = [
            {"id": 3, "uuid": "u-cli-3", "username": "alice", "vlessUuid": "11111111-2222-4333-8444-555555555555", "status": "ACTIVE", "activeInternalSquads": [{"uuid": cli_sq_uuid}]},
            {"id": 9, "uuid": "svc-user-uuid", "username": cas_entry["trunk"]["service_user_name"], "vlessUuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "status": "ACTIVE", "activeInternalSquads": [{"uuid": svc_sq_uuid}]},
        ]
        compiled_ent = compile_entry_cascade_profile(
            entry_raw,
            ent_uuid,
            {"preset": "off"},
            state,
            users,
            [host_rec],
            {"ru-nl": users[1]["vlessUuid"]},
            entry_inbounds=inb_list,
        )

        _create_full_panel_sqlite(
            db_path,
            nodes=[
                (ent_uuid, "ru-1", "198.51.100.10", ent_prof_uuid),
                (exit_uuid, "nl-1", "203.0.114.20", exit_prof_uuid),
            ],
            profiles=[
                (ent_prof_uuid, "Entry Profile", compiled_ent),
                (exit_prof_uuid, "Exit Profile", {"inbounds": [{"tag": "vless-reality-nl-1"}], "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}]}),
            ],
            inbounds=[
                (inb_ent_uuid, ent_prof_uuid, "vless-reality-e1"),
                (inb_ext_uuid, exit_prof_uuid, "vless-reality-nl-1"),
            ],
            inbound_to_nodes=[
                (inb_ent_uuid, ent_uuid),
                (inb_ext_uuid, exit_uuid),
            ],
            squads=[
                (cli_sq_uuid, "Cascade RU->NL"),
                (svc_sq_uuid, "GoWave Cascade Trunk Squad (nl-1)"),
            ],
            squad_members=[
                (cli_sq_uuid, 3),
                (svc_sq_uuid, 9),
            ],
            users=[
                (3, "u-cli-3", "alice", users[0]["vlessUuid"]),
                (9, "svc-user-uuid", cas_entry["trunk"]["service_user_name"], users[1]["vlessUuid"]),
            ],
            hosts=[
                (host_uuid, "RU -> NL", inb_ent_uuid, 1002),
            ],
            hosts_to_nodes=[
                (host_uuid, ent_uuid),
            ],
        )
        return state, compiled_ent

    def test_compatible_panel_restore_and_retired_route_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "gowave.db"
            archived_state, _ = self._compatible_fixture(db_path)
            live_state = json.loads(json.dumps(archived_state))
            live_state["cascadeRetiredRoutes"]["entry-uuid-11111111"] = [1001, 1005]

            res = preflight_panel_cascade_restore(db_path, archived_state, live_state)
            self.assertTrue(res["checked"])
            self.assertTrue(res["state_modified"])
            self.assertEqual(
                res["merged_state"]["cascadeRetiredRoutes"]["entry-uuid-11111111"],
                [1001, 1005],
            )

            # Scenario C: CLI Panel restore merges post-archive retired routes into restored state.json
            db_bytes = db_path.read_bytes()
            arc_state_bytes = json.dumps(archived_state).encode("utf-8")
            compat_arc = root / "compat-panel.tar.gz"
            compat_arc.write_bytes(_tar_bytes(
                {
                    "format_version": 1,
                    "backup_type": "panel",
                    "files": [
                        {"path": "opt/gowave/gowave.db", "sha256": hashlib.sha256(db_bytes).hexdigest()},
                        {"path": "var/lib/gowave-auto-nginx/state.json", "sha256": hashlib.sha256(arc_state_bytes).hexdigest()},
                    ],
                },
                [
                    ("opt/gowave/gowave.db", db_bytes),
                    ("var/lib/gowave-auto-nginx/state.json", arc_state_bytes),
                ],
            ))
            gowave_dir = root / "opt-gowave"
            gowave_dir.mkdir(parents=True)
            (gowave_dir / "gowave.db").write_bytes(db_bytes)
            live_state_file = root / "state.json"
            live_state_file.write_text(json.dumps(live_state), encoding="utf-8")
            env = dict(os.environ, **{
                "HOME": str(root),
                "BACKUP_STORE": str(root / "store"),
                "RECOVERY_STORE": str(root / "recovery"),
                "JOURNAL_FILE": str(root / "recovery" / "journal.json"),
                "GOWAVE_DIR": str(gowave_dir),
                "NODE_DIR": str(root / "opt-node"),
                "STATE_FILE": str(live_state_file),
            })
            cli_res = subprocess.run(
                ["bash", str(BACKUP_SH), "restore", str(compat_arc), "--type", "panel"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
            restored_state = json.loads(live_state_file.read_text(encoding="utf-8"))
            self.assertEqual(
                restored_state["cascadeRetiredRoutes"]["entry-uuid-11111111"],
                [1001, 1005],
            )

    def test_restore_preserves_egress_fields_and_accepts_legacy_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "gowave.db"
            archived_state, _ = self._compatible_fixture(db_path)
            legacy = json.loads(json.dumps(archived_state))
            preflight_legacy = preflight_panel_cascade_restore(db_path, legacy, None)
            self.assertTrue(preflight_legacy["checked"])
            self.assertNotIn("localEgressIp", preflight_legacy["merged_state"])
            self.assertNotIn("egressIp", preflight_legacy["merged_state"]["nodes"][0])

            archived_state["localEgressIp"] = "198.51.100.77"
            archived_state["nodes"][0]["egressIp"] = "198.51.100.77"
            archived_state["nodes"][1]["egressIp"] = "203.0.114.20"
            live_state = json.loads(json.dumps(archived_state))
            live_state["cascadeRetiredRoutes"]["entry-uuid-11111111"] = [1001]
            preflight = preflight_panel_cascade_restore(db_path, archived_state, live_state)
            self.assertEqual(preflight["merged_state"]["localEgressIp"], "198.51.100.77")
            self.assertEqual(preflight["merged_state"]["nodes"][0]["egressIp"], "198.51.100.77")
            self.assertEqual(preflight["merged_state"]["nodes"][1]["egressIp"], "203.0.114.20")

            db_bytes = db_path.read_bytes()
            arc_state_bytes = json.dumps(archived_state).encode("utf-8")
            arc = root / "egress-panel.tar.gz"
            arc.write_bytes(_tar_bytes(
                {
                    "format_version": 1,
                    "backup_type": "panel",
                    "files": [
                        {"path": "opt/gowave/gowave.db", "sha256": hashlib.sha256(db_bytes).hexdigest()},
                        {"path": "var/lib/gowave-auto-nginx/state.json", "sha256": hashlib.sha256(arc_state_bytes).hexdigest()},
                    ],
                },
                [
                    ("opt/gowave/gowave.db", db_bytes),
                    ("var/lib/gowave-auto-nginx/state.json", arc_state_bytes),
                ],
            ))
            gowave_dir = root / "opt-gowave"
            gowave_dir.mkdir(parents=True)
            (gowave_dir / "gowave.db").write_bytes(db_bytes)
            live_state_file = root / "state.json"
            live_state_file.write_text(json.dumps(live_state), encoding="utf-8")
            env = dict(os.environ, **{
                "HOME": str(root),
                "BACKUP_STORE": str(root / "store"),
                "RECOVERY_STORE": str(root / "recovery"),
                "JOURNAL_FILE": str(root / "recovery" / "journal.json"),
                "GOWAVE_DIR": str(gowave_dir),
                "NODE_DIR": str(root / "opt-node"),
                "STATE_FILE": str(live_state_file),
            })
            cli_res = subprocess.run(
                ["bash", str(BACKUP_SH), "restore", str(arc), "--type", "panel"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
            restored = json.loads(live_state_file.read_text(encoding="utf-8"))
            self.assertEqual(restored["localEgressIp"], "198.51.100.77")
            self.assertEqual(restored["nodes"][0]["egressIp"], "198.51.100.77")
            self.assertEqual(restored["nodes"][1]["egressIp"], "203.0.114.20")

    def test_missing_schema_pre_cascade_db_and_retired_route_revival_refused_before_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Missing required table rejected
            bad_db = root / "missing_table.db"
            state, _ = self._compatible_fixture(bad_db)
            bad_table_db = root / "bad_table.db"
            _create_full_panel_sqlite(bad_table_db, drop_table="internal_squad_members")
            with self.assertRaisesRegex(CascadeBackupPreflightError, "internal_squad_members"):
                preflight_panel_cascade_restore(bad_table_db, state, None)

            # 2. Restoring archive where Entry retired route 1002 would be revived -> refused
            live_retired = {"schemaVersion": 2, "cascades": {}, "cascadeRetiredRoutes": {"entry-uuid-11111111": [1002]}}
            with self.assertRaisesRegex(CascadeBackupPreflightError, "revive retired"):
                preflight_panel_cascade_restore(bad_db, state, live_retired)

            # 3. Archive without state.json + DB with cascade artifacts -> refused
            with self.assertRaisesRegex(CascadeBackupPreflightError, "neither archived nor live state.json"):
                preflight_panel_cascade_restore(bad_db, None, None)

            # 4. Pre-cascade DIRECT-first B0 archives against live Cascade via CLI restore refuse before modifying live files
            b0_db = root / "b0.db"
            _create_full_panel_sqlite(
                b0_db,
                nodes=[
                    ("entry-uuid-11111111", "ru-1", "198.51.100.10", "prof-b0"),
                    ("exit-uuid-22222222", "nl-1", "203.0.114.20", "prof-b0-exit"),
                ],
                profiles=[
                    ("prof-b0", "Direct Entry", {"inbounds": [{"tag": "vless-reality-e1"}], "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}], "routing": {"rules": []}}),
                    ("prof-b0-exit", "Direct Exit", {"inbounds": [{"tag": "vless-reality-nl-1"}], "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}], "routing": {"rules": []}}),
                ],
                inbounds=[
                    ("inb-ent-rel", "prof-b0", "vless-reality-e1"),
                    ("inb-exit-rel", "prof-b0-exit", "vless-reality-nl-1"),
                ],
                inbound_to_nodes=[
                    ("inb-ent-rel", "entry-uuid-11111111"),
                    ("inb-exit-rel", "exit-uuid-22222222"),
                ],
            )
            db_bytes = b0_db.read_bytes()
            gowave_dir = root / "opt-gowave"
            gowave_dir.mkdir(parents=True)
            (gowave_dir / "gowave.db").write_bytes(b"live-db-intact")
            live_state_file = root / "state.json"
            live_state_file.write_text(json.dumps(state), encoding="utf-8")
            env = dict(os.environ, **{
                "HOME": str(root),
                "BACKUP_STORE": str(root / "store"),
                "RECOVERY_STORE": str(root / "recovery"),
                "JOURNAL_FILE": str(root / "recovery" / "journal.json"),
                "GOWAVE_DIR": str(gowave_dir),
                "NODE_DIR": str(root / "opt-node"),
                "STATE_FILE": str(live_state_file),
            })

            # Scenario A: B0 without state.json against live Cascade fails incompatibility preflight
            b0_arc = root / "b0.tar.gz"
            b0_arc.write_bytes(_tar_bytes(
                {"format_version": 1, "backup_type": "panel", "files": [{"path": "opt/gowave/gowave.db", "sha256": hashlib.sha256(db_bytes).hexdigest()}]},
                [("opt/gowave/gowave.db", db_bytes)],
            ))
            res_a = subprocess.run(
                ["bash", str(BACKUP_SH), "restore", str(b0_arc), "--type", "panel"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_a.returncode, 0)
            self.assertIn("missing in archived DB", res_a.stderr)
            self.assertEqual((gowave_dir / "gowave.db").read_bytes(), b"live-db-intact")

            # Scenario B: B0 with pre-cascade state.json (cascades={}) against live Cascade refuses retired route 1002 exposure
            b0_state = json.dumps({"schemaVersion": 2, "installationMode": "multi-node", "nodes": state["nodes"], "cascades": {}}).encode("utf-8")
            b0_with_state = root / "b0_state.tar.gz"
            b0_with_state.write_bytes(_tar_bytes(
                {
                    "format_version": 1,
                    "backup_type": "panel",
                    "files": [
                        {"path": "opt/gowave/gowave.db", "sha256": hashlib.sha256(db_bytes).hexdigest()},
                        {"path": "var/lib/gowave-auto-nginx/state.json", "sha256": hashlib.sha256(b0_state).hexdigest()},
                    ],
                },
                [
                    ("opt/gowave/gowave.db", db_bytes),
                    ("var/lib/gowave-auto-nginx/state.json", b0_state),
                ],
            ))
            res_b = subprocess.run(
                ["bash", str(BACKUP_SH), "restore", str(b0_with_state), "--type", "panel"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_b.returncode, 0)
            self.assertIn("would allow retired route_id=1001", res_b.stderr)
            self.assertEqual((gowave_dir / "gowave.db").read_bytes(), b"live-db-intact")


if __name__ == "__main__":
    unittest.main()


class TestCascadeMenuTargets(unittest.TestCase):
    """Read-only menu helper and interactive menu recipient selection."""

    def _fake_panel(self, users, squads):
        class _Panel:
            def list_internal_squads(self):
                return copy.deepcopy(squads)

            def list_users(self):
                return copy.deepcopy(users)

            def get_user_by_username(self, username):
                for user in users:
                    if user.get("username") == username:
                        return copy.deepcopy(user)
                return None

        return _Panel()

    def _menu_script(self, state_path: Path, targets_json: str) -> str:
        return f"""
set -Eeuo pipefail
source "{REPO_ROOT}/gowave-auto.sh"
GOWAVE_WIZARD_LANG=en
STATE_FILE="{state_path}"
cmd_cascade() {{ printf 'CASCADE_ARGS:%s\n' "$*"; }}
cascade_menu_targets_json() {{
    cat <<'TARGETS_JSON'
{targets_json}
TARGETS_JSON
}}
menu_cascade_action
"""

    def test_cascade_plan_keys_and_direct_cleanup_wiring(self):
        script = f"""
source "{REPO_ROOT}/modules/wizard.sh"
GOWAVE_PLAN_CASCADE_COUNT=2
GOWAVE_PLAN_CASCADE_ENTRIES=("local-node" "node-2")
GOWAVE_PLAN_CASCADE_EXITS=("node-1" "node-1")
_wizard_cascade_participant_keys
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "local-node node-1 node-2")
        wizard_src = (REPO_ROOT / "modules" / "wizard.sh").read_text(encoding="utf-8")
        self.assertIn("GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS", wizard_src)
        self.assertIn("GOWAVE_NODE_PLAN_KEY", wizard_src)
        ssh_src = (REPO_ROOT / "modules" / "ssh_bootstrap.sh").read_text(encoding="utf-8")
        self.assertIn("GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS", ssh_src)
        self.assertIn("GOWAVE_NODE_PLAN_KEY", ssh_src)
        auto_src = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        self.assertIn("remove_node_direct_access", auto_src)
        self.assertIn("direct_node_squad_name", auto_src)

    def test_install_summary_prints_reapply_reminder_when_cascades_planned(self):
        script = f"""
source "{REPO_ROOT}/gowave-auto.sh"
GOWAVE_WIZARD_LANG=en
GOWAVE_PLAN_VARIANT=multi-node
GOWAVE_DRAFT_RESUMED=0
GOWAVE_PLAN_CASCADE_COUNT=$1
for stub in panel_env_base_path panel_login_url reachability_offer wizard_panel_installed_notice \
            wizard_routing_notice cmd_user_links wizard_onboard_nodes aggregate_node_security_reports \
            wizard_apply_cascades secure_panel_database verify_panel_install_policy; do
    eval "$stub() {{ :; }}"
done
install_finish panel.example.test admin
"""
        for count in (0, 1):
            with self.subTest(count=count):
                res = subprocess.run(["bash", "-c", script, "bash", str(count)],
                                     capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                _, banner, summary = res.stdout.partition("GoWave Auto NGINX Installation Complete")
                self.assertTrue(banner, res.stdout)
                self.assertEqual(summary.count("gowave-auto.sh cascade reapply"), count, summary)

    def test_menu_targets_filters_trunk_squads_and_verifies_default_user(self):
        users = [
            {"id": 7, "username": "default-user", "status": "ACTIVE", "shortUuid": "s7"},
            {"id": 8, "username": "other", "status": "ACTIVE", "shortUuid": "s8"},
        ]
        squads = [
            {"uuid": "sq-mvp", "name": "Default MVP Squad", "inbounds": []},
            {"uuid": "sq-trunk", "name": "GoWave Cascade Trunk Squad (nl-1)", "inbounds": []},
            {"uuid": "sq-recorded", "name": "Recorded Trunk", "inbounds": []},
            {"uuid": "sq-team", "name": "Team Squad", "inbounds": []},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({
                "defaultUserId": 7,
                "cascades": {"c1": {
                    "id": "c1",
                    "entry_node": {"uuid": "e1", "name": "ru", "profile_uuid": "p1"},
                    "exit_node": {"uuid": "x1", "name": "nl", "profile_uuid": "p2"},
                    "composition": "cascade-only",
                    "direct_entry": False,
                    "direct_exit": False,
                    "vless_route_id": 1002,
                    "trunk": {
                        "service_user_uuid": "u1",
                        "service_user_name": "svc",
                        "service_squad_uuid": "sq-recorded",
                        "exit_dial_address": "198.51.100.20",
                        "exit_reality_inbound_tag": "inb",
                        "exit_reality_inbound_uuid": "inb-uuid",
                        "exit_reality_sni": "nl-r.example.com",
                        "exit_reality_public_key": "pub",
                        "exit_reality_short_id": "abcd",
                    },
                    "client_squad_uuid": "sq-cli",
                    "managed_host_uuids": ["h1"],
                }},
            }), encoding="utf-8")
            result = cascade_cli.execute_menu_targets(
                state_path=state_p,
                client_factory=lambda: self._fake_panel(users, squads),
            )
        self.assertEqual(result["defaultUserId"], 7)
        self.assertIsNone(result["defaultUserError"])
        self.assertEqual([item["name"] for item in result["squads"]], ["Default MVP Squad", "Team Squad"])

    def test_menu_targets_uses_unique_active_default_user_without_recorded_id(self):
        users = [
            {"id": 9, "username": "default-user", "status": "ACTIVE", "shortUuid": "s9"},
            {"id": 10, "username": "default-user", "status": "DISABLED", "shortUuid": "s10"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({"nodes": []}), encoding="utf-8")
            result = cascade_cli.execute_menu_targets(
                state_path=state_p,
                client_factory=lambda: self._fake_panel(users, []),
            )
        self.assertEqual(result["defaultUserId"], 9)
        self.assertIsNone(result["defaultUserError"])

    def test_menu_targets_refuses_ambiguous_or_mismatched_default_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({"nodes": []}), encoding="utf-8")
            ambiguous = cascade_cli.execute_menu_targets(
                state_path=state_p,
                client_factory=lambda: self._fake_panel([
                    {"id": 1, "username": "default-user", "status": "ACTIVE", "shortUuid": "a"},
                    {"id": 2, "username": "default-user", "status": "ACTIVE", "shortUuid": "b"},
                ], []),
            )
            self.assertIsNone(ambiguous["defaultUserId"])
            self.assertIn("more than one active default-user", ambiguous["defaultUserError"])
            state_p.write_text(json.dumps({"defaultUserId": 5}), encoding="utf-8")
            mismatch = cascade_cli.execute_menu_targets(
                state_path=state_p,
                client_factory=lambda: self._fake_panel([
                    {"id": 7, "username": "default-user", "status": "ACTIVE", "shortUuid": "s7"},
                ], []),
            )
        self.assertIsNone(mismatch["defaultUserId"])
        self.assertIn("does not match", mismatch["defaultUserError"])

    def test_menu_cascade_add_grants_default_user_and_prints_reminder(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({
                "defaultUserId": 7,
                "nodes": [
                    {"uuid": "u-1", "name": "ru-1", "address": "127.0.0.1"},
                    {"uuid": "u-2", "name": "nl-1", "address": "198.51.100.20"},
                ],
            }), encoding="utf-8")
            targets = json.dumps({
                "defaultUserId": 7,
                "defaultUserError": None,
                "squads": [
                    {"uuid": "sq-mvp", "name": "Default MVP Squad"},
                    {"uuid": "sq-trunk", "name": "GoWave Cascade Trunk Squad (nl-1)"},
                ],
            })
            script = self._menu_script(state_p, targets)
            res = subprocess.run(
                ["bash", "-c", script],
                input="add\nru-1\nnl-1\n\n\n\n",
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Registered nodes:", res.stdout)
        self.assertIn("ru-1", res.stdout)
        self.assertIn("Applying Cascade ru-1 -> nl-1 (composition=cascade+direct-exit, recipient=default-user (7))", res.stdout)
        self.assertIn("CASCADE_ARGS:add --entry ru-1 --exit nl-1 --composition cascade+direct-exit --default-user-id 7", res.stdout)
        self.assertGreaterEqual(res.stdout.count("gowave-auto.sh cascade reapply"), 2)

    def test_menu_formats_squad_names_without_changing_choice_indices(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({
                "defaultUserId": 7,
                "nodes": [{"uuid": "u-1", "name": "ru-1"}, {"uuid": "u-2", "name": "nl-1"}],
            }), encoding="utf-8")
            targets = json.dumps({
                "defaultUserId": 7,
                "defaultUserError": None,
                "squads": [
                    {"uuid": "sq-team", "name": "Команда\nA\t|\x1b"},
                    {"uuid": "sq-mvp", "name": "Default MVP Squad"},
                ],
            })
            script = self._menu_script(state_p, targets)
            res = subprocess.run(
                ["bash", "-c", script],
                input="add\nru-1\nnl-1\nc1\n2\nn\n2\n",
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Client internal squads:", res.stdout)
        self.assertIn(r"  1) Команда\nA\t|\x1b" + "\n  2) Default MVP Squad\n", res.stdout)
        self.assertNotIn("\x1b", res.stdout)
        self.assertIn(
            "CASCADE_ARGS:add --entry ru-1 --exit nl-1 --id c1 --composition cascade-only --squad sq-mvp",
            res.stdout,
        )
        self.assertNotIn("--default-user-id", res.stdout)

    def test_menu_cascade_add_cancels_cleanly_and_refuses_ambiguous_default_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_p = Path(tmp) / "state.json"
            state_p.write_text(json.dumps({
                "defaultUserId": 7,
                "nodes": [{"uuid": "u-1", "name": "ru-1"}, {"uuid": "u-2", "name": "nl-1"}],
            }), encoding="utf-8")
            targets = json.dumps({
                "defaultUserId": 7, "defaultUserError": None,
                "squads": [{"uuid": "sq-mvp", "name": "Default MVP Squad"}],
            })
            res_cancel = subprocess.run(
                ["bash", "-c", self._menu_script(state_p, targets)],
                input="add\nru-1\nnl-1\n\n\nn\n0\n",
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
            ambiguous_targets = json.dumps({
                "defaultUserId": None,
                "defaultUserError": "Panel exposes more than one active default-user",
                "squads": [{"uuid": "sq-mvp", "name": "Default MVP Squad"}],
            })
            res_ambig = subprocess.run(
                ["bash", "-c", self._menu_script(state_p, ambiguous_targets)],
                input="add\nru-1\nnl-1\n\n\n",
                cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
            )
        self.assertEqual(res_cancel.returncode, 0, res_cancel.stderr)
        self.assertIn("cancelled", res_cancel.stdout)
        self.assertNotIn("CASCADE_ARGS:", res_cancel.stdout)
        self.assertNotEqual(res_ambig.returncode, 0)
        self.assertIn("Cannot activate the Cascade for default-user", res_ambig.stderr)
        self.assertNotIn("CASCADE_ARGS:", res_ambig.stdout)
        self.assertNotIn("Default MVP Squad", res_ambig.stdout)
