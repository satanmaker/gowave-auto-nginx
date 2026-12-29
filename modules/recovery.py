#!/usr/bin/env python3
"""Crash recovery journal manager, SQLite online backup staging, and snapshot lifecycle.
Adheres to Decision 5 of design.md and Section 9 tasks.
"""
import json
import os
from datetime import datetime
import math
from pathlib import Path
import shutil
import stat
import sqlite3
import subprocess
import sys
import time
import tempfile

VALID_OPS = {
    "provision",
    "node_add",
    "update",
    "channel_switch",
    "restore",
    "server_routing",
    "server_dns",
    "cascade_add",
    "cascade_remove",
    "cascade_reapply",
    "component_update",
}
CASCADE_OPS = ("cascade_add", "cascade_remove", "cascade_reapply")
OP_ALLOWED_STATES = {
    "provision": {
        "PROVISION_PREPARED", "PROVISION_APPLYING", "PROVISION_VERIFYING",
        "PROVISION_COMMITTED", "PROVISION_ROLLBACK_REQUIRED", "PROVISION_ROLLED_BACK",
    },
    "node_add": {
        "NODE_ADD_PREPARED", "NODE_ADD_APPLYING", "NODE_ADD_VERIFYING",
        "NODE_ADD_COMMITTED", "NODE_ADD_ROLLBACK_REQUIRED", "NODE_ADD_ROLLED_BACK",
    },
    "server_routing": {
        "SERVER_ROUTING_PREPARED", "SERVER_ROUTING_APPLYING", "SERVER_ROUTING_VERIFYING",
        "SERVER_ROUTING_COMMITTED", "SERVER_ROUTING_ROLLBACK_REQUIRED", "SERVER_ROUTING_ROLLED_BACK",
    },
    "server_dns": {
        "SERVER_DNS_PREPARED", "SERVER_DNS_APPLYING", "SERVER_DNS_VERIFYING",
        "SERVER_DNS_COMMITTED", "SERVER_DNS_ROLLBACK_REQUIRED", "SERVER_DNS_ROLLED_BACK",
    },
    "cascade_add": {
        "CASCADE_ADD_PREPARED", "CASCADE_ADD_APPLYING", "CASCADE_ADD_VERIFYING",
        "CASCADE_ADD_COMMITTED", "CASCADE_ADD_ROLLBACK_REQUIRED", "CASCADE_ADD_ROLLED_BACK",
    },
    "cascade_remove": {
        "CASCADE_REMOVE_PREPARED", "CASCADE_REMOVE_APPLYING", "CASCADE_REMOVE_VERIFYING",
        "CASCADE_REMOVE_COMMITTED", "CASCADE_REMOVE_ROLLBACK_REQUIRED", "CASCADE_REMOVE_ROLLED_BACK",
    },
    "cascade_reapply": {
        "CASCADE_REAPPLY_PREPARED", "CASCADE_REAPPLY_APPLYING", "CASCADE_REAPPLY_VERIFYING",
        "CASCADE_REAPPLY_COMMITTED", "CASCADE_REAPPLY_ROLLBACK_REQUIRED", "CASCADE_REAPPLY_ROLLED_BACK",
    },
    "component_update": {
        "COMPONENT_UPDATE_PREPARED", "COMPONENT_UPDATE_APPLYING", "COMPONENT_UPDATE_VERIFYING",
        "COMPONENT_UPDATE_COMMITTED", "COMPONENT_UPDATE_ROLLBACK_REQUIRED", "COMPONENT_UPDATE_ROLLED_BACK",
    },
    "update": {"PREPARED", "APPLYING", "VERIFYING", "COMMITTED", "ROLLBACK_REQUIRED", "ROLLED_BACK"},
    "restore": {"PREPARED", "APPLYING", "VERIFYING", "COMMITTED", "ROLLBACK_REQUIRED", "ROLLED_BACK"},
    "channel_switch": {"PREPARED", "APPLYING", "VERIFYING", "COMMITTED", "ROLLBACK_REQUIRED", "ROLLED_BACK"},
}
VALID_STATES = {st for states in OP_ALLOWED_STATES.values() for st in states}
TERMINAL_STATES = {
    "PROVISION_COMMITTED", "PROVISION_ROLLED_BACK",
    "NODE_ADD_COMMITTED", "NODE_ADD_ROLLED_BACK",
    "SERVER_ROUTING_COMMITTED", "SERVER_ROUTING_ROLLED_BACK",
    "SERVER_DNS_COMMITTED", "SERVER_DNS_ROLLED_BACK",
    "CASCADE_ADD_COMMITTED", "CASCADE_ADD_ROLLED_BACK",
    "CASCADE_REMOVE_COMMITTED", "CASCADE_REMOVE_ROLLED_BACK",
    "CASCADE_REAPPLY_COMMITTED", "CASCADE_REAPPLY_ROLLED_BACK",
    "COMPONENT_UPDATE_COMMITTED", "COMPONENT_UPDATE_ROLLED_BACK",
    "COMMITTED", "ROLLED_BACK",
}


class JournalValidationError(Exception):
    pass


def load_journal_file(journal_path):
    """Load a regular recovery journal without following symlinks or blocking on special files."""
    fd = os.open(
        str(journal_path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("recovery journal is not a regular file")
        return json.load(stream)


def validate_journal(journal_data):
    """Strict JSON schema validation for journal.json before any recovery action."""
    if not isinstance(journal_data, dict):
        raise JournalValidationError("journal.json root must be a JSON object")

    for field in ("op", "state", "timestamp"):
        if field not in journal_data:
            raise JournalValidationError(f"Missing required journal field: {field}")

    op = journal_data["op"]
    state = journal_data["state"]
    if not isinstance(op, str) or not isinstance(state, str):
        raise JournalValidationError("Journal op and state must be strings")
    if op not in OP_ALLOWED_STATES:
        raise JournalValidationError(f"Invalid operation in journal: {op}")
    if state not in OP_ALLOWED_STATES[op]:
        raise JournalValidationError(f"Invalid state '{state}' for operation '{op}'")

    ts = journal_data["timestamp"]
    if isinstance(ts, str):
        try:
            parsed_ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if parsed_ts.tzinfo is None:
                raise ValueError("timestamp must include a timezone")
        except ValueError as exc:
            raise JournalValidationError(f"Invalid ISO-8601 timestamp in journal: {ts}") from exc
    elif isinstance(ts, (int, float)) and not isinstance(ts, bool):
        if not math.isfinite(ts) or ts <= 0:
            raise JournalValidationError(f"Invalid numeric timestamp in journal: {ts}")
    else:
        raise JournalValidationError(f"Invalid timestamp in journal: {ts}")

    if op in ("provision", "node_add", *CASCADE_OPS) and "entities" in journal_data:
        entities = journal_data["entities"]
        if not isinstance(entities, (dict, list)):
            raise JournalValidationError("Provisioning entities must be a list or a legacy object")
        if isinstance(entities, list):
            for index, item in enumerate(entities):
                if not isinstance(item, dict):
                    raise JournalValidationError(f"Invalid entity entry at index {index}")
                if item.get("type") not in {"profile", "node", "squad", "host", "user", "token", "template"}:
                    raise JournalValidationError(f"Unsupported entity type at index {index}")
                if item.get("action") not in {"created", "updated", "adopted", "pending_create"}:
                    raise JournalValidationError(f"Unsupported entity action at index {index}")
                if item["action"] == "pending_create":
                    if set(item) != {"type", "action"}:
                        raise JournalValidationError(f"Pending create entry has unexpected fields at index {index}")
                    continue
                if not isinstance(item.get("uuid"), str) or not item["uuid"].strip():
                    raise JournalValidationError(f"Missing entity UUID at index {index}")
                if item["action"] == "updated":
                    before = item.get("before")
                    if not isinstance(before, dict) or not before:
                        raise JournalValidationError(f"Missing rollback snapshot for updated entity at index {index}")
                    required_before = {
                        "profile": {"name", "config"},
                        "node": {"name", "address", "port", "configProfile"},
                        "squad": {"name", "inbounds"},
                        # A user's only journalled update is joining a squad, so the
                        # before-image is the squad list that attach is reversed against.
                        "user": {"activeInternalSquads"},
                        "host": {
                            "inbound", "nodes", "remark", "address", "port", "sni",
                            "path", "host", "alpn", "fingerprint", "securityLayer",
                            "internalSquads", "isDisabled",
                        },
                        # A template row is restored by its type and the content it
                        # carried; both content keys are recorded, empty when the row
                        # does not use them, so the PATCH puts back the same shape.
                        "template": {"templateType", "templateJson", "encodedTemplateYaml"},
                    }.get(item["type"])
                    if item['type'] == 'node' and set(before) == {'countryCode'}:
                        if not isinstance(before['countryCode'], str):
                            raise JournalValidationError('Invalid node country snapshot')
                        continue
                    if required_before is None or not required_before.issubset(before):
                        raise JournalValidationError(f"Incomplete rollback before-image for {item['type']} at index {index}")

    if op in ("update", "restore", "channel_switch") and state in {
        "APPLYING", "VERIFYING", "ROLLBACK_REQUIRED"
    }:
        snapshot_dir = journal_data.get("snapshot_dir")
        if not isinstance(snapshot_dir, str) or not snapshot_dir.startswith("/"):
            raise JournalValidationError(f"Missing absolute recovery snapshot path for state {state}")

    if op in ("server_routing", "server_dns"):
        prefix = op.upper()
        if state in {
            f"{prefix}_PREPARED",
            f"{prefix}_APPLYING",
            f"{prefix}_VERIFYING",
            f"{prefix}_ROLLBACK_REQUIRED",
        }:
            snapshot_dir = journal_data.get("snapshot_dir")
            if not isinstance(snapshot_dir, str) or not snapshot_dir.startswith("/"):
                raise JournalValidationError(f"Missing absolute recovery snapshot path for state {state}")
        for field in ("node_uuid", "profile_uuid"):
            if field in journal_data:
                val = journal_data[field]
                if not isinstance(val, str) or not val.strip():
                    raise JournalValidationError(f"Invalid {field} in {op} journal")
        if "is_local" in journal_data and not isinstance(journal_data["is_local"], bool):
            raise JournalValidationError(f"Invalid is_local flag in {op} journal")
        if "rollback_sides" in journal_data:
            sides = journal_data["rollback_sides"]
            if not isinstance(sides, dict):
                raise JournalValidationError("rollback_sides must be an object")
            for side_key in ("node", "api"):
                if side_key in sides and sides[side_key] not in {"ROLLED_BACK", "PENDING", "INCOMPLETE"}:
                    raise JournalValidationError(f"Invalid rollback_sides[{side_key}] status: {sides[side_key]!r}")

    if op in CASCADE_OPS:
        prefix = op.upper()
        if state in {
            f"{prefix}_PREPARED",
            f"{prefix}_APPLYING",
            f"{prefix}_VERIFYING",
            f"{prefix}_ROLLBACK_REQUIRED",
        }:
            snapshot_dir = journal_data.get("snapshot_dir")
            if not isinstance(snapshot_dir, str) or not snapshot_dir.startswith("/"):
                raise JournalValidationError(f"Missing absolute recovery snapshot path for state {state}")
        for field in ("cascade_id", "entry_node_uuid", "exit_node_uuid"):
            if field in journal_data:
                val = journal_data[field]
                if not isinstance(val, str) or not val.strip():
                    raise JournalValidationError(f"Invalid {field} in {op} journal")
        if "rollback_sides" in journal_data:
            sides = journal_data["rollback_sides"]
            if not isinstance(sides, dict):
                raise JournalValidationError("rollback_sides must be an object")
            for side_key in ("api", "state", "node"):
                if side_key in sides and sides[side_key] not in {"ROLLED_BACK", "PENDING", "INCOMPLETE"}:
                    raise JournalValidationError(f"Invalid rollback_sides[{side_key}] status: {sides[side_key]!r}")

    if op == "component_update":
        if state in {
            "COMPONENT_UPDATE_PREPARED",
            "COMPONENT_UPDATE_APPLYING",
            "COMPONENT_UPDATE_VERIFYING",
            "COMPONENT_UPDATE_ROLLBACK_REQUIRED",
        }:
            snapshot_dir = journal_data.get("snapshot_dir")
            if snapshot_dir is not None and snapshot_dir != "":
                if not isinstance(snapshot_dir, str) or not snapshot_dir.startswith("/"):
                    raise JournalValidationError(f"Invalid recovery snapshot path for state {state}")
        for field in ("component", "target", "from_version", "to_version"):
            if field in journal_data:
                val = journal_data[field]
                if not isinstance(val, str) or not val.strip():
                    raise JournalValidationError(f"Invalid {field} in component_update journal")

    if "transaction_id" in journal_data:
        tid = journal_data["transaction_id"]
        if not isinstance(tid, str) or not tid.strip():
            raise JournalValidationError(f"Invalid transaction_id in journal: {tid}")

    return True


def is_journal_incomplete(journal_path):
    """Return `(incomplete, journal_data, reason)` without masking unreadable journals."""
    path = Path(journal_path)
    if not os.path.lexists(path):
        return False, None, ""
    if os.path.islink(path):
        return True, None, f"Recovery journal is a symlink: {path}"
    try:
        data = load_journal_file(str(path))
        validate_journal(data)
    except Exception as exc:
        return True, None, f"Recovery journal at {path} is unreadable or invalid ({type(exc).__name__})"
    state = data.get("state", "")
    if state in TERMINAL_STATES:
        sides = data.get("rollback_sides")
        if isinstance(sides, dict) and any(v != "ROLLED_BACK" for v in sides.values()):
            return True, data, f"Incomplete {data.get('op')} rollback_sides in state {state}"
        return False, data, ""
    return True, data, f"Incomplete {data.get('op')} transaction in state {state}"


def write_journal_atomically(journal_path, journal_data):
    validate_journal(journal_data)
    path = Path(journal_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f"{path.name}.tmp"

    # The journal contains rollback before-images (including private config
    # material); create it as 0600 before writing and never follow a pre-planted
    # temporary symlink.
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(journal_data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())

    os.replace(tmp_path, path)

    dir_fd = os.open(str(path.parent), os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


ROLLBACK_SIDES = ("ROLLED_BACK", "INCOMPLETE")
SERVER_ROUTING_ROLLBACK_SIDES = ("ROLLED_BACK", "PENDING", "INCOMPLETE")


def record_rollback_sides(journal_path, node_status, api_status, *, state_status=None):
    """Record multi-side compensation outcomes without hiding an incomplete side behind a green one."""
    data = load_journal_file(journal_path)
    validate_journal(data)
    op = data["op"]
    if op not in ("provision", "node_add", "server_routing", "server_dns", *CASCADE_OPS):
        raise JournalValidationError(f"Refusing a rollback outcome for operation: {op}")
    if api_status not in ROLLBACK_SIDES:
        raise JournalValidationError(f"Invalid Panel API rollback status: {api_status}")
    committed_states = {
        "PROVISION_COMMITTED",
        "NODE_ADD_COMMITTED",
        "SERVER_ROUTING_COMMITTED",
        "SERVER_DNS_COMMITTED",
        "CASCADE_ADD_COMMITTED",
        "CASCADE_REMOVE_COMMITTED",
        "CASCADE_REAPPLY_COMMITTED",
    }
    if data["state"] in committed_states:
        raise JournalValidationError("Refusing to rewrite a committed transaction as a rollback")

    if op in CASCADE_OPS:
        eff_state = state_status if state_status is not None else node_status
        if eff_state not in SERVER_ROUTING_ROLLBACK_SIDES:
            raise JournalValidationError(f"Invalid state rollback status: {eff_state}")
        sides = {"api": api_status, "state": eff_state}
        if state_status is not None and node_status is not None:
            if node_status not in SERVER_ROUTING_ROLLBACK_SIDES:
                raise JournalValidationError(f"Invalid Node rollback status: {node_status}")
            sides["node"] = node_status
        verified = all(v == "ROLLED_BACK" for v in sides.values())
        data["rollback_sides"] = sides
        data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        prefix = op.upper()
        data["state"] = f"{prefix}_ROLLED_BACK" if verified else f"{prefix}_ROLLBACK_REQUIRED"
        if verified:
            data.pop("rollback_errors", None)
        write_journal_atomically(journal_path, data)
        return verified

    allowed_node_sides = SERVER_ROUTING_ROLLBACK_SIDES if op in ("server_routing", "server_dns") else ROLLBACK_SIDES
    if node_status not in allowed_node_sides:
        raise JournalValidationError(f"Invalid Node rollback status: {node_status}")

    verified = node_status == "ROLLED_BACK" and api_status == "ROLLED_BACK"
    data["rollback_sides"] = {"node": node_status, "api": api_status}
    data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if verified:
        if op == "provision":
            data["state"] = "PROVISION_ROLLED_BACK"
        elif op == "node_add":
            data["state"] = "NODE_ADD_ROLLED_BACK"
        elif op == "server_dns":
            data["state"] = "SERVER_DNS_ROLLED_BACK"
        else:
            data["state"] = "SERVER_ROUTING_ROLLED_BACK"
        data.pop("rollback_errors", None)
    else:
        if op == "provision":
            data["state"] = "PROVISION_ROLLBACK_REQUIRED"
        elif op == "node_add":
            data["state"] = "NODE_ADD_ROLLBACK_REQUIRED"
        elif op == "server_dns":
            data["state"] = "SERVER_DNS_ROLLBACK_REQUIRED"
        else:
            data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
    write_journal_atomically(journal_path, data)
    return verified


def prune_snapshots(recovery_dir, max_snapshots=3, max_bytes=5 * 1024 * 1024 * 1024, journal_path=None):
    """Enforce retention: keep last 3 snapshots and 5 GB ceiling, never deleting active incomplete snapshots."""
    rdir = Path(recovery_dir)
    if not rdir.exists():
        return

    active_snap = None
    jpath = Path(journal_path) if journal_path else (rdir / "journal.json")
    incomplete, jdata, _ = is_journal_incomplete(jpath)
    if incomplete:
        if jdata is None:
            # Corrupt/unreadable journal: keep all recovery snapshots intact.
            return
        raw_snap = jdata.get("snapshot_dir")
        if isinstance(raw_snap, str) and raw_snap:
            active_snap = Path(raw_snap).resolve()

    # Find snapshot directories (e.g. update-*, restore-*, pre-channel-switch-*, server-routing-*)
    snapshots = []
    for item in rdir.iterdir():
        if item.is_dir() and (
            item.name.startswith("update-")
            or item.name.startswith("restore-")
            or item.name.startswith("pre-channel-")
            or item.name.startswith("server-routing-")
            or item.name.startswith("server-dns-")
            or item.name.startswith("cascade-")
            or item.name.startswith("component-update-")
        ):
            if active_snap is not None and item.resolve() == active_snap:
                continue
            try:
                size = sum(f.stat().st_size for f in item.rglob("*") if f.is_file())
                snapshots.append((item.stat().st_mtime, size, item))
            except Exception:
                pass

    # Sort newest first
    snapshots.sort(key=lambda x: x[0], reverse=True)

    # 1. Retain at most max_snapshots
    to_delete = snapshots[max_snapshots:]
    retained = snapshots[:max_snapshots]

    # 2. Check total size ceiling
    current_size = sum(x[1] for x in retained)
    while current_size > max_bytes and len(retained) > 1:
        oldest = retained.pop()
        to_delete.append(oldest)
        current_size -= oldest[1]

    for _, _, item in to_delete:
        try:
            shutil.rmtree(item)
        except Exception as e:
            print(f"Warning: Failed to prune snapshot {item}: {e}", file=sys.stderr)


_SQLITE_PREFLIGHT_SCRIPT = """\
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], timeout=5.0)
try:
    cur = conn.cursor()
    cur.execute("PRAGMA busy_timeout = 5000;")
    integrity = cur.execute("PRAGMA integrity_check;").fetchall()
    if not integrity or integrity[0][0] != "ok":
        raise SystemExit(f"SQLite preflight integrity check failed: {integrity}")
    cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
finally:
    conn.close()
"""


def _service_user_exists(name):
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except (ImportError, KeyError):
        return False


def sqlite_preflight_checkpoint(db_path, gowave_user=None):
    """Run the integrity check and WAL checkpoint with write access to the database.

    SQLite opens the file with O_CREAT, which the kernel refuses for another
    user's file inside a sticky directory while fs.protected_regular is set
    (the Debian/Ubuntu default). When running as root against the service
    database, the preflight must therefore run under the service account.
    """
    if gowave_user and _service_user_exists(gowave_user):
        result = subprocess.run(
            ["runuser", "-u", gowave_user, "--", "python3", "-c",
             _SQLITE_PREFLIGHT_SCRIPT, str(db_path)],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip() or "unknown error"
            raise ValueError(f"SQLite preflight integrity check failed: {detail}")
        return

    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA busy_timeout = 5000;")
        integrity = cur.execute("PRAGMA integrity_check;").fetchall()
        if not integrity or integrity[0][0] != "ok":
            raise ValueError(f"SQLite preflight integrity check failed: {integrity}")

        # Checkpoint WAL
        cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()


def sqlite_online_backup(db_path, backup_dest, gowave_user="gowave"):
    """Preflight integrity check, WAL checkpoint, and staged SQLite Online Backup."""
    db_file = Path(db_path)
    dest_file = Path(backup_dest)
    dest_file.parent.mkdir(parents=True, exist_ok=True)

    if not db_file.exists():
        raise FileNotFoundError(f"Database {db_path} not found")

    is_root = os.geteuid() == 0
    # The service account is what the staged copy is handed to and what runs the
    # online backup, but a host that has no such account yet — a fresh host, or a
    # testbed — still has to produce a restorable archive. The preflight above
    # already makes this distinction; this is the same one.
    service_user = gowave_user if (is_root and _service_user_exists(gowave_user)) else None
    sqlite_preflight_checkpoint(db_file, service_user)

    # Staged backup into pre-created file
    # Use a unique staging file; timestamp-only names collide for concurrent backups.
    fd, staged_name = tempfile.mkstemp(prefix=".backup-", suffix=".db", dir=str(db_file.parent))
    os.close(fd)
    staged_file = Path(staged_name)

    try:
        if service_user:
            # The service user performs the SQLite Online Backup, but all paths
            # are passed as argv rather than interpolated into a shell command.
            subprocess.run(["chown", f"{service_user}:{service_user}", str(staged_file)], check=True)
            os.chmod(str(staged_file), 0o640)
            backup_script = (
                "import sqlite3, sys\n"
                "source = sqlite3.connect(sys.argv[1], timeout=5.0)\n"
                "destination = sqlite3.connect(sys.argv[2], timeout=5.0)\n"
                "try:\n"
                "    source.backup(destination)\n"
                "finally:\n"
                "    destination.close()\n"
                "    source.close()\n"
            )
            subprocess.run(
                ["runuser", "-u", service_user, "--", "python3", "-c",
                 backup_script, str(db_file), str(staged_file)],
                check=True,
            )
        else:
            # Non-root, or a root host without the service account: the copy is
            # taken in this process and the archive mode is set below.
            if is_root:
                os.chmod(str(staged_file), 0o600)
            bconn = sqlite3.connect(str(staged_file))
            try:
                src_conn = sqlite3.connect(str(db_file))
                try:
                    src_conn.backup(bconn)
                finally:
                    src_conn.close()
            finally:
                bconn.close()

        shutil.move(str(staged_file), str(dest_file))
        os.chmod(str(dest_file), 0o600)
    finally:
        try:
            staged_file.unlink()
        except FileNotFoundError:
            pass

    # Verify integrity of destination copy
    dest_conn = sqlite3.connect(str(dest_file))
    try:
        dest_check = dest_conn.execute("PRAGMA integrity_check;").fetchall()
        if not dest_check or dest_check[0][0] != "ok":
            raise ValueError(f"Backup copy integrity check failed: {dest_check}")
    finally:
        dest_conn.close()

    return True


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--validate-journal":
        data = load_journal_file(sys.argv[2])
        validate_journal(data)
        print("Journal valid.")
    else:
        print("Recovery module loaded.")
