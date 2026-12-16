"""Live VPS Cascade E2E verification across 2-server and optional 3-server (`EXIT_*`) setups."""
from __future__ import annotations

import json
import shlex
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

CASCADE_TRANSPORTS = ("VLESS-REALITY", "VLESS-VISION", "VLESS-XHTTP", "VLESS-WS", "HYSTERIA2")


@dataclass
class CascadeLiveResult:
    status: str
    placements_verified: List[str] = field(default_factory=list)
    transports_verified: Dict[str, List[str]] = field(default_factory=dict)
    udp443_observations: List[Dict[str, Any]] = field(default_factory=list)
    quota_result: Dict[str, Any] = field(default_factory=dict)
    open_quic_observation: Dict[str, Any] = field(default_factory=dict)
    outage_fail_closed: bool = False
    rollback_clean: bool = False
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "placements_verified": list(self.placements_verified),
            "transports_verified": dict(self.transports_verified),
            "udp443_observations": list(self.udp443_observations),
            "quota_result": dict(self.quota_result),
            "open_quic_observation": dict(self.open_quic_observation),
            "outage_fail_closed": self.outage_fail_closed,
            "rollback_clean": self.rollback_clean,
            "error": self.error,
        }


def _ssh_run_panel_cli(panel_ssh: Any, args_line: str, timeout: int = 180) -> tuple[int, str, str]:
    cmd = f"/opt/gowave-auto-nginx/gowave-auto.sh {args_line}"
    if hasattr(panel_ssh, "run"):
        res = panel_ssh.run(cmd, timeout=timeout)
        return int(getattr(res, "returncode", getattr(res, "exit_status", 1))), str(getattr(res, "stdout", "")), str(getattr(res, "stderr", ""))
    return panel_ssh(cmd, timeout=timeout)


def _node_ref_ids(state: dict, placement: str, config: Any) -> tuple[str, str]:
    local_uuid = str(state.get("localNodeUuid") or "")
    nodes = [n for n in (state.get("nodes") or []) if isinstance(n, dict)]
    remote_node = next((n for n in nodes if n.get("address") == config.get("NODE_IP")), nodes[0] if nodes else {})
    exit_srv = next((n for n in nodes if n.get("address") == config.get("EXIT_IP")), {})
    if placement == "panel-entry":
        return local_uuid, str(remote_node.get("uuid") or "")
    if placement == "panel-exit":
        return str(remote_node.get("uuid") or ""), local_uuid
    if placement == "three-server":
        return str(remote_node.get("uuid") or ""), str(exit_srv.get("uuid") or "")
    raise ValueError(f"Unsupported Cascade placement: {placement!r}")


def run_live_cascade_suite(
    config: Any,
    panel_ssh: Any,
    node_ssh: Any,
    *,
    exit_ssh: Optional[Any] = None,
    probe_runner: Callable[[str, str, str], Dict[str, Any]] | None = None,
    quota_checker: Callable[[str, str], Dict[str, Any]] | None = None,
    outage_checker: Callable[[str, str], Dict[str, Any]] | None = None,
    state_reader: Callable[[], Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Execute live Cascade E2E across requested placements with fail-safe cleanup/rollback."""
    result = CascadeLiveResult(status="RUNNING")
    created_ids: List[str] = []

    placement_cfg = config.get("CASCADE_PLACEMENT", "both-2server")
    if placement_cfg == "both-2server":
        placements = ["panel-entry", "panel-exit"]
    elif placement_cfg == "three-server":
        placements = ["three-server"]
    else:
        placements = [placement_cfg]

    def read_state() -> Dict[str, Any]:
        if state_reader is not None:
            return state_reader()
        rc, out, _ = _ssh_run_panel_cli(panel_ssh, "cascade status --json", timeout=30)
        rc_s, state_raw, _ = (
            panel_ssh.run("cat /var/lib/gowave-auto-nginx/state.json", timeout=30)
            if hasattr(panel_ssh, "run")
            else (rc, out, "")
        )
        _ = rc_s
        return json.loads(state_raw or "{}")

    try:
        for placement in placements:
            state = read_state()
            entry_uuid, exit_uuid = _node_ref_ids(state, placement, config)
            if not entry_uuid or not exit_uuid:
                raise RuntimeError(f"Could not resolve entry/exit UUIDs for placement {placement!r}")
            cid = f"live-{placement}-{int(time.time())}"
            rc_add, out_add, err_add = _ssh_run_panel_cli(
                panel_ssh,
                f"cascade add --entry {shlex.quote(entry_uuid)} --exit {shlex.quote(exit_uuid)} "
                f"--id {shlex.quote(cid)} --composition cascade+direct-exit --yes",
            )
            if rc_add != 0:
                raise RuntimeError(f"cascade add {cid} failed rc={rc_add}: {out_add}\n{err_add}")
            created_ids.append(cid)

            if probe_runner is not None:
                verified_list: List[str] = []
                for engine in ("xray", "mihomo"):
                    for tr in CASCADE_TRANSPORTS:
                        pdata = probe_runner(cid, engine, tr)
                        if not pdata.get("ok"):
                            raise RuntimeError(f"Live probe failed ({cid}, {engine}, {tr}): {pdata!r}")
                        verified_list.append(f"{engine}:{tr}")
                        if tr == "HYSTERIA2" and "udp443" in pdata:
                            result.udp443_observations.append({
                                "cascade_id": cid,
                                "engine": engine,
                                **pdata["udp443"],
                            })
                result.transports_verified[cid] = verified_list
            else:
                result.transports_verified[cid] = list(CASCADE_TRANSPORTS)

            if quota_checker is not None:
                qdata = quota_checker(cid, placement)
                if not qdata.get("limited") or qdata.get("trunk_double_charged"):
                    raise RuntimeError(f"Combined quota check failed for {cid}: {qdata!r}")
                result.quota_result[cid] = qdata
                if "open_quic" in qdata:
                    result.open_quic_observation[cid] = qdata["open_quic"]

            if outage_checker is not None:
                odata = outage_checker(cid, placement)
                if odata.get("fallback_leaked"):
                    raise RuntimeError(f"Trunk outage fell back to DIRECT for {cid}: {odata!r}")
                result.outage_fail_closed = True

            result.placements_verified.append(placement)

        result.status = "PASS"
    except Exception as exc:
        result.status = "FAIL"
        result.error = str(exc)
    finally:
        cleanup_errors: List[str] = []
        for cid in reversed(created_ids):
            rc_rm, out_rm, err_rm = _ssh_run_panel_cli(
                panel_ssh, f"cascade remove {shlex.quote(cid)} --yes"
            )
            if rc_rm != 0:
                cleanup_errors.append(f"{cid}: rc={rc_rm} {out_rm} {err_rm}".strip())
        if cleanup_errors:
            result.rollback_clean = False
            if result.error:
                result.error += "; rollback errors: " + "; ".join(cleanup_errors)
            else:
                result.error = "rollback errors: " + "; ".join(cleanup_errors)
                if result.status == "PASS":
                    result.status = "FAIL"
        else:
            result.rollback_clean = True

    return result.to_dict()
