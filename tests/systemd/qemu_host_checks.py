#!/usr/bin/env python3
"""Host-side checks made outside the QEMU guest after a cold boot.

``subscriptions`` logs into the Panel through a forwarded loopback port, fetches
the served subscriptions through the shipped vhost using the fixture CA and
stores the payloads in a private directory; only statuses and digests leave the
process. ``traffic`` runs the real Xray client extracted from the guest image
over a captured ``xray-json`` subscription and requires the host echo fixture
to record every transfer with the matching digest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import panel_surface, traffic_probe  # noqa: E402


def _payload_digests(directory: Path) -> dict:
    digests = {}
    for path in sorted(directory.glob("*.payload")):
        digests[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def _note_login_url(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    if len(lines) < 2 or ": " not in lines[1]:
        raise SystemExit("credential note has no login URL line")
    return lines[1].partition(": ")[2]


def subscriptions_command(args: argparse.Namespace) -> int:
    payload_dir = Path(args.payload_dir)
    payload_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload_dir.chmod(0o700)
    credentials = Path(args.credentials)
    username, password = panel_surface.read_credentials(credentials, origin=_note_login_url(credentials))
    values, skipped = panel_surface.server_secret_values_and_skips(password)
    panel = panel_surface.Panel(args.panel_url)
    login = panel_surface.login(panel, username, password)
    facts = panel_surface.subscriptions(
        panel, payload_dir,
        edge_base=args.edge_base, ca_file=args.ca,
        secrets_to_scan=values, secrets_skipped=skipped,
    )
    representations = facts.get("representations") or {}
    expected_names = {name for name, _template, _agent in panel_surface.REPRESENTATIONS}
    digest_files = _payload_digests(payload_dir)
    payloads_complete = (
        set(digest_files) == {f"{name}.payload" for name in expected_names}
        and all((payload_dir / f"{name}.payload").stat().st_size > 0 for name in expected_names)
    )
    edge_ok = (
        set(representations) == expected_names
        and len(representations) == len(panel_surface.REPRESENTATIONS)
        and payloads_complete
        and facts.get("secret_skipped") == 0
        and all(
            record.get("status") == 200
            and record.get("edge_status") == 200
            and record.get("edge_identical") is True
            and record.get("secret_hits") == 0
            for record in representations.values()
        )
    )
    result = {
        "login_status": login.get("status"),
        "token_present": login.get("token_present"),
        "short_uuid_length": facts.get("short_uuid_length"),
        "representation_count": len(representations),
        "representation_names": sorted(representations),
        "secret_skipped": facts.get("secret_skipped"),
        "representations_ok": edge_ok,
        "credential_digest": facts.get("credential_digest"),
        "payload_digests": digest_files,
    }
    if args.result:
        Path(args.result).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["login_status"] == 200 and result["token_present"] and edge_ok else 1


def _save_failure(args: argparse.Namespace, report: dict) -> None:
    if not args.failure_report:
        return
    path = Path(args.failure_report)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
            json.dump(report, stream, sort_keys=True)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        os.replace(stream.name, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"QEMU evidence unavailable: {type(exc).__name__}", file=sys.stderr)


def traffic_command(args: argparse.Namespace) -> int:
    traffic_probe.XRAY_BINARY = args.xray
    started = time.monotonic()
    report = {"phase": args.phase, "distribution": args.distribution, "network": "hysteria",
              "stage": "client", "endpoint": "unknown", "http_status": None}
    with tempfile.TemporaryDirectory(prefix="qemu-xray-") as directory:
        workdir = Path(directory)
        workdir.chmod(0o700)
        try:
            controls = []
            transfers = traffic_probe.xray_transfers(
                args.payload_dir, args.ca, args.destination, workdir, timeout=90, controls=controls,
                match=lambda label: label.get("network") == "hysteria",
            )
            report["stage"] = "endpoint_diagnostics"
            diagnostics = traffic_probe.echo_diagnostics(args.destination)
            report['control_attempts'] = len(controls)
            delivered_controls = [item for item in controls if item.get('delivered') is True]
            expected_labels = sorted((item.get('server'), item.get('network'), item.get('security'))
                                     for item in transfers)
            control_labels = sorted((item.get('server'), item.get('network'), item.get('security'))
                                    for item in delivered_controls)
            if len(delivered_controls) != len(transfers) or control_labels != expected_labels:
                raise AssertionError('Нет подтверждения готовности каждого пути')
            expected_source = args.destination.rsplit(':', 1)[0]
            expected_source_sha256 = hashlib.sha256(expected_source.encode()).hexdigest()
            for item in transfers:
                if item.get('source_ip') != expected_source:
                    raise AssertionError('Выход трафика не с ожидаемого адреса ноды')
            for item in controls:
                if item.get('delivered') and item.get('source_sha256') != expected_source_sha256:
                    raise AssertionError('Контроль вышел не с ожидаемого адреса ноды')
            used = set()
            for item in [*controls, *transfers]:
                token = item['request_id']
                seen = [event for event in diagnostics['requests'] if event.get('request_id') == token]
                hits = len(seen)
                denied = any(event.get('request_id') == token for event in diagnostics['denied'])
                if token in used or denied or hits != int(item['delivered']):
                    raise AssertionError('Несогласованные записи получателя')
                if any(event.get('source_ip') != expected_source for event in seen):
                    raise AssertionError('Запись получателя пришла не с ожидаемого адреса ноды')
                used.add(token)
        except (SystemExit, Exception) as exc:
            report["elapsed_ms"] = round((time.monotonic() - started) * 1000)
            if isinstance(exc, traffic_probe.TransferFailure):
                report.update(stage="transfer", http_status=exc.status,
                              closed_pipe="read/write on closed pipe" in str(exc),
                              request_sha256=hashlib.sha256(exc.request_id.encode()).hexdigest())
                transfer_observation = getattr(exc, "diagnostic", {}).get("transfer") or {}
                report["response"] = {
                    key: transfer_observation[key] for key in (
                        "response_bytes", "response_sha256", "content_type", "http_server", "body_markers")
                    if key in transfer_observation
                }
                try:
                    observed = traffic_probe.echo_diagnostics(args.destination, timeout=3)
                    for log in ("requests", "denied"):
                        if any(event["request_id"] == exc.request_id for event in observed[log]):
                            report["endpoint"] = "recorded" if log == "requests" else "denied"
                            break
                    else:
                        report["endpoint"] = "not_recorded"
                except (SystemExit, Exception):
                    report["endpoint"] = "unavailable"
            else:
                attempts = getattr(exc, "diagnostic", {}).get("attempts") or []
                if attempts:
                    report.update(stage="readiness", attempts=len(attempts),
                                  attempt_statuses={str(code): sum(item.get("status") == code for item in attempts)
                                                    for code in sorted({item.get("status") for item in attempts},
                                                                       key=str)},
                                  attempt_bytes=sorted({item["response_bytes"] for item in attempts
                                                        if isinstance(item.get("response_bytes"), int)})[:8],
                                  http_status=attempts[-1].get("status"),
                                  attempt_bodies=sorted({marker for item in attempts
                                                         for marker in (item.get("body_markers") or [])})[:12])
            _save_failure(args, report)
            raise
    recorded = {
        str(event.get("request_id") or "")
        for event in diagnostics.get("requests") or []
        if isinstance(event, dict)
    }
    delivered = [
        item for item in transfers
        if item.get("delivered") is True
        and item.get("status") == 200
        and item.get("request_id_match") is True
        and item.get("body_match") is True
    ]
    missing = sorted(item.get("request_id") for item in transfers if item.get("request_id") not in recorded)
    result = {
        "control_attempts": len(controls),
        "profile_count": len(transfers),
        "delivered_count": len(delivered),
        "missing_request_ids": len(missing),
        "networks": sorted({str(item.get("network")) for item in transfers if item.get("network")}),
        "selected_network": "hysteria",
        "securities": sorted({str(item.get("security")) for item in transfers if item.get("security")}),
        "source_ips": sorted({str(item.get("source_ip")) for item in transfers if item.get("source_ip")}),
    }
    if args.result:
        Path(args.result).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    if transfers and len(delivered) == len(transfers) and not missing:
        return 0
    report.update(stage="verification", profile_count=len(transfers), delivered_count=len(delivered),
                  missing_request_ids=len(missing), elapsed_ms=round((time.monotonic() - started) * 1000))
    _save_failure(args, report)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    subs = commands.add_parser("subscriptions")
    subs.add_argument("--panel-url", required=True)
    subs.add_argument("--credentials", required=True)
    subs.add_argument("--edge-base", required=True)
    subs.add_argument("--ca", required=True)
    subs.add_argument("--payload-dir", required=True)
    subs.add_argument("--result", default="")
    subs.set_defaults(handler=subscriptions_command)
    traffic = commands.add_parser("traffic")
    traffic.add_argument("--payload-dir", required=True)
    traffic.add_argument("--ca", required=True)
    traffic.add_argument("--xray", required=True)
    traffic.add_argument("--destination", required=True)
    traffic.add_argument("--result", default="")
    traffic.add_argument("--phase", choices=("install", "restored"))
    traffic.add_argument("--distribution", choices=("debian-12", "debian-13", "ubuntu-24.04", "ubuntu-26.04"))
    traffic.add_argument("--failure-report")
    traffic.set_defaults(handler=traffic_command)
    args = parser.parse_args()
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
