#!/usr/bin/env python3
"""Observable RFC 8484 HTTPS DoH fixture for Podman E2E acceptance suites.

Runs one or more real TLS HTTPS listeners in a single process (each bound to its
configured address/port with its own leaf certificate — either signed by the run
fixture CA for trusted IP-SAN / domain-SAN endpoints, or self-signed for TLS
verification failure tests).

Answers A and AAAA queries using a dynamically reloaded DoH zone JSON file
merged over the topology's base DNS zone JSON file, and logs every incoming
wire query to an append-only JSONL trail with fsync.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

TYPE_A = 1
TYPE_AAAA = 28
QTYPE_NAMES = {TYPE_A: "A", TYPE_AAAA: "AAAA"}

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4


class QueryLog:
    """Thread-safe append-only JSONL query log."""

    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self._lock = threading.Lock()

    def write(self, event: Dict[str, Any]) -> None:
        if self.path is None:
            return
        line = json.dumps(event, sort_keys=True)
        with self._lock:
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                print(f"doh-fixture: log write failed ({exc})", file=sys.stderr, flush=True)


class DynamicDohZone:
    """Combines base topology zone.json and DoH-specific group overrides/behaviors."""

    def __init__(self, doh_zone_path: Path, base_zone_path: Optional[Path] = None) -> None:
        self.doh_zone_path = doh_zone_path
        self.base_zone_path = base_zone_path
        self._lock = threading.Lock()
        self._doh_stamp: Tuple[float, int] = (-1.0, -1)
        self._base_stamp: Tuple[float, int] = (-1.0, -1)
        self._doh_data: Dict[str, Any] = {}
        self._base_data: Dict[str, Any] = {}
        self._reload()

    def _reload_one(self, path: Optional[Path], prev_stamp: Tuple[float, int], prev_data: Dict[str, Any]):
        if path is None:
            return prev_stamp, prev_data
        try:
            st = path.stat()
        except FileNotFoundError:
            return (-1.0, -1), {}
        stamp = (st.st_mtime, st.st_size)
        if stamp == prev_stamp:
            return prev_stamp, prev_data
        try:
            parsed = json.loads(path.read_text(encoding="utf-8") or "{}")
            return stamp, (parsed if isinstance(parsed, dict) else {})
        except (OSError, ValueError):
            return prev_stamp, prev_data

    def _reload(self) -> None:
        with self._lock:
            self._doh_stamp, self._doh_data = self._reload_one(
                self.doh_zone_path, self._doh_stamp, self._doh_data
            )
            self._base_stamp, self._base_data = self._reload_one(
                self.base_zone_path, self._base_stamp, self._base_data
            )

    def lookup(self, listener_id: str, group: str, qname: str, qtype: int) -> Tuple[str, int, List[str], int]:
        """Return `(action, rcode, answers, ttl)` where action is `'answer'` or `'drop'`."""
        self._reload()
        with self._lock:
            doh = dict(self._doh_data)
            base = dict(self._base_data)

        behaviors = doh.get("behaviors") if isinstance(doh.get("behaviors"), dict) else {}
        mode = str(behaviors.get(listener_id) or behaviors.get(group) or "answer").strip().lower()
        if mode == "drop":
            return "drop", RCODE_SERVFAIL, [], 0
        if mode == "servfail":
            return "answer", RCODE_SERVFAIL, [], 0
        if mode == "nxdomain":
            return "answer", RCODE_NXDOMAIN, [], int(doh.get("ttl", 30))

        default_ttl = int(doh.get("ttl", base.get("ttl", 30)))
        group_ttls = doh.get("group_ttls") if isinstance(doh.get("group_ttls"), dict) else {}
        ttl = int(group_ttls.get(group, default_ttl))

        records: Dict[str, Any] = {}
        base_records = base.get("records") if isinstance(base.get("records"), dict) else {}
        records.update(base_records)
        global_records = doh.get("records") if isinstance(doh.get("records"), dict) else {}
        records.update(global_records)
        group_map = doh.get("group_records") if isinstance(doh.get("group_records"), dict) else {}
        group_records = group_map.get(group) if isinstance(group_map.get(group), dict) else {}
        records.update(group_records)
        listener_map = doh.get("listener_records") if isinstance(doh.get("listener_records"), dict) else {}
        listener_records = listener_map.get(listener_id) if isinstance(listener_map.get(listener_id), dict) else {}
        records.update(listener_records)

        key = qname.rstrip(".").lower()
        entry = records.get(key)
        if entry is None:
            # Optional suffix wildcard lookup (e.g. "*.ru")
            labels = key.split(".")
            for idx in range(1, len(labels)):
                wild = "*." + ".".join(labels[idx:])
                if wild in records:
                    entry = records[wild]
                    break
        if not isinstance(entry, dict):
            return "answer", RCODE_NXDOMAIN, [], ttl

        rec_ttl = int(entry.get("ttl", ttl))
        qtype_name = QTYPE_NAMES.get(qtype)
        if qtype_name is None:
            return "answer", RCODE_NOERROR, [], rec_ttl
        answers = [str(v) for v in (entry.get(qtype_name) or []) if str(v).strip()]
        return "answer", RCODE_NOERROR, answers, rec_ttl


def _decode_qname(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    seen = 0
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            return ".".join(labels), pos
        if (length & 0xC0) != 0:
            raise ValueError("Compressed QNAME in query is not supported")
        if pos + length > len(packet):
            raise ValueError("Truncated DNS QNAME label")
        labels.append(packet[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
        seen += 1
        if seen > 128:
            raise ValueError("Excessive DNS QNAME labels")
    raise ValueError("Unterminated DNS QNAME")


def _parse_dns_question(packet: bytes) -> Tuple[int, int, str, int, int, bytes]:
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet has no question")
    qname, end_name = _decode_qname(packet, 12)
    if end_name + 4 > len(packet):
        raise ValueError("Truncated DNS question trailer")
    qtype, qclass = struct.unpack("!HH", packet[end_name:end_name + 4])
    question_wire = packet[12:end_name + 4]
    return txid, flags, qname.lower(), qtype, qclass, question_wire


def _build_dns_response(
    txid: int,
    req_flags: int,
    question_wire: bytes,
    qtype: int,
    rcode: int,
    answers: List[str],
    ttl: int,
) -> bytes:
    rd = req_flags & 0x0100
    # QR=1, AA=1, RA=1, preserve RD, set rcode
    resp_flags = 0x8480 | rd | (rcode & 0x0F)
    rr_bytes = bytearray()
    valid_count = 0
    for ans in answers:
        try:
            addr = ipaddress.ip_address(ans)
        except ValueError:
            continue
        if qtype == TYPE_A and isinstance(addr, ipaddress.IPv4Address):
            rdata = addr.packed
        elif qtype == TYPE_AAAA and isinstance(addr, ipaddress.IPv6Address):
            rdata = addr.packed
        else:
            continue
        # Pointer to question QNAME at offset 12 (0xC00C)
        rr_bytes.extend(struct.pack("!HHHIH", 0xC00C, qtype, 1, max(0, int(ttl)), len(rdata)))
        rr_bytes.extend(rdata)
        valid_count += 1
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, valid_count, 0, 0)
    return header + question_wire + bytes(rr_bytes)


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _hpack_int(value: int, prefix_bits: int, first_mask: int) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_mask | value])
    out = bytearray([first_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _hpack_str(text: str) -> bytes:
    raw = text.encode("ascii")
    return _hpack_int(len(raw), 7, 0x00) + raw


def _hpack_literal_indexed_name(name_index: int, value: str) -> bytes:
    # Literal Header Field without Indexing (0000xxxx)
    return _hpack_int(name_index, 4, 0x00) + _hpack_str(value)


def _build_h2_response_headers(status_code: int, content_type: str, content_length: int, ttl: Optional[int] = None) -> bytes:
    buf = bytearray()
    if status_code == 200:
        buf.append(0x88)  # static table index 8 (:status: 200)
    elif status_code == 400:
        buf.append(0x8C)  # static table index 12 (:status: 400)
    elif status_code == 404:
        buf.append(0x8D)  # static table index 13 (:status: 404)
    else:
        buf.extend(_hpack_literal_indexed_name(8, str(status_code)))
    if content_type:
        buf.extend(_hpack_literal_indexed_name(31, content_type))  # content-type
    buf.extend(_hpack_literal_indexed_name(28, str(content_length)))  # content-length
    if ttl is not None:
        buf.extend(_hpack_literal_indexed_name(24, f"max-age={max(0, int(ttl))}"))  # cache-control
    return bytes(buf)


def _h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    n = len(payload)
    header = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack("!I", stream_id & 0x7FFFFFFF)
    return header + payload


def _recv_exact(sock: socket.socket, n: int, buf: bytearray) -> Optional[bytes]:
    while len(buf) < n:
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            return None
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _process_doh_wire(
    wire: bytes,
    client_ip: str,
    host_header: str,
    listener_id: str,
    group: str,
    role: str,
    zone: DynamicDohZone,
    log: QueryLog,
) -> Tuple[int, Optional[bytes], int]:
    """Return `(status_code, response_body_or_none_for_drop, ttl)`."""
    try:
        txid, req_flags, qname, qtype, _qclass, qwire = _parse_dns_question(wire)
    except ValueError as exc:
        log.write({
            "ts": round(time.time(), 6),
            "listener": listener_id,
            "group": group,
            "role": role,
            "client_ip": client_ip,
            "host_header": host_header,
            "error": str(exc),
        })
        return 400, b"", 0

    action, rcode, answers, ttl = zone.lookup(listener_id, group, qname, qtype)
    log.write({
        "ts": round(time.time(), 6),
        "listener": listener_id,
        "group": group,
        "role": role,
        "client_ip": client_ip,
        "host_header": host_header,
        "qname": qname,
        "qtype": QTYPE_NAMES.get(qtype, str(qtype)),
        "action": action,
        "rcode": rcode,
        "answers": answers,
        "ttl": ttl,
    })
    if action == "drop":
        return 0, None, 0
    body = _build_dns_response(txid, req_flags, qwire, qtype, rcode, answers, ttl)
    return 200, body, ttl


def _serve_h2(
    conn: ssl.SSLSocket,
    buf: bytearray,
    client_ip: str,
    host_header: str,
    listener_id: str,
    group: str,
    role: str,
    zone: DynamicDohZone,
    log: QueryLog,
) -> None:
    preface = _recv_exact(conn, len(H2_PREFACE), buf)
    if preface != H2_PREFACE:
        return
    # Send server SETTINGS (MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=1048576)
    settings_payload = struct.pack("!HIHI", 0x3, 128, 0x4, 1048576)
    conn.sendall(_h2_frame(0x4, 0x0, 0, settings_payload))
    conn.sendall(_h2_frame(0x8, 0x0, 0, struct.pack("!I", 1048576)))

    stream_bodies: Dict[int, bytearray] = {}
    while True:
        hdr = _recv_exact(conn, 9, buf)
        if hdr is None:
            return
        length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
        ftype = hdr[3]
        flags = hdr[4]
        stream_id = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
        payload = _recv_exact(conn, length, buf) if length > 0 else b""
        if payload is None:
            return

        if ftype == 0x4:  # SETTINGS
            if not (flags & 0x1):
                conn.sendall(_h2_frame(0x4, 0x1, 0, b""))
            continue
        if ftype == 0x6:  # PING
            if not (flags & 0x1):
                conn.sendall(_h2_frame(0x6, 0x1, 0, payload[:8]))
            continue
        if ftype in (0x2, 0x8):  # PRIORITY, WINDOW_UPDATE
            continue
        if ftype == 0x7:  # GOAWAY
            return
        if ftype == 0x3:  # RST_STREAM
            stream_bodies.pop(stream_id, None)
            continue

        if ftype == 0x1:  # HEADERS
            stream_bodies.setdefault(stream_id, bytearray())
            if flags & 0x1:  # END_STREAM without DATA
                body_bytes = bytes(stream_bodies.pop(stream_id, bytearray()))
                status, resp_body, ttl = _process_doh_wire(
                    body_bytes, client_ip, host_header, listener_id, group, role, zone, log
                )
                if resp_body is None:
                    return
                hblock = _build_h2_response_headers(status, "application/dns-message", len(resp_body), ttl if status == 200 else None)
                conn.sendall(_h2_frame(0x1, 0x4, stream_id, hblock))
                conn.sendall(_h2_frame(0x0, 0x1, stream_id, resp_body))
            continue

        if ftype == 0x0:  # DATA
            data = payload
            if flags & 0x8 and data:  # PADDED
                pad_len = data[0]
                data = data[1:len(data) - pad_len] if pad_len < len(data) else b""
            stream_bodies.setdefault(stream_id, bytearray()).extend(data)
            if length > 0:
                conn.sendall(_h2_frame(0x8, 0x0, 0, struct.pack("!I", length)))
                if not (flags & 0x1):
                    conn.sendall(_h2_frame(0x8, 0x0, stream_id, struct.pack("!I", length)))
            if flags & 0x1:  # END_STREAM
                body_bytes = bytes(stream_bodies.pop(stream_id, bytearray()))
                status, resp_body, ttl = _process_doh_wire(
                    body_bytes, client_ip, host_header, listener_id, group, role, zone, log
                )
                if resp_body is None:
                    return
                hblock = _build_h2_response_headers(status, "application/dns-message", len(resp_body), ttl if status == 200 else None)
                conn.sendall(_h2_frame(0x1, 0x4, stream_id, hblock))
                conn.sendall(_h2_frame(0x0, 0x1, stream_id, resp_body))


def _send_h1(conn: ssl.SSLSocket, status: int, reason: str, content_type: str, body: bytes, ttl: Optional[int] = None) -> None:
    lines = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
    ]
    if ttl is not None:
        lines.append(f"Cache-Control: max-age={max(0, int(ttl))}")
    lines.append("Connection: close")
    conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)


def _serve_h1(
    conn: ssl.SSLSocket,
    buf: bytearray,
    client_ip: str,
    listener_id: str,
    group: str,
    role: str,
    zone: DynamicDohZone,
    log: QueryLog,
) -> None:
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return
        buf.extend(chunk)
        if len(buf) > 65536:
            return
    head_end = buf.index(b"\r\n\r\n")
    head_raw = bytes(buf[:head_end]).decode("latin-1", errors="replace")
    del buf[:head_end + 4]
    lines = head_raw.split("\r\n")
    if not lines:
        return
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return
    method, raw_path = parts[0].upper(), parts[1]
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    host_header = headers.get("host", "")
    parsed = urlsplit(raw_path)

    if method == "GET" and parsed.path == "/health":
        _send_h1(conn, 200, "OK", "text/plain", b"ok\n")
        return
    if parsed.path != "/dns-query":
        _send_h1(conn, 404, "Not Found", "text/plain", b"")
        return

    if method == "POST":
        length = int(headers.get("content-length") or "0")
        if length <= 0 or length > 65536:
            _send_h1(conn, 400, "Bad Request", "text/plain", b"")
            return
        wire = _recv_exact(conn, length, buf)
        if wire is None:
            return
    elif method == "GET":
        qs = parse_qs(parsed.query)
        raw_b64 = (qs.get("dns") or [""])[0]
        if not raw_b64:
            _send_h1(conn, 400, "Bad Request", "text/plain", b"")
            return
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        try:
            wire = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception:
            _send_h1(conn, 400, "Bad Request", "text/plain", b"")
            return
    else:
        _send_h1(conn, 405, "Method Not Allowed", "text/plain", b"")
        return

    status, body, ttl = _process_doh_wire(wire, client_ip, host_header, listener_id, group, role, zone, log)
    if body is None:
        return
    reason = "OK" if status == 200 else "Bad Request"
    _send_h1(conn, status, reason, "application/dns-message", body, ttl if status == 200 else None)


class _DohListenerServer:
    """Multi-threaded TLS listener supporting both HTTP/2 (for Xray DoH) and HTTP/1.1."""

    def __init__(
        self,
        listen_ip: str,
        port: int,
        lid: str,
        group: str,
        role: str,
        cert: str,
        key: str,
        zone: DynamicDohZone,
        log: QueryLog,
    ) -> None:
        self.lid = lid
        self.group = group
        self.role = role
        self.zone = zone
        self.log = log
        self._stop = threading.Event()

        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile=cert, keyfile=key)
        try:
            self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        except NotImplementedError:
            pass

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((listen_ip, port))
        self.sock.listen(128)
        self.sock.settimeout(0.5)

    def _handle_client(self, raw_conn: socket.socket, addr: Tuple[str, int]) -> None:
        client_ip = str(addr[0])
        sni_host = ""
        try:
            raw_conn.settimeout(20.0)
            conn = self.ctx.wrap_socket(raw_conn, server_side=True)
        except OSError:
            try:
                raw_conn.close()
            except OSError:
                pass
            return
        try:
            conn.settimeout(20.0)
            alpn = ""
            try:
                alpn = conn.selected_alpn_protocol() or ""
            except Exception:
                alpn = ""
            buf = bytearray()
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf.extend(chunk)
            if alpn == "h2" or buf.startswith(b"PRI * HTTP/2.0"):
                _serve_h2(conn, buf, client_ip, sni_host, self.lid, self.group, self.role, self.zone, self.log)
            else:
                _serve_h1(conn, buf, client_ip, self.lid, self.group, self.role, self.zone, self.log)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def serve_forever(self) -> None:
        while not self._stop.is_set():
            try:
                raw_conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            t = threading.Thread(target=self._handle_client, args=(raw_conn, addr), daemon=True)
            t.start()

    def shutdown(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Observable HTTPS DoH fixture for Podman E2E")
    parser.add_argument("--listeners-json", type=Path, required=True)
    parser.add_argument("--doh-zone", type=Path, required=True)
    parser.add_argument("--base-zone", type=Path, default=None)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args(argv)

    listeners = json.loads(args.listeners_json.read_text(encoding="utf-8"))
    if not isinstance(listeners, list) or not listeners:
        raise SystemExit("listeners-json must be a non-empty list")

    zone = DynamicDohZone(args.doh_zone, args.base_zone)
    log = QueryLog(args.log)

    servers: List[_DohListenerServer] = []
    threads: List[threading.Thread] = []

    for item in listeners:
        srv = _DohListenerServer(
            listen_ip=str(item.get("listen") or "0.0.0.0"),
            port=int(item["port"]),
            lid=str(item["id"]),
            group=str(item["group"]),
            role=str(item.get("role") or "primary"),
            cert=str(item["cert"]),
            key=str(item["key"]),
            zone=zone,
            log=log,
        )
        servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, name=f"doh-{srv.lid}", daemon=True)
        t.start()
        threads.append(t)

    stop_event = threading.Event()

    def _stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while not stop_event.is_set():
        stop_event.wait(0.5)

    for srv in servers:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
