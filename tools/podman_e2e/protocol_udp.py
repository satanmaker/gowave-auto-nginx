#!/usr/bin/env python3
"""One real SOCKS5 UDP exchange with the controlled echo fixture.

The module runs inside the client container next to the pinned Xray or Mihomo
engine and uses only the standard library, because PyYAML is not installed
there. The TCP UDP ASSOCIATE control connection stays open until the UDP reply
has been read and checked. The returned facts carry no credentials and nothing
is printed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import struct
import uuid
from typing import Any, Dict, Optional, Tuple

__all__ = ["exchange"]

_UDP_HEADER_BYTES = 4
_MAX_UDP_DATAGRAM = 65535


def _split_destination(destination: str) -> Tuple[str, int]:
    """Parse ``address:port``, including bracketed IPv6, into host and port."""
    text = str(destination).strip()
    if text.startswith("["):
        host, bracket, remainder = text[1:].partition("]")
        if not bracket or not remainder.startswith(":"):
            raise ValueError(f"invalid UDP destination {destination!r}: expected address:port")
        port_text = remainder[1:]
    else:
        host, colon, port_text = text.rpartition(":")
        if not colon:
            raise ValueError(f"invalid UDP destination {destination!r}: expected address:port")
    if not host or not port_text.isdigit():
        raise ValueError(f"invalid UDP destination {destination!r}: expected address:port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid UDP destination port {port}")
    return host, port


def _address_bytes(host: str) -> bytes:
    """Encode a destination as the SOCKS5 ATYP byte followed by the address."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("idna")
        if not encoded or len(encoded) > 255:
            raise ValueError(f"destination host {host!r} cannot be encoded for SOCKS5")
        return b"\x03" + bytes([len(encoded)]) + encoded
    if isinstance(address, ipaddress.IPv4Address):
        return b"\x01" + address.packed
    return b"\x04" + address.packed


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("SOCKS5 control connection closed before the reply completed")
        data.extend(chunk)
    return bytes(data)


def _read_associate_reply(control: socket.socket) -> Tuple[str, int]:
    """Read the relay address from a SOCKS5 UDP ASSOCIATE reply."""
    version, status, reserved, kind = _recv_exact(control, 4)
    if version != 5 or reserved != 0 or status != 0:
        raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed (status={status})")
    if kind == 1:
        relay_host = socket.inet_ntop(socket.AF_INET, _recv_exact(control, 4))
    elif kind == 3:
        length = _recv_exact(control, 1)[0]
        relay_host = _recv_exact(control, length).decode("idna")
    elif kind == 4:
        relay_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(control, 16))
    else:
        raise RuntimeError(f"SOCKS5 UDP ASSOCIATE returned unknown address type {kind}")
    relay_port = struct.unpack("!H", _recv_exact(control, 2))[0]
    if relay_host in ("", "0.0.0.0", "::"):
        relay_host = "127.0.0.1"
    return relay_host, relay_port


def _open_udp_associate(port: int, timeout: float) -> Tuple[socket.socket, str, int]:
    """Greet the local SOCKS5 listener and request UDP ASSOCIATE."""
    control = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    control.settimeout(timeout)
    try:
        control.sendall(b"\x05\x01\x00")
        if _recv_exact(control, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 listener refused no-authentication")
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        relay_host, relay_port = _read_associate_reply(control)
    except Exception:
        control.close()
        raise
    return control, relay_host, relay_port


def _udp_socket(host: str) -> Tuple[socket.socket, int]:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        family = socket.AF_INET
    else:
        family = socket.AF_INET6 if isinstance(address, ipaddress.IPv6Address) else socket.AF_INET
    return socket.socket(family, socket.SOCK_DGRAM), family


def _strip_reply_header(datagram: bytes) -> bytes:
    """Return the payload after the SOCKS5 UDP response header."""
    if len(datagram) < _UDP_HEADER_BYTES:
        raise ValueError("truncated SOCKS5 UDP reply")
    if datagram[0] != 0 or datagram[1] != 0:
        raise ValueError("invalid SOCKS5 UDP reply reserved field")
    if datagram[2] != 0:
        raise ValueError("fragmented SOCKS5 UDP replies are not supported")
    kind = datagram[3]
    offset = _UDP_HEADER_BYTES
    if kind == 1:
        offset += 4
    elif kind == 3:
        if offset >= len(datagram):
            raise ValueError("truncated SOCKS5 UDP reply domain length")
        offset += 1 + datagram[offset]
    elif kind == 4:
        offset += 16
    else:
        raise ValueError(f"unknown SOCKS5 UDP reply address type {kind}")
    if len(datagram) < offset + 2:
        raise ValueError("truncated SOCKS5 UDP reply port")
    return datagram[offset + 2:]


def exchange(port: int, destination: str, timeout: float = 15) -> Dict[str, Any]:
    """Send one marked datagram through a local SOCKS5 UDP association.

    ``port`` is the numeric local SOCKS5 listener of the Xray or Mihomo client;
    ``destination`` is the UDP receiver as ``address:port``. The TCP control
    connection stays open until the relayed reply has been read, because closing
    it tears the UDP association down.

    The echo fixture replies with ``marker`` equal to the sent payload and
    ``sha256`` equal to its digest. ``delivered`` is true only when both match
    and the reply carries the observed ``source_ip``. A missing, truncated or
    mismatching reply returns the same fields with ``delivered`` false; failures
    to establish the local SOCKS5 UDP association raise. Nothing is printed and
    no credential is returned.
    """
    socks_port = int(port)
    if not 1 <= socks_port <= 65535:
        raise ValueError(f"invalid local SOCKS5 port {port!r}")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    destination_host, destination_port = _split_destination(destination)

    request_id = f"gowave-udp-{uuid.uuid4().hex}"
    body = request_id.encode("utf-8")
    sent_sha256 = hashlib.sha256(body).hexdigest()
    result: Dict[str, Any] = {
        "request_id": request_id,
        "sent_sha256": sent_sha256,
        "sent_bytes": len(body),
        "source_ip": "",
        "delivered": False,
    }

    control, relay_host, relay_port = _open_udp_associate(socks_port, timeout)
    udp: Optional[socket.socket] = None
    try:
        udp, family = _udp_socket(relay_host)
        udp.settimeout(timeout)
        packet = (
            b"\x00\x00\x00"
            + _address_bytes(destination_host)
            + struct.pack("!H", destination_port)
            + body
        )
        target = (relay_host, relay_port, 0, 0) if family == socket.AF_INET6 else (relay_host, relay_port)
        try:
            udp.sendto(packet, target)
            datagram, _ = udp.recvfrom(_MAX_UDP_DATAGRAM)
        except OSError:
            return result
    finally:
        if udp is not None:
            udp.close()
        control.close()

    try:
        recorded = json.loads(_strip_reply_header(datagram).decode("utf-8"))
    except ValueError:
        return result
    if not isinstance(recorded, dict):
        return result
    source_ip = str(recorded.get("source_ip") or "")
    result["source_ip"] = source_ip
    result["delivered"] = (
        recorded.get("ok") is True
        and recorded.get("marker") == request_id
        and recorded.get("sha256") == sent_sha256
        and bool(source_ip)
    )
    return result
