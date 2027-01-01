"""Disposable Podman topology for the All-in-One product E2E.

The host, its resolver, and its ACME directory are all run-scoped containers on
a private control network. The operator under test sees an ordinary fresh VPS:
it installs its own packages, manages its own systemd units, and requests a
certificate from the pinned fixture endpoint. Nothing on the workstation (or on
any real host) is touched.

A second, internal network carries the addresses the product is asked to reach
as if they were on the public internet, because it forwards only destinations it
reads as public (see the notes on ``DATA_PREFIX_CANDIDATES``). Both subnets are
allocated at run time instead of hard-coded: ``podman network create`` fails
when a candidate /24 overlaps a network the workstation already has (a previous
suite run, a developer network, a VPN), so the plan walks a fixed candidate
range per network and picks the first free block. Addresses inside each block
are fixed offsets, so a case can still assert which node answered a connection,
and on which of its two addresses. The private-address override handed to the
operator is the same narrow, test-only path the installer already validates.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import shlex
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from tools.podman_e2e import (
    acme_fixture, argv_probe, client_image, ingress, matrix, run_setup, target_image,
)

# Two networks, because one block cannot satisfy both ends of the run.
#
# The control network is private: the product resolves its own address through a
# test-only override that refuses anything but a private address (so an operator
# can never pass a public IP off as a NAT-ed host), and every fixture, both
# probes, and the ACME directory live on it.
NETWORK_RESERVATION_LOCK = Path("/run/lock/gowave-podman-e2e-networks.lock")
CONTROL_PREFIX_CANDIDATES = ("10.89.0.0/24", "10.90.0.0/24", "10.91.0.0/24", "10.92.0.0/24")

# The data network must carry real public addresses, because two independent
# guards otherwise swallow the payload before it can prove egress:
#   * the node's routing sends private and loopback destinations to its block
#     outbound, so a payload addressed into 10/8 returns 503 and never leaves;
#   * the engine's freedom outbound applies an implicit final rule for
#     vless/trojan/shadowsocks inbounds that blackholes every destination the
#     IANA special-purpose registry lists (RFC 5737 documentation blocks,
#     198.18.0.0/15 benchmarking, 240.0.0.0/4 reserved, multicast), and a
#     blackholed stream is drained until the block duration expires, so the
#     client hangs instead of failing fast. Pinning this against Xray 26.11.9
#     cost a full debugging pass: proxy/freedom getDefaultFinalRule returns
#     defaultBlockPrivateRule -> geodata.GetPrivateIPMatcher.
# Candidates are therefore global unicast space, which both guards forward. The
# data network is created internal, so it is an internal bridge with a connected route and
# no gateway: the node's dial is delivered locally and there is no route by which
# a packet addressed into the block could leave the workstation, even though the
# bytes look routable. Each candidate sits next to a documentation block so it is
# easy to recognise in an evidence file, and the allocator skips any block the
# workstation or another Podman network already claims.
DATA_PREFIX_CANDIDATES = ("203.0.114.0/24", "198.51.101.0/24", "192.0.3.0/24", "203.0.115.0/24")

DNS_OFFSET = 53
TARGET_OFFSET = 10
PEBBLE_OFFSET = 20
ECHO_OFFSET = 30
DOH_OFFSET = 31
CLIENT_OFFSET = 40
# The engine client runs the real xray/mihomo binaries; it is a second, distinct
# role from the standard-library Control Machine above.
ENGINE_CLIENT_OFFSET = 41
# Multi-Node roles. The Node is a second installed node, so it needs its own
# control and data-plane addresses: sharing the Panel's would make the run
# unable to tell which node a payload actually left from.
NODE_OFFSET = 11
# The Panel keys a node record by its address (`uniqueIndex` on `nodes.address`),
# so a second node that has to reach the same host needs a second address on it.
# This one is an alias of the Node's own interface, added by the case that
# needs it: the host is one, the records the Panel holds are two.
SECOND_NODE_OFFSET = 12
THIRD_NODE_OFFSET = 13
UNTRUSTED_OFFSET = 44

DNS_PORT = 53
DNS_ZONE_TTL = 30
DNS_ZONE_SUFFIX = "testbed.internal"
HOST_RESOLV_CONF = Path("/etc/resolv.conf")
# Where a stub-listener host keeps the servers it forwards to. Only consulted
# when /etc/resolv.conf itself yields nothing usable.
SYSTEMD_UPSTREAM_RESOLV_CONFS = (
    Path("/run/systemd/resolve/resolv.conf"),
    Path("/run/resolvconf/resolv.conf"),
)

FIXTURE_IMAGE = "fixture-echo"
DNS_FIXTURE_SCRIPT = "/repo/tests/fixtures/dns_server.py"
DOH_FIXTURE_SCRIPT = "/repo/tests/fixtures/doh_server.py"
ECHO_FIXTURE_SCRIPT = "/repo/tests/fixtures/echo_server.py"
DOH_MOUNT = "/fixtures/doh"
DOH_DOMAIN_HOST = "common.doh.testbed.internal"
DOH_CATALOG_NAME = "doh-catalog.json"
DOH_PORTS: Dict[str, int] = {
    "ru-primary": 14431,
    "ru-secondary": 14432,
    "cn-primary": 14433,
    "cn-secondary": 14434,
    "intl-primary": 14435,
    "intl-secondary": 14436,
    "custom-a": 14437,
    "custom-b": 14438,
    "untrusted": 14439,
}
DNS_QUERY_LOG_NAME = "queries.jsonl"
DNS_ZONE_NAME = "zone.json"
REPO_IN_CONTAINER = "/repo"
CA_MOUNT = "/fixtures/ca"
CA_FILE_NAME = "fixture-ca.crt"
ISSUED_ROOT_NAME = "issued-root.pem"
# The product uses one pinned CA file for both jobs: trusting the ACME endpoint
# itself and verifying that an existing lineage is its own. Pebble serves its
# HTTPS endpoint under the fixture root while it issues certificates under its
# own root, so a single root would fail one of the two on the second install.
ACME_CA_BUNDLE_NAME = "acme-trust.pem"
ECHO_MOUNT = "/fixtures/echo"
ECHO_HTTP_PORT = 18080
ECHO_HTTPS_PORT = 18443
ECHO_UDP_PORT = 443
# VLESS/XTLS refuses UDP/443 at the client, so probes that tunnel a datagram
# through a VLESS subscription use a second UDP listener on a non-443 port.
ECHO_UDP_PROBE_PORT = 18053
ECHO_CERT_NAME = "echo.crt"
ECHO_KEY_NAME = "echo.key"

PANEL_DOMAIN = "panel.testbed.internal"
REALITY_DOMAIN = "reality.testbed.internal"
VISION_DOMAIN = "vision.testbed.internal"
COVER_DOMAIN = "testbed.internal"
# A name the run resolves into the host but the product was never configured
# with. Probing it is what a scan of the address looks like: the stream map has
# no entry for it, so it is answered by the REALITY fallback rather than by any
# vhost the operator asked for.
PROBE_UNMAPPED_SNI = "probe.testbed.internal"
ECHO_HOST = "echo.testbed.internal"
# The RU template routes bare IPs directly. Match its substring rule inside the private test zone.
RU_PROXY_ECHO_HOST = "10minutemail.com.echo.testbed.internal"
CLIENT_HOST = "client.testbed.internal"
# The Node owns its names as well: the operator is asked for a Node domain
# and a REALITY domain per node, and the matrix identifies a Multi-Node tuple by
# the node whose SNI it dials.
NODE_DOMAIN = "node.testbed.internal"
NODE_REALITY_DOMAIN = "node-reality.testbed.internal"
NODE_VISION_DOMAIN = "node-vision.testbed.internal"
# The node name the operator registers the Node under; the Panel reports it
# back, so the cases match the registered node instead of counting nodes.
NODE_NODE_NAME = "node-1"
NODE2_DOMAIN = "node2.testbed.internal"
NODE2_REALITY_DOMAIN = "node2-reality.testbed.internal"
NODE2_VISION_DOMAIN = "node2-vision.testbed.internal"
NODE3_DOMAIN = "node3.testbed.internal"
NODE3_REALITY_DOMAIN = "node3-reality.testbed.internal"
NODE3_VISION_DOMAIN = "node3-vision.testbed.internal"

# The product reads the kernel, not a flag, to decide whether it publishes IPv6
# listeners and mirrors its firewall rules onto ip6tables. A run that has to
# exercise the enabled branch therefore has to hand one host an IPv6 stack: the
# kernel restores its own ::1 on loopback as soon as the interface's IPv6 is
# switched back on, and the clean image ships neither ``ip`` nor ``sysctl``, so
# the switch is written straight to /proc/sys with a shell builtin.
IPV6_HOST_ADDRESS = "::1"
ENABLE_IPV6_SCRIPT = """
set -eu
echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6
echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
readarray -t addresses < /proc/net/if_inet6
[ "${#addresses[@]}" -gt 0 ]
"""
DISABLE_IPV6_SCRIPT = """
set -eu
echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6
echo 1 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
"""

# The probe the client role runs: standard library only, so its verdict cannot
# depend on anything the product installed.
HTTP_PROBE_SCRIPT = f"{REPO_IN_CONTAINER}/tools/podman_e2e/http_probe.py"
# The probe the engine role runs: it consumes the Panel payloads with the pinned
# client binaries and reports facts only.
SUBSCRIPTION_PROBE_SCRIPT = f"{REPO_IN_CONTAINER}/tools/podman_e2e/subscription_probe.py"
# The probe that sends payloads through the served outbounds with the same
# binaries, from the same role.
TRAFFIC_PROBE_SCRIPT = f"{REPO_IN_CONTAINER}/tools/podman_e2e/traffic_probe.py"
# The probe that reads DNS answers either from the fixture itself or through the
# role's own resolution path, so both vantages are measured with the same code.
DNS_PROBE_SCRIPT = f"{REPO_IN_CONTAINER}/tools/podman_e2e/dns_probe.py"
DNS_PROBE_TIMEOUT_SECONDS = 60
# Payloads are fetched on the host — the shortUuid comes from the Panel's
# loopback API — and mounted into the engine container; they are never printed
# or copied into the artifact directory.
PAYLOAD_MOUNT = "/payloads"
SECRETS_MOUNT = "/secrets"
# Where the product keeps its unencrypted archives: a run-owned volume, removed
# by the same label the rest of the run's resources are removed by.
BACKUP_STORE = "/var/backups/gowave"

INSTALL_TIMEOUT_SECONDS = 5400


class TopologyError(RuntimeError):
    pass


@dataclass(frozen=True)
class NetworkPlan:
    """Two /24s with the fixed host offsets the fixtures occupy inside them.

    ``subnet`` reaches the product and every fixture; ``data_subnet`` carries the
    public address the data plane is asked to reach, so the two roles that touch
    it (the installed host and the endpoint, plus the engine client that
    calibrates the source attribution) need that block and nothing else.
    """

    subnet: str
    data_subnet: str = DATA_PREFIX_CANDIDATES[0]

    def _address(self, host: int, network_block: str = "") -> str:
        network = ipaddress.ip_network(network_block or self.subnet, strict=False)
        return str(network.network_address + host)

    @property
    def dns_ip(self) -> str:
        return self._address(DNS_OFFSET)

    @property
    def target_ip(self) -> str:
        return self._address(TARGET_OFFSET)

    @property
    def pebble_ip(self) -> str:
        return self._address(PEBBLE_OFFSET)

    @property
    def echo_ip(self) -> str:
        return self._address(ECHO_OFFSET)

    @property
    def client_ip(self) -> str:
        return self._address(CLIENT_OFFSET)

    @property
    def engine_client_ip(self) -> str:
        return self._address(ENGINE_CLIENT_OFFSET)

    @property
    def data_target_ip(self) -> str:
        return self._address(TARGET_OFFSET, self.data_subnet)

    @property
    def node_ip(self) -> str:
        return self._address(NODE_OFFSET)

    @property
    def second_node_ip(self) -> str:
        return self._address(SECOND_NODE_OFFSET)

    @property
    def third_node_ip(self) -> str:
        return self._address(THIRD_NODE_OFFSET)

    @property
    def data_node_ip(self) -> str:
        return self._address(NODE_OFFSET, self.data_subnet)

    @property
    def data_second_node_ip(self) -> str:
        return self._address(SECOND_NODE_OFFSET, self.data_subnet)

    @property
    def data_third_node_ip(self) -> str:
        return self._address(THIRD_NODE_OFFSET, self.data_subnet)

    @property
    def untrusted_ip(self) -> str:
        return self._address(UNTRUSTED_OFFSET)

    @property
    def data_echo_ip(self) -> str:
        return self._address(ECHO_OFFSET, self.data_subnet)

    @property
    def doh_ip(self) -> str:
        return self._address(DOH_OFFSET)

    @property
    def data_doh_ip(self) -> str:
        return self._address(DOH_OFFSET, self.data_subnet)

    @property
    def data_engine_client_ip(self) -> str:
        return self._address(ENGINE_CLIENT_OFFSET, self.data_subnet)


def _overlaps(candidate: ipaddress.IPv4Network, used: Sequence[str]) -> bool:
    for entry in used:
        try:
            network = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            continue
        if candidate.version == network.version and candidate.overlaps(network):
            return True
    return False


def _first_free(candidates: Sequence[str], used_subnets: Sequence[str], role: str) -> str:
    for candidate in candidates:
        network = ipaddress.ip_network(candidate, strict=False)
        if not _overlaps(network, used_subnets):
            return str(network)
    raise TopologyError(
        f"no free fixture subnet left for the {role} network"
    )


def allocate_plan(used_subnets: Sequence[str]) -> NetworkPlan:
    """Pick one free /26 per network, avoiding what the host already claims."""
    control, data = (
        tuple(str(subnet) for row in zip(*blocks) for subnet in row)
        for blocks in (
            [tuple(ipaddress.ip_network(block).subnets(new_prefix=26)) for block in pool]
            for pool in (CONTROL_PREFIX_CANDIDATES, DATA_PREFIX_CANDIDATES)
        )
    )
    return NetworkPlan(
        subnet=_first_free(control, used_subnets, "control"),
        data_subnet=_first_free(data, used_subnets, "data"),
    )


def egress_resolvers(
    resolv_conf: Path = HOST_RESOLV_CONF,
    upstreams: Sequence[Path] = SYSTEMD_UPSTREAM_RESOLV_CONFS,
) -> List[str]:
    """Real resolvers the disposable host may use for names outside the fixture zone.

    The fixture answers its own zone authoritatively and refuses everything else,
    so the target falls through to these servers for package mirrors and release
    downloads exactly like a fresh VPS. Loopback entries are dropped: a stub
    listener such as systemd-resolved's 127.0.0.53 exists on the host and not
    inside the container, so handing it over would leave the target unable to
    resolve anything. A host that answers with nothing but stubs is therefore
    followed to the upstream list kept beside them (`upstreams`); the file the
    caller named is still read first, so a real address there wins.
    """
    for candidate in (resolv_conf, *upstreams):
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
        resolvers: List[str] = []
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":
                address = fields[1]
                if address.startswith("127.") or address.startswith("169.254.") or address == "::1":
                    continue
                if address not in resolvers:
                    resolvers.append(address)
        if resolvers:
            return resolvers
    return []


#: How many loopback ports the ACME fixture may try to publish on.
PORT_PUBLISH_ATTEMPTS = 5

#: What the engine says when the host side of a publish is gone.
_PORT_CONFLICT_MARKERS = (
    "address already in use",
    "port is already allocated",
    "bind: address already in use",
)


def port_publish_conflict(message: str) -> bool:
    """Whether a failed publish lost its host port rather than failing for a cause."""
    lowered = message.lower()
    return any(marker in lowered for marker in _PORT_CONFLICT_MARKERS)


def free_loopback_port(taken: Set[int] = frozenset()) -> int:
    """A loopback port that is not one this run already assigned.

    The kernel picks a number here and the socket is closed before the container
    binds it, so the number can be gone by then. Nothing in this process can hold
    it open, so the two things it can do are: never hand out a port the run
    already uses (two fixtures on one number fail for a reason that looks like a
    product defect), and report the number it chose, which the run directory
    records so a later failure names the port that was actually published.
    """
    for _attempt in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        if port not in taken:
            return port
    raise SystemExit("no free loopback port was found for the run's fixtures")


def zone(plan: NetworkPlan) -> Dict[str, Any]:
    """Authoritative zone: every name the operator may resolve points into the run."""
    return {
        "ttl": DNS_ZONE_TTL,
        "records": {
            PANEL_DOMAIN: {"A": [plan.target_ip]},
            REALITY_DOMAIN: {"A": [plan.target_ip]},
            VISION_DOMAIN: {"A": [plan.target_ip]},
            COVER_DOMAIN: {"A": [plan.target_ip]},
            f"www.{COVER_DOMAIN}": {"A": [plan.target_ip]},
            PROBE_UNMAPPED_SNI: {"A": [plan.target_ip]},
            acme_fixture.FIXTURE_HOST: {"A": [plan.pebble_ip]},
            ECHO_HOST: {"A": [plan.echo_ip]},
            RU_PROXY_ECHO_HOST: {"A": [plan.data_echo_ip]},
            CLIENT_HOST: {"A": [plan.client_ip]},
        },
        "behavior": {"mode": "answer", "delay_ms": 0},
    }


def dns_command(zone_path: str, log_path: str, out_of_zone: str = "refused") -> Sequence[str]:
    return (
        "python3", DNS_FIXTURE_SCRIPT,
        "--listen", "0.0.0.0",
        "--port", str(DNS_PORT),
        "--zone", zone_path,
        "--log", log_path,
        "--suffix", DNS_ZONE_SUFFIX,
        "--out-of-zone", out_of_zone,
    )


@dataclass
class InstallOutcome:
    returncode: int
    stdout: str
    stderr: str
    duration: float
    command: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def tail(self, limit: int = 4000) -> str:
        combined = (self.stdout + "\n" + self.stderr).strip()
        return combined[-limit:]


@dataclass
class AioTopology:
    """One disposable AIO host plus its resolver and ACME fixtures."""

    podman: Any
    distribution: str = "ubuntu-24.04"
    panel_domain: str = PANEL_DOMAIN
    reality_domain: str = REALITY_DOMAIN
    vision_domain: Optional[str] = None
    admin_email: str = "e2e@testbed.internal"
    plan: Optional[NetworkPlan] = None
    egress_resolvers: Optional[List[str]] = None
    started: List[str] = field(default_factory=list)
    acme: Optional[acme_fixture.AcmeFixture] = None
    _ca_dir: Optional[Path] = None
    _issued_root: str = ""
    _clean_facts: Dict[str, Any] = field(default_factory=dict)
    echo_dir: Optional[Path] = None
    dns_dir: Optional[Path] = None
    doh_dir: Optional[Path] = None
    doh_name: str = field(default="", init=False)
    local_country: str = ""
    server_dns_catalog_in_container: str = ""
    # Whether the disposable host stands in for a dual-stack VPS. Off by
    # default, because a plain IPv4 host is what most of the run measures; the
    # IPv6 case turns it on for the role it has to prove.
    ipv6_host: bool = False
    ipv6_address: str = field(default="", init=False)
    # The name the installed host's archive volume is recorded under.
    target_role: str = "aio"
    # A cell that has to start from a specific release pins it here instead of
    # editing the matrix every suite reads: the update cell installs its source
    # release and then lets the Panel move itself forward.
    panel_version: Optional[str] = None
    # The role's archive volume: the archives carry install-time secrets, so they
    # are kept on a run-owned volume the cleanup removes by its own label rather
    # than in the container layer or anywhere an artifact could reach them.
    backup_volumes: Dict[str, Dict[str, str]] = field(default_factory=dict)

    # The matrix topology these hosts belong to. ``--reuse`` reads it back from the
    # setup record to decide which suite the kept cell can run, and the
    # subclasses narrow it.
    setup_topology = "aio"
    # The protocol pack the Panel (or the All-in-One host) installs and the
    # pack the Multi-Node Remote node receives. ``None`` selects the full
    # compatibility set the suite was written against (pack 4 with the Vision
    # domain, pack 3 without); a suite cell or case names the pack explicitly.
    protocol_pack: Optional[int] = None
    node_protocol_pack: Optional[int] = None

    def _backup_volume(self, role: str) -> str:
        name = self.context.resource_name(f"backups-{role}")
        self.podman.volume_create(name)
        mountpoint = self.podman.volume_mountpoint(name)
        # Podman leaves a fresh volume world-readable; the archives are not
        # encrypted, so the volume itself is closed to everyone but root.
        os.chmod(mountpoint, 0o700)
        self.backup_volumes[role] = {"name": name, "mountpoint": str(mountpoint)}
        return name

    @staticmethod
    def _resolved_pack(declared: Optional[int], vision_domain: Optional[str]) -> int:
        """The protocol pack a topology installs, consistent with its Vision domain.

        A pack carrying Vision (2 or 4) needs a Vision domain and a pack without
        it (1 or 3) has nowhere to terminate one, so a contradiction is refused
        before a host is touched. A topology that names no pack keeps the full
        compatibility set: pack 4 when it configures a Vision domain and pack 3
        otherwise.
        """
        if declared is None:
            return 4 if vision_domain else 3
        pack = matrix.normalize_pack(declared)
        if (vision_domain is not None) != matrix.pack_includes_vision(pack):
            raise ValueError(
                f"protocol pack {pack} and the Vision domain {vision_domain!r} disagree: "
                f"pack {pack} {'includes' if matrix.pack_includes_vision(pack) else 'excludes'} "
                "the Vision inbound"
            )
        return pack

    def __post_init__(self) -> None:
        target_image.distribution(self.distribution)
        self.protocol_pack = self._resolved_pack(self.protocol_pack, self.vision_domain)
        self.node_protocol_pack = self._resolved_pack(
            self.node_protocol_pack, getattr(self, "node_vision_domain", None),
        )
        self.context = self.podman.context
        self.network = self.context.resource_name("e2e-net")
        self.data_network = self.context.resource_name("e2e-data")
        self.dns_name = self.context.resource_name("dns")
        self.target_name = self.context.resource_name("aio")
        self.echo_name = self.context.resource_name("echo")
        self.doh_name = self.context.resource_name("doh")
        self.client_name = self.context.resource_name("client")
        self.engine_client_name = self.context.resource_name("engines")
        self.payload_dir = self.context.secret_dir / "subscriptions"
        self._engine_image = ""
        # The id of the kept run whose hosts this instance was rebuilt on. Empty
        # for a run that creates its own, and what makes ``create`` refuse.
        self.adopted_from = ""
        self._select_plan_on_create = self.plan is None
        if self._select_plan_on_create:
            self.plan = allocate_plan(self.podman.network_subnets())
        if self.egress_resolvers is None:
            self.egress_resolvers = egress_resolvers()

    # ------------------------------------------------------------------ setup
    def zone(self) -> Dict[str, Any]:
        """The fixture zone for every name this topology installs."""
        return zone(self.plan)

    def _setup_extra_containers(self) -> Dict[str, str]:
        """The containers this contour adds beyond the shared fixtures.

        The All-in-One host has none; a cluster's Node and denial vantage are
        appended by the subclass, so the same record builder serves both.
        """
        return {}

    def setup_record(self) -> Dict[str, Any]:
        """Everything a later process must know to attach to these hosts.

        Read back by ``--reuse``. The record is deliberately a description of the
        harness rather than of the product: the network plan and the addresses it
        assigns, the fixture and secret directories the running containers mount,
        the container names that were started, and the images they run. A field
        this contour does not have is written as an empty string or zero instead
        of being omitted, so an incomplete record is visible as such rather than
        mistaken for a complete one with a shorter schema.
        """
        node_vision = getattr(self, "node_vision_domain", None)
        has_traffic_plane = self.setup_topology != "panel-only"
        panel_pack = matrix.normalize_pack(self.protocol_pack) if has_traffic_plane else None
        node_pack = (
            matrix.normalize_pack(self.node_protocol_pack)
            if self.setup_topology == "multi-node" else None
        )
        containers = {
            "dns": self.dns_name,
            "target": self.target_name,
            "echo": self.echo_name,
            "client": self.client_name,
            "engine_client": self.engine_client_name,
            "acme": self.acme.name if self.acme is not None else "",
        }
        containers.update(self._setup_extra_containers())
        return {
            "schema": run_setup.SETUP_SCHEMA,
            "run_id": self.context.run_id,
            "topology": self.setup_topology,
            "distribution": self.distribution,
            "vision": {
                "enabled": self.vision_domain is not None,
                "node_enabled": node_vision is not None,
                "combination": matrix.combination(
                    self.setup_topology, panel_pack, node_pack,
                ),
            },
            "protocol_pack": {
                "panel": panel_pack,
                "node": node_pack,
                "combination": matrix.combination(
                    self.setup_topology, panel_pack, node_pack,
                ),
            },
            # Where the record itself lives, so a copy of the directory can be
            # told from the run it describes.
            "artifact_root": str(self.context.artifact_dir.parent),
            "secret_dir": str(self.context.secret_dir),
            "fixtures": {
                "dns": str(self.dns_dir) if self.dns_dir is not None else "",
                "echo": str(self.echo_dir) if self.echo_dir is not None else "",
                "acme": str(self.acme.directory) if self.acme is not None else "",
                "client_ca": str(self._ca_dir) if self._ca_dir is not None else "",
                "payloads": str(self.payload_dir),
            },
            "network": {
                "control": {"name": self.network, "subnet": self.plan.subnet},
                "data": {
                    "name": self.data_network,
                    "subnet": self.plan.data_subnet,
                    "internal": True,
                },
            },
            # Every role's recorded address, not only the two subnets: a case
            # asserts which node answered on which address, so the plan a reused
            # run rebuilds has to give the same answers as the one it replaces.
            "addresses": {
                "dns": self.plan.dns_ip,
                "target": self.plan.target_ip,
                "target_data": self.plan.data_target_ip,
                "pebble": self.plan.pebble_ip,
                "echo": self.plan.echo_ip,
                "echo_data": self.plan.data_echo_ip,
                "client": self.plan.client_ip,
                "engine_client": self.plan.engine_client_ip,
                "engine_client_data": self.plan.data_engine_client_ip,
                "node": self.plan.node_ip,
                "node_data": self.plan.data_node_ip,
                "second_node": self.plan.second_node_ip,
                "untrusted": self.plan.untrusted_ip,
            },
            "containers": containers,
            "started": list(self.started),
            "images": {
                # The local tags a later case may need to start a role from, and
                # the pinned references the run actually pulled. ``client`` names
                # the tag a start would use; an empty ``started`` entry for the
                # engine client is what tells adoption it was never started.
                "target": target_image.tag(self.distribution),
                "client": self._engine_image or client_image.tag(),
                "fixture": FIXTURE_IMAGE,
                "acme": acme_fixture.IMAGE_ALIAS,
                "resolved": dict(self.context.environment.get("images_resolved") or {}),
            },
            "domains": {
                "panel": self.panel_domain,
                "reality": self.reality_domain,
                "vision": self.vision_domain or "",
                "node": getattr(self, "node_domain", "") or "",
                "node_reality": getattr(self, "node_reality_domain", "") or "",
                "node_vision": node_vision or "",
                "cover_domain": COVER_DOMAIN,
                "dns_zone": DNS_ZONE_SUFFIX,
            },
            "admin_email": self.admin_email,
            "egress_resolvers": list(self.egress_resolvers or []),
            "ipv6": {
                "enabled": bool(self.ipv6_host),
                "address": self.ipv6_address,
            },
            "backup_volumes": {
                role: dict(facts) for role, facts in self.backup_volumes.items()
            },
            "acme": {
                "management_host_port": int(self.acme.management_host_port or 0)
                if self.acme is not None and self.acme.management_host_port else 0,
            },
            "pre_install": dict(self._clean_facts),
            "pre_install_node": dict(getattr(self, "node_clean_facts", {}) or {}),
            "panel_version": self.panel_version or "",
        }

    def persist_setup(self) -> Path:
        """Write this topology's setup record into the run's artifact directory."""
        record = self.setup_record()
        identity = self.context.environment.get('product')
        if identity is not None:
            record['product'] = dict(identity)
            record['product_root'] = str(self.context.product_root)
            record['harness_root'] = str(self.context.harness_root)
        return run_setup.write_setup(self.context.artifact_dir, record)

    def _restore_container_names(self, containers: Dict[str, Any]) -> None:
        """Address this contour's containers by the names the kept run gave them.

        ``__post_init__`` names every resource after the adopting context's run id,
        which is a different run; the record is the only account of the containers
        that are actually running.
        """
        self.dns_name = str(containers["dns"])
        self.target_name = str(containers["target"])
        self.echo_name = str(containers["echo"])
        self.client_name = str(containers["client"])
        self.engine_client_name = str(containers["engine_client"])

    def _restore_from_setup(self, record: Dict[str, Any]) -> "AioTopology":
        """Rebuild this instance's run-scoped names and paths from a record.

        Called after construction, because ``__post_init__`` names resources after
        the context's own run id and reads the secret directory off that context.
        Everything restored here is a fact the kept run wrote down; nothing is
        allocated, created or started.
        """
        containers = record["containers"]
        self.network = str(record["network"]["control"]["name"])
        self.data_network = str(record["network"]["data"]["name"])
        self._restore_container_names(containers)
        fixtures = record["fixtures"]
        self.payload_dir = Path(str(fixtures["payloads"]))
        self.dns_dir = Path(str(fixtures["dns"])) if fixtures["dns"] else None
        self.echo_dir = Path(str(fixtures["echo"])) if fixtures["echo"] else None
        self._ca_dir = Path(str(fixtures["client_ca"]))
        issued = self._ca_dir / ISSUED_ROOT_NAME
        if not issued.is_file():
            raise TopologyError(
                f"the kept run recorded its client CA directory as {self._ca_dir}, but "
                f"{issued.name} is not there, so the trust anchor its clients used cannot be rebuilt"
            )
        self._issued_root = issued.read_text(encoding="utf-8")
        self.acme = adopt_acme_fixture(self.podman, record)
        # The kept fixture reports the root it issued from; reading it back from
        # the file its clients trust keeps a later probe from re-fetching it.
        self.acme._root_pem = self._issued_root
        # ``started`` is what ``require_roles`` reads: a role the kept run
        # started is a role the adopting run must still find.
        self.started = [str(name) for name in record["started"]]
        # An engine client the kept run never started is started on demand by the
        # first case that needs it, exactly as it would have been there; one that
        # was started is never started again.
        client_tag = str(record["images"].get("client") or "")
        self._engine_image = client_tag if self.engine_client_name in self.started else ""
        self.ipv6_host = bool(record["ipv6"]["enabled"])
        self.ipv6_address = str(record["ipv6"].get("address") or "")
        self.backup_volumes = {
            str(role): {str(key): str(value) for key, value in (facts or {}).items()}
            for role, facts in (record.get("backup_volumes") or {}).items()
        }
        self._clean_facts = dict(record.get("pre_install") or {})
        # A single host never reads this, and a cluster reads it as the evidence
        # its creation recorded; both keep the key so the attribute exists on
        # either contour instead of only on the one that created its own hosts.
        self.node_clean_facts = dict(record.get("pre_install_node") or {})
        self.adopted_from = str(record["run_id"])
        return self

    def create(self) -> "AioTopology":
        if self.adopted_from:
            # Adoption attaches to hosts that already exist. A second create here
            # would install beside them under this run's name, which is the one
            # thing ``--reuse`` exists to prevent.
            raise TopologyError(
                f"this topology was adopted from run {self.adopted_from}; its hosts exist and "
                "a second create would provision a second cell beside them"
            )
        if not self.egress_resolvers:
            consulted = ", ".join(
                str(path) for path in (HOST_RESOLV_CONF, *SYSTEMD_UPSTREAM_RESOLV_CONFS)
            )
            raise TopologyError(
                f"no egress resolver found in {consulted}; the disposable host could not install packages"
            )
        self.payload_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_fd = os.open(NETWORK_RESERVATION_LOCK, os.O_CREAT | os.O_NOFOLLOW | os.O_RDONLY, 0o600)
        with os.fdopen(lock_fd, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if self._select_plan_on_create:
                self.plan = allocate_plan(self.podman.network_subnets())
            self.podman.network_create(self.network, self.plan.subnet, disable_dns=True)
            self.podman.network_create(
                self.data_network, self.plan.data_subnet, disable_dns=True, internal=True,
            )
        self._start_dns()
        self._start_acme()
        self._start_target()
        self._start_echo()
        self._start_client()
        # The run's plan, fixture paths, secret directory and container names are
        # the only account of how to attach to these hosts later. They are written
        # as soon as the roles exist, before any case can spend product time, so a
        # kept run is adoptable even when every case after this one fails.
        self.persist_setup()
        return self

    def _start_dns(self) -> None:
        directory = self.context.secret_dir / "dns"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.dns_dir = directory
        zone_path = directory / DNS_ZONE_NAME
        zone_path.write_text(json.dumps(self.zone(), sort_keys=True), encoding="utf-8")
        self.podman.run(
            name=self.dns_name,
            image_alias=FIXTURE_IMAGE,
            network=self.network,
            aliases=("dns.testbed.internal",),
            privileged=False,
            # Writable: cases rewrite the zone to steer answers and the fixture
            # appends its query log there.
            volumes=(f"{directory}:/fixtures/dns:Z",),
            command=dns_command(f"/fixtures/dns/{DNS_ZONE_NAME}", f"/fixtures/dns/{DNS_QUERY_LOG_NAME}"),
            systemd="false",
            extra_args=("--ip", self.plan.dns_ip),
        )
        self.started.append(self.dns_name)
        self.podman.wait_tcp(self.dns_name, "127.0.0.1", DNS_PORT, timeout_seconds=60)

    def dns_zone_file(self) -> Path:
        """The zone the fixture serves; rewriting it steers the next answer."""
        if self.dns_dir is None:
            raise TopologyError("the resolver fixture has not been started")
        return self.dns_dir / DNS_ZONE_NAME

    def dns_query_log(self) -> Path:
        """The fixture's own query log, which names the vantage each answer went to."""
        if self.dns_dir is None:
            raise TopologyError("the resolver fixture has not been started")
        return self.dns_dir / DNS_QUERY_LOG_NAME

    def write_dns_zone(self, data: Dict[str, Any]) -> None:
        """Replace the zone atomically; a query never reads a half-written file.

        The fixture reloads when the zone's mtime changes, so the replacement is
        given a fresh timestamp: a rewrite of the same size inside one clock tick
        would otherwise be served from the fixture's previous copy.
        """
        path = self.dns_zone_file()
        temporary = path.with_name(path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, sort_keys=True))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        stamp = time.time_ns()
        os.utime(path, ns=(stamp, stamp))
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def dns_queries(self) -> List[Dict[str, Any]]:
        """Every query the fixture has recorded, newest last."""
        try:
            text = self.dns_query_log().read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        events: List[Dict[str, Any]] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return events

    def dns_probe(
        self, container: str, scope: str, queries: Sequence[str] = (), names: Sequence[str] = (),
        timeout: int = DNS_PROBE_TIMEOUT_SECONDS,
    ) -> Any:
        """Run the DNS probe inside one role and return the completed process."""
        argv = ["python3", DNS_PROBE_SCRIPT, "--scope", scope]
        if scope == "direct":
            argv += ["--server", str(self.plan.dns_ip), "--port", str(DNS_PORT)]
        for query in queries:
            argv += ["--query", query]
        for name in names:
            argv += ["--name", name]
        return self.podman.exec(container, argv, check=False, timeout=timeout)

    def _start_acme(self) -> None:
        # `free_loopback_port` binds and closes, so the number can leave the gap
        # before `podman run -p` claims it. The publish then fails with a
        # conflict, which reads like a product defect: the start takes a fresh
        # port instead, and the port that worked is the one run-setup.json holds.
        taken: Set[int] = set()
        last_error: Optional[BaseException] = None
        for attempt in range(1, PORT_PUBLISH_ATTEMPTS + 1):
            port = free_loopback_port(taken)
            taken.add(port)
            fixture = acme_fixture.AcmeFixture(
                self.podman,
                self.network,
                extra_args=("--ip", self.plan.pebble_ip, "--dns", self.plan.dns_ip),
                management_host_port=port,
            )
            try:
                fixture.start()
            except acme_fixture.AcmeFixtureError as error:
                if not port_publish_conflict(str(error)) or attempt == PORT_PUBLISH_ATTEMPTS:
                    raise
                last_error = error
                continue
            self.acme = fixture
            self.started.append(self.acme.name)
            try:
                self.acme.wait_ready(timeout_seconds=120)
            except acme_fixture.AcmeFixtureError as error:
                if not port_publish_conflict(str(error)) or attempt == PORT_PUBLISH_ATTEMPTS:
                    raise
                last_error = error
                taken.add(port)
                continue
            return
        raise acme_fixture.AcmeFixtureError(
            f"no loopback port survived {PORT_PUBLISH_ATTEMPTS} publishes: {last_error}"
        )

    def _start_target(self) -> None:
        image_tag = target_image.build(self.podman, self.distribution)
        self._ca_dir = self.context.secret_dir / "client-ca"
        self._ca_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ca_file = self._ca_dir / CA_FILE_NAME
        ca_file.write_text(self.acme.ca_file().read_text(encoding="utf-8"), encoding="utf-8")
        ca_file.chmod(0o644)
        self._issued_root = self.acme.issued_root()
        issued = self._ca_dir / ISSUED_ROOT_NAME
        issued.write_text(self._issued_root, encoding="utf-8")
        issued.chmod(0o644)
        bundle = self._ca_dir / ACME_CA_BUNDLE_NAME
        bundle.write_text(
            ca_file.read_text(encoding="utf-8").rstrip("\n") + "\n" + self._issued_root.strip() + "\n",
            encoding="utf-8",
        )
        bundle.chmod(0o644)

        self.podman.run(
            name=self.target_name,
            image_alias=image_tag,
            network=self.network,
            aliases=(self.panel_domain,),
            privileged=True,
            volumes=(
                f"{self._ca_dir}:{CA_MOUNT}:ro,Z",
                # The payloads are fetched on the host and handed to the engine
                # client from here: the client's shortUuid is read from the
                # Panel's loopback API, and the bytes stay in a run-owned secret
                # directory rather than in an artifact.
                f"{self.payload_dir}:{PAYLOAD_MOUNT}:Z",
                # The product writes its archives here; a run-owned volume keeps
                # them out of the container layer and out of every artifact.
                f"{self._backup_volume(self.target_role)}:{BACKUP_STORE}:Z",
            ),
            environment=self.install_environment(),
            systemd="always",
            extra_args=(
                "--ip", self.plan.target_ip,
                "--dns", self.plan.dns_ip,
                *[option for resolver in self.egress_resolvers for option in ("--dns", resolver)],
            ),
        )
        self.started.append(self.target_name)
        self.podman.wait_systemd(self.target_name, timeout_seconds=180)
        # The public address the data plane dials out from, added after start so
        # the container keeps the private default route it installs packages over.
        self.podman.network_connect(self.target_name, self.data_network, ip=self.plan.data_target_ip)
        self._clean_facts = target_image.assert_clean(self.podman, self.target_name)
        if self.ipv6_host:
            self._enable_ipv6(self.target_name)
            self.ipv6_address = IPV6_HOST_ADDRESS

    def _enable_ipv6(self, container: str) -> None:
        """Turn one role's IPv6 stack back on, before its install runs.

        The product decides from ``/proc/net/if_inet6`` and the kernel's own
        ``disable_ipv6`` switch whether it publishes ``[::]`` listeners and
        mirrors its firewall decisions onto ip6tables, so the enabled branch is
        only reachable if the role has IPv6 before the operator installs. The
        kernel restores ``::1`` on loopback by itself; nothing is added to the
        run network, and the products that are published are proven by their
        wildcard ``[::]`` bind rather than by this address.
        """
        self.podman.exec_bash(container, ENABLE_IPV6_SCRIPT, timeout=120)
        proc = self.podman.exec(
            container, ["cat", "/proc/net/if_inet6"], check=False, timeout=60,
        )
        addresses = [line.split()[0] for line in (proc.stdout or "").splitlines() if line.strip()]
        if not addresses:
            raise TopologyError(
                f"{container} reports no IPv6 address after enabling it, so the product would "
                "still take its IPv4-only branch"
            )
        expected = ipaddress.ip_address(IPV6_HOST_ADDRESS).exploded.replace(":", "")
        if expected not in [address.lower() for address in addresses]:
            raise TopologyError(
                f"{container} did not keep {IPV6_HOST_ADDRESS}: it reports {addresses}"
            )

    def add_dns_records(self, additions: Dict[str, Dict[str, List[str]]]) -> None:
        """Merge additional A/AAAA records into the running fixture DNS zone atomically."""
        if self.dns_dir is None:
            raise TopologyError("cannot update DNS zone before _start_dns has created it")
        zone_path = self.dns_dir / DNS_ZONE_NAME
        current = json.loads(zone_path.read_text(encoding="utf-8") or "{}")
        records = dict(current.get("records") or {})
        for domain, rr in additions.items():
            records[str(domain)] = dict(rr)
        current["records"] = records
        tmp_path = zone_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(current, sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, zone_path)

    def _start_echo(self) -> None:
        """The controlled endpoint the data plane has to reach.

        It is on the run network with its own address, so what it records about a
        request — the request id, the body digest, and the source address — is the
        only evidence that a payload actually travelled: a client that never
        connected cannot make it record anything.
        """
        if self._ca_dir is None or self.acme is None or self.acme.ca is None:
            raise TopologyError("the echo fixture needs the fixture CA, which the target start creates")
        leaf = acme_fixture.generate_leaf(
            self.acme.ca.directory, "echo", ("DNS:" + ECHO_HOST,),
        )
        # The certificate is public and the key is not: the key's copy used to be
        # world-readable, which put a usable private key beside a certificate the
        # probe hands to a container. The directory is 0700, so 0600 on the key is
        # the same access for the harness and none for anyone else.
        for source, name, mode in (
            (leaf["cert"], ECHO_CERT_NAME, 0o644),
            (leaf["key"], ECHO_KEY_NAME, 0o600),
        ):
            destination = self._ca_dir / name
            destination.write_bytes(source.read_bytes())
            destination.chmod(mode)
        directory = self.context.secret_dir / "echo"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.echo_dir = directory
        self.podman.run(
            name=self.echo_name,
            image_alias=FIXTURE_IMAGE,
            network=self.network,
            aliases=(ECHO_HOST,),
            privileged=False,
            volumes=(
                f"{self._ca_dir}:{CA_MOUNT}:ro,Z",
                f"{directory}:{ECHO_MOUNT}:Z",
            ),
            command=(
                "python3", ECHO_FIXTURE_SCRIPT,
                "--http-port", str(ECHO_HTTP_PORT),
                "--https-port", str(ECHO_HTTPS_PORT),
                "--udp-port", str(ECHO_UDP_PORT),
                "--probe-udp-port", str(ECHO_UDP_PROBE_PORT),
                "--control", f"{ECHO_MOUNT}/control.json",
                "--log", f"{ECHO_MOUNT}/requests.jsonl",
                "--cert", f"{CA_MOUNT}/{ECHO_CERT_NAME}",
                "--key", f"{CA_MOUNT}/{ECHO_KEY_NAME}",
                *[
                    option
                    for source in self.echo_allow_sources()
                    for option in ("--allow-source", source)
                ],
            ),
            systemd="false",
            extra_args=(
                "--ip", self.plan.echo_ip,
                "--dns", self.plan.dns_ip,
            ),
        )
        self.started.append(self.echo_name)
        # Both faces: the private one the fixtures resolve, and the public one the
        # installed node is asked to reach through the tunnel it was issued.
        self.podman.network_connect(self.echo_name, self.data_network, ip=self.plan.data_echo_ip)
        self.podman.wait_tcp(self.echo_name, "127.0.0.1", ECHO_HTTP_PORT, timeout_seconds=60)

    def install_doh_trust(self, container: str) -> None:
        """Install the run fixture CA into a container's system trust store for DoH tests."""
        ca_file = self._ca_dir / CA_FILE_NAME if self._ca_dir is not None else None
        if ca_file is None or not ca_file.is_file():
            raise TopologyError("DoH fixture CA is not available for trust installation")
        ca_pem = ca_file.read_text(encoding="utf-8")
        self.podman.exec_bash(
            container,
            "set -e\n"
            "mkdir -p /usr/local/share/ca-certificates /etc/ssl/certs\n"
            "cat > /usr/local/share/ca-certificates/gowave-e2e-fixture-ca.crt\n"
            "cp -f /usr/local/share/ca-certificates/gowave-e2e-fixture-ca.crt "
            "/etc/ssl/certs/gowave-e2e-fixture-ca.crt\n"
            "if command -v update-ca-certificates >/dev/null 2>&1; then\n"
            "    update-ca-certificates >/dev/null 2>&1 || true\n"
            "else\n"
            "    touch /etc/ssl/certs/ca-certificates.crt\n"
            "    cat /usr/local/share/ca-certificates/gowave-e2e-fixture-ca.crt "
            ">> /etc/ssl/certs/ca-certificates.crt\n"
            "fi\n",
            input_text=ca_pem,
            timeout=60,
        )

    def ensure_doh_fixture(self, *, trust_containers: Sequence[str] = ()) -> Dict[str, Any]:
        """Start the observable multi-listener HTTPS DoH fixture on `data_network` once."""
        if self._ca_dir is None or self.acme is None or self.acme.ca is None:
            raise TopologyError("DoH fixture requires the run fixture CA")
        if self.doh_dir is None:
            doh_ip = str(self.plan.data_doh_ip)
            ip_leaf = acme_fixture.generate_leaf(
                self.acme.ca.directory,
                "doh-ip",
                ("DNS:doh-ip.testbed.internal", f"IP:{doh_ip}"),
            )
            dom_leaf = acme_fixture.generate_leaf(
                self.acme.ca.directory,
                "doh-domain",
                (f"DNS:{DOH_DOMAIN_HOST}",),
            )
            for src, dst_name, mode in (
                (ip_leaf["cert"], "doh-ip.crt", 0o644),
                (ip_leaf["key"], "doh-ip.key", 0o600),
                (dom_leaf["cert"], "doh-domain.crt", 0o644),
                (dom_leaf["key"], "doh-domain.key", 0o600),
            ):
                dst = self._ca_dir / dst_name
                dst.write_bytes(src.read_bytes())
                dst.chmod(mode)

            # Generate a genuinely untrusted self-signed cert (not signed by fixture CA)
            untrusted_key = self._ca_dir / "doh-untrusted.key"
            untrusted_cert = self._ca_dir / "doh-untrusted.crt"
            acme_fixture._openssl([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                "-keyout", str(untrusted_key),
                "-out", str(untrusted_cert),
                "-subj", "/CN=untrusted-doh.invalid",
                "-addext", f"subjectAltName=IP:{doh_ip}",
            ])
            untrusted_key.chmod(0o600)
            untrusted_cert.chmod(0o644)

            directory = self.context.secret_dir / "doh"
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.doh_dir = directory

            listeners = [
                {"id": "ru-primary", "group": "RU", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["ru-primary"], "cert": f"{CA_MOUNT}/doh-domain.crt", "key": f"{CA_MOUNT}/doh-domain.key"},
                {"id": "ru-secondary", "group": "RU", "role": "secondary", "listen": "0.0.0.0", "port": DOH_PORTS["ru-secondary"], "cert": f"{CA_MOUNT}/doh-domain.crt", "key": f"{CA_MOUNT}/doh-domain.key"},
                {"id": "cn-primary", "group": "CN", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["cn-primary"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "cn-secondary", "group": "CN", "role": "secondary", "listen": "0.0.0.0", "port": DOH_PORTS["cn-secondary"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "intl-primary", "group": "international", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["intl-primary"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "intl-secondary", "group": "international", "role": "secondary", "listen": "0.0.0.0", "port": DOH_PORTS["intl-secondary"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "custom-a", "group": "custom-a", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["custom-a"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "custom-b", "group": "custom-b", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["custom-b"], "cert": f"{CA_MOUNT}/doh-ip.crt", "key": f"{CA_MOUNT}/doh-ip.key"},
                {"id": "untrusted", "group": "untrusted", "role": "primary", "listen": "0.0.0.0", "port": DOH_PORTS["untrusted"], "cert": f"{CA_MOUNT}/doh-untrusted.crt", "key": f"{CA_MOUNT}/doh-untrusted.key"},
            ]
            (directory / "listeners.json").write_text(json.dumps(listeners, indent=2), encoding="utf-8")
            initial_zone = {
                "ttl": 30,
                "records": {
                    "probe-intl.testbed.internal": {"A": [str(self.plan.data_echo_ip)]},
                    "probe-ru.ru": {"A": [str(self.plan.data_echo_ip)]},
                    "probe-cn.cn": {"A": [str(self.plan.data_echo_ip)]},
                    "irnic.ir": {"A": [str(self.plan.data_echo_ip)]},
                    "echo.testbed.internal": {"A": [str(self.plan.data_echo_ip)]},
                },
                "group_records": {},
                "listener_records": {},
                "behaviors": {},
            }
            (directory / "doh-zone.json").write_text(json.dumps(initial_zone, indent=2), encoding="utf-8")
            (directory / "queries.jsonl").write_text("", encoding="utf-8")

            catalog_doc = {
                "international": {
                    "verified": True,
                    "provider": "Testbed International DoH",
                    "probeDomain": "probe-intl.testbed.internal",
                    "unverifiedReason": "",
                    "servers": [
                        {"url": f"https://{doh_ip}:{DOH_PORTS['intl-primary']}/dns-query", "ips": [doh_ip], "ipMode": "local"},
                        {"url": f"https://{doh_ip}:{DOH_PORTS['intl-secondary']}/dns-query", "ips": [doh_ip], "ipMode": "local"},
                    ],
                },
                "RU": {
                    "verified": True,
                    "provider": "Testbed RU Domain-Cert DoH",
                    "probeDomain": "probe-ru.ru",
                    "unverifiedReason": "",
                    "servers": [
                        {"url": f"https://{DOH_DOMAIN_HOST}:{DOH_PORTS['ru-primary']}/dns-query", "ips": [doh_ip], "ipMode": "pinned"},
                        {"url": f"https://{DOH_DOMAIN_HOST}:{DOH_PORTS['ru-secondary']}/dns-query", "ips": [doh_ip], "ipMode": "pinned"},
                    ],
                },
                "CN": {
                    "verified": True,
                    "provider": "Testbed CN DoH",
                    "probeDomain": "probe-cn.cn",
                    "unverifiedReason": "",
                    "servers": [
                        {"url": f"https://{doh_ip}:{DOH_PORTS['cn-primary']}/dns-query", "ips": [doh_ip], "ipMode": "local"},
                        {"url": f"https://{doh_ip}:{DOH_PORTS['cn-secondary']}/dns-query", "ips": [doh_ip], "ipMode": "local"},
                    ],
                },
                "IR": {
                    "verified": False,
                    "provider": "",
                    "probeDomain": "irnic.ir",
                    "unverifiedReason": "IR has no verified unfiltered local DoH resolver; refusing automatic and manual IR activation.",
                    "servers": [],
                },
            }
            cat_path = self._ca_dir / DOH_CATALOG_NAME
            cat_path.write_text(json.dumps(catalog_doc, indent=2), encoding="utf-8")
            cat_path.chmod(0o644)

            volumes = [
                f"{self._ca_dir}:{CA_MOUNT}:ro,Z",
                f"{directory}:{DOH_MOUNT}:Z",
            ]
            cmd = [
                "python3", DOH_FIXTURE_SCRIPT,
                "--listeners-json", f"{DOH_MOUNT}/listeners.json",
                "--doh-zone", f"{DOH_MOUNT}/doh-zone.json",
                "--log", f"{DOH_MOUNT}/queries.jsonl",
            ]
            if self.dns_dir is not None:
                volumes.append(f"{self.dns_dir}:/fixtures/dns:ro,Z")
                cmd.extend(["--base-zone", f"/fixtures/dns/{DNS_ZONE_NAME}"])

            self.podman.run(
                name=self.doh_name,
                image_alias=FIXTURE_IMAGE,
                network=self.network,
                aliases=(DOH_DOMAIN_HOST,),
                privileged=False,
                volumes=tuple(volumes),
                command=tuple(cmd),
                systemd="false",
                extra_args=("--ip", self.plan.doh_ip, "--dns", self.plan.dns_ip),
            )
            self.started.append(self.doh_name)
            self.podman.network_connect(self.doh_name, self.data_network, ip=doh_ip)
            self.podman.wait_tcp(self.doh_name, "127.0.0.1", DOH_PORTS["intl-primary"], timeout_seconds=60)
            self.podman.wait_tcp(self.doh_name, "127.0.0.1", DOH_PORTS["untrusted"], timeout_seconds=60)
            if self.dns_dir is not None:
                self.add_dns_records({DOH_DOMAIN_HOST: {"A": [doh_ip]}})

        for container in trust_containers:
            if container:
                self.install_doh_trust(container)
        return {
            "doh_ip": str(self.plan.data_doh_ip),
            "ports": dict(DOH_PORTS),
            "catalog_in_container": f"{CA_MOUNT}/{DOH_CATALOG_NAME}",
            "zone_path": self.doh_dir / "doh-zone.json",
            "log_path": self.doh_dir / "queries.jsonl",
        }

    def write_doh_zone(self, data: Dict[str, Any]) -> None:
        if self.doh_dir is None:
            raise TopologyError("DoH fixture has not been started")
        path = self.doh_dir / "doh-zone.json"
        tmp = path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2, sort_keys=True))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        stamp = time.time_ns()
        os.utime(path, ns=(stamp, stamp))

    def read_doh_queries(self, *, since_ts: float = 0.0) -> List[Dict[str, Any]]:
        if self.doh_dir is None:
            return []
        log_path = self.doh_dir / "queries.jsonl"
        if not log_path.is_file():
            return []
        events: List[Dict[str, Any]] = []
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if float(ev.get("ts") or 0.0) >= since_ts:
                events.append(ev)
        return events

    def _start_client(self) -> None:
        """The Control Machine role: independent of the host it probes.

        It shares the run network so it can reach the host by name, but it has no
        product code, no product packages, and no product configuration: whatever
        it reports about the host comes from its own standard-library client.
        """
        self.podman.run(
            name=self.client_name,
            image_alias=FIXTURE_IMAGE,
            network=self.network,
            aliases=(CLIENT_HOST,),
            privileged=False,
            volumes=(f"{self._ca_dir}:{CA_MOUNT}:ro,Z",),
            command=("sleep", "infinity"),
            systemd="false",
            extra_args=(
                "--ip", self.plan.client_ip,
                "--dns", self.plan.dns_ip,
            ),
        )
        self.started.append(self.client_name)

    # ------------------------------------------------------------------ client
    def engine_client(self) -> str:
        """The engine role, started once per run and reused by every client case."""
        if not self._engine_image:
            self._start_engine_client()
        return self.engine_client_name

    def engine_hosts(self) -> Dict[str, str]:
        """The names the engines resolve, and the address each one has to reach.

        The served Mihomo template resolves proxy servers through public
        nameservers, which cannot answer for the run's private zone, so the names
        the Panel issued are pinned in the client container's hosts file. That is
        client-side name resolution in place of public DNS, not a rewrite of what
        the Panel served.
        """
        domains = [self.panel_domain, self.reality_domain]
        if self.vision_domain:
            domains.append(self.vision_domain)
        return {domain: str(self.plan.target_ip) for domain in domains}

    def subscription_domains(self) -> Dict[str, Set[str]]:
        """The names a client's subscription may address, and the ones it must.

        A share link dials one name and presents another: the TLS-carrying
        inbounds are addressed by the node's own public name, while a REALITY
        inbound is addressed by the same name and presents its own SNI. The
        Vision inbound is the exception that carries its own name in both, so a
        node is fully published only when every configured name appears on the
        side it belongs to.
        """
        allowed = set(self.engine_hosts())
        required_hosts = {self.panel_domain}
        required_snis = {self.reality_domain}
        if self.vision_domain:
            required_hosts.add(self.vision_domain)
            required_snis.add(self.vision_domain)
        return {"allowed": allowed, "required_hosts": required_hosts, "required_snis": required_snis}

    def node_names(self, node: str = "") -> Dict[str, str]:
        """The names one node is dialled by, and the SNI its REALITY inbound presents.

        A cluster serves the same transport/security pairs on both nodes, so a
        data-plane case has to say which node it means. The All-in-One topology
        is a single node, which the empty name and the explicit ``local`` both
        select.
        """
        if node not in ("", "local"):
            raise TopologyError(f"the All-in-One topology has one node, not {node!r}")
        return {
            "dial": self.panel_domain,
            "reality": self.reality_domain,
            "vision": self.vision_domain or "",
        }

    def node_data_ip(self, node: str = "") -> str:
        """The source address traffic through this node's inbounds has to leave from."""
        if node not in ("", "local"):
            raise TopologyError(f"the All-in-One topology has one node, not {node!r}")
        return str(self.plan.data_target_ip)

    def ingress_hosts(self) -> List["ingress.Host"]:
        """Every host a proxy request could arrive at, and the name it answers to.

        One host here: the node the client's names resolve to. The container is
        that node itself, because the capture has to read the kernel the product
        installed into rather than the vantage point the request was sent from.
        """
        return [ingress.Host(role="local", container=self.target_name, name=self.panel_domain)]

    def ingress_role(self, node: str = "") -> str:
        """The capture host a node's traffic belongs to, as the evidence names it."""
        if node not in ("", "local"):
            raise TopologyError(f"the All-in-One topology has one node, not {node!r}")
        return "local"

    def ingress_engine(self) -> str:
        """The container whose connections make each host report the client's address."""
        return self.engine_client()

    def ingress_backend(self) -> "ingress.Backend":
        """How a probe is started inside a host: one ``podman exec`` per probe.

        The pipe is the transport for both the readiness line and the summary, so
        a capture has nothing to write down and nothing to delete afterwards.
        """
        return ingress.PodmanBackend(self.podman)

    def echo_allow_sources(self) -> List[str]:
        """The only node identities the endpoint accepts a payload from.

        The endpoint sits outside the product, so the source address it records
        is the one piece of evidence a client cannot supply: the harness reads it
        back to attribute a transfer to a node. Accepting a payload from anyone
        else would make a direct client connection indistinguishable from product
        traffic, so the fixture refuses every other source by name.
        """
        return [str(self.plan.data_target_ip)]

    def _start_engine_client(self) -> None:
        """Start the pinned client engines, with no product code in the container.

        The payload directory is mounted read-only: the Panel's subscription
        routes are loopback-only, so the host fetches them and the engines
        consume exactly the bytes the Panel served.

        The Panel's own names are pinned in the container's hosts file because the
        served Mihomo template resolves proxy servers through public nameservers,
        which cannot answer for the run's private zone. That is client-side name
        resolution in place of public DNS, not a rewrite of what the Panel issued:
        the outbound fields stay exactly as served.
        """
        self._engine_image = client_image.build(
            self.podman,
            context_dir=getattr(self.context, "client_build_context", None),
        )
        self.podman.run(
            name=self.engine_client_name,
            image_alias=self._engine_image,
            network=self.network,
            privileged=False,
            volumes=(
                f"{self.payload_dir}:{SECRETS_MOUNT}:ro,Z",
                f"{self._ca_dir}:{CA_MOUNT}:ro,Z",
            ),
            command=("sleep", "infinity"),
            systemd="false",
            extra_args=(
                "--init",
                "--ip", self.plan.engine_client_ip,
                "--dns", self.plan.dns_ip,
                *[
                    option
                    for name, address in self.engine_hosts().items()
                    for option in ("--add-host", f"{name}:{address}")
                ],
            ),
        )
        self.started.append(self.engine_client_name)
        # The control transfer has to address the same literal the tunnel does, so
        # the source each one leaves behind is a like-for-like comparison.
        self.podman.network_connect(
            self.engine_client_name, self.data_network, ip=self.plan.data_engine_client_ip,
        )

    def subscription_facts(self, scope: str, timeout: int = 300) -> Any:
        """Run the engine-side subscription probe and return the completed process."""
        self.engine_client()
        return self.podman.exec(
            self.engine_client_name,
            [
                "python3", SUBSCRIPTION_PROBE_SCRIPT,
                "--scope", scope,
                "--payload-dir", SECRETS_MOUNT,
                "--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
            ],
            check=False,
            timeout=timeout,
        )

    def traffic_facts(
        self, scope: str, timeout: int = 900, payload_dir: Optional[str] = None,
    ) -> Any:
        """Run the engine-side traffic probe against the controlled endpoint.

        The destination is the endpoint's public address, not the private one the
        fixtures resolve: both of the product's guards pass a global destination
        and would drop or blackhole a private one.

        ``payload_dir`` selects which captured subscription the engines consume;
        the revoked-access case replays a payload the Panel issued before the
        revocation, which is not the current one.
        """
        self.engine_client()
        return self.podman.exec(
            self.engine_client_name,
            [
                "python3", TRAFFIC_PROBE_SCRIPT,
                "--scope", scope,
                "--payload-dir", payload_dir or SECRETS_MOUNT,
                "--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
                "--destination", f"{self.plan.data_echo_ip}:{ECHO_HTTP_PORT}",
            ],
            check=False,
            timeout=timeout,
        )

    def transfer_facts(
        self, engine: str, network: str, security: str, timeout: int = 300, host: str = "",
        expect_refusal: bool = False, body_bytes: int = 0,
    ) -> Any:
        """Run one matrix tuple: one client through one inbound, to the endpoint.

        The tuple is named by the transport and security layer the matrix
        declares, not by an outbound tag: the Panel tags every host outbound
        ``proxy``, so only the transport pair identifies the inbound the client
        was issued.

        ``host`` names the node the tuple belongs to. A cluster serves the same
        transport/security pair on both nodes, so without it the probe would run
        the Panel's outbound and call it the Node's.

        ``expect_refusal`` turns a refused connection into the returned result,
        which is how a case observes a node that was deliberately taken down.
        """
        self.engine_client()
        target = self.plan.data_echo_ip
        if engine == "xray" and os.environ.get("GOWAVE_E2E_ROUTING_PRESET") == "split-ru":
            target = RU_PROXY_ECHO_HOST
        return self.podman.exec(
            self.engine_client_name,
            [
                "python3", TRAFFIC_PROBE_SCRIPT,
                "--scope", "transfer",
                "--payload-dir", SECRETS_MOUNT,
                "--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
                "--destination", f"{target}:{ECHO_HTTP_PORT}",
                "--engine", engine,
                "--network", network,
                "--security", security,
                "--timeout", str(timeout),
                *(["--host", host] if host else []),
                *(["--expect-refusal"] if expect_refusal else []),
                *(["--body-bytes", str(int(body_bytes))] if int(body_bytes) > 0 else []),
            ],
            check=False,
            timeout=timeout,
        )

    def direct_egress_facts(self, vantage: str, timeout: int = 300) -> Any:
        """Send one payload straight at the endpoint from a client role.

        ``vantage`` names the container the attempt leaves from — the Control
        Machine or the pinned-engine client. Neither owns a node identity, so the
        endpoint has to refuse the payload by source; the probe reports the
        refusal, the recorded denials and the sources of the payloads the
        endpoint did accept.
        """
        if vantage == "control":
            container = self.client_name
        elif vantage == "engine":
            container = self.engine_client()
        else:
            raise TopologyError(f"the topology has no client vantage {vantage!r}")
        return self.podman.exec(
            container,
            [
                "python3", TRAFFIC_PROBE_SCRIPT,
                "--scope", "direct",
                "--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
                "--destination", f"{self.plan.echo_ip}:{ECHO_HTTP_PORT}",
            ],
            check=False,
            timeout=timeout,
        )

    def prohibited_facts(self, timeout: int = 300) -> Any:
        """Run the policy probe: a permitted control, then a destination the product denies.

        The prohibited destination is the endpoint's private face, which the
        product's own routing sends to its block outbound, and the record is read
        from the public face, which the client reaches directly. A destination
        the product excludes can therefore only be proven denied by asking the
        endpoint what it did not receive.
        """
        self.engine_client()
        return self.podman.exec(
            self.engine_client_name,
            [
                "python3", TRAFFIC_PROBE_SCRIPT,
                "--scope", "prohibited",
                "--payload-dir", SECRETS_MOUNT,
                "--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
                "--destination", f"{self.plan.echo_ip}:{ECHO_HTTP_PORT}",
                "--report-destination", f"{self.plan.data_echo_ip}:{ECHO_HTTP_PORT}",
            ],
            check=False,
            timeout=timeout,
        )

    def client_http(
        self,
        url: str,
        expect_status: Optional[int] = None,
        expect_body: Optional[str] = None,
        expect_absent: Optional[str] = None,
        expect_san: Sequence[str] = (),
        headers: Sequence[str] = (),
        method: str = "GET",
        body: Optional[str] = None,
        insecure: bool = False,
        timeout: int = 30,
        min_tls: str = "",
        max_tls: str = "",
        anchor: bool = True,
    ) -> Dict[str, Any]:
        """Fetch a URL from the Control Machine role and return the probe report.

        The probe trusts the run CA only, so a certificate the product obtained
        from the fixture directory is the only one that can pass. ``anchor=False``
        withholds that CA, which is how a case proves the anchor is what made the
        handshake succeed rather than the client's own store.
        """
        argv = [
            "python3", HTTP_PROBE_SCRIPT,
            "--url", url,
            "--timeout", str(timeout),
            "--method", method,
        ]
        if insecure:
            argv.append("--insecure")
        elif anchor:
            argv += ["--ca", f"{CA_MOUNT}/{ISSUED_ROOT_NAME}"]
        if min_tls:
            argv += ["--min-tls", min_tls]
        if max_tls:
            argv += ["--max-tls", max_tls]
        if expect_status is not None:
            argv += ["--expect-status", str(expect_status)]
        if expect_body is not None:
            argv += ["--expect-body", expect_body]
        if expect_absent is not None:
            argv += ["--expect-absent", expect_absent]
        for san in expect_san:
            argv += ["--expect-san", san]
        for header in headers:
            argv += ["--header", header]
        if body is not None:
            argv += ["--body", body]
        proc = self.podman.exec(self.client_name, argv, check=False, timeout=timeout + 30)
        report: Dict[str, Any] = {
            "url": url,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
        }
        try:
            parsed = json.loads(report["stdout"]) if report["stdout"] else {}
        except json.JSONDecodeError:
            parsed = {}
        report["probe"] = parsed
        return report

    # ----------------------------------------------------------------- install
    def install_environment(self) -> Dict[str, str]:
        ca_file = f"{CA_MOUNT}/{ACME_CA_BUNDLE_NAME}"
        bundle = self._ca_dir / ACME_CA_BUNDLE_NAME if self._ca_dir else None
        pins = matrix.product(matrix.load())
        return {
            "GOWAVE_ACME_SERVER": acme_fixture.ACME_DIRECTORY_URL,
            "GOWAVE_ACME_TEST_MODE": "1",
            "GOWAVE_ACME_TEST_CA_FILE": ca_file,
            "GOWAVE_ACME_TEST_CA_SHA256": (
                acme_fixture.ca_file_sha256(bundle) if bundle is not None and bundle.is_file() else ""
            ),
            "GOWAVE_TLS_CA_FILE": f"{CA_MOUNT}/{ISSUED_ROOT_NAME}",
            "GOWAVE_PODMAN_TEST_MODE": "1",
            "GOWAVE_PODMAN_PANEL_ADDRESS": self.plan.target_ip,
            "GOWAVE_PODMAN_NETWORK_CIDR": self.plan.subnet,
            # The versions this deployment configures. Passed to the install
            # rather than only observed afterwards, so the case that compares the
            # installed binaries is reading a configuration the operator gave
            # instead of a value the harness wrote after the fact.
            "GOWAVE_PANEL_VERSION": self.panel_version or pins.get("panel_version", "latest"),
            "GOWAVE_NODE_VERSION": pins.get("node_version", "latest"),
            "XRAY_SERVER_VERSION": pins.get("xray_version", ""),
            # The cover domain is the name the operator selects, so the installed
            # host is given one explicitly instead of relying on a suffix guess.
            "GOWAVE_COVER_DOMAIN": COVER_DOMAIN,
            "GOWAVE_COVER_WWW": "yes",
            "DEBIAN_FRONTEND": "noninteractive",
        }

    @staticmethod
    def routing_prefix() -> str:
        """The preset this run asks the install to apply, as an environment prefix.

        A positional install never asks the operator, so the choice reaches the
        product through the same variable the wizard sets. It is an environment
        assignment rather than an argv entry because the provisioning block reads
        it from its own environment, and an empty value means the no-change
        default the product already documents.
        """
        choice = os.environ.get("GOWAVE_E2E_ROUTING_PRESET", "").strip()
        if not choice:
            return ""
        return f"GOWAVE_PLAN_ROUTING_PRESET={shlex.quote(choice)} "

    def install_script(self, vision_domain: Optional[str] = None) -> str:
        """The operator's install command, optionally asking for another Vision domain.

        ``None`` keeps the domain this topology was built with; a case that has to
        make the Vision stage fail passes the name it wants attempted instead.
        """
        domain = self.vision_domain if vision_domain is None else vision_domain
        arguments = [self.panel_domain, self.reality_domain, self.admin_email]
        if domain:
            arguments.append(domain)
        quoted = " ".join(f"'{value}'" for value in arguments)
        pack = f"--protocol-pack {matrix.normalize_pack(self.protocol_pack)} "
        env_bits = []
        if self.local_country:
            env_bits.append(f"GOWAVE_LOCAL_COUNTRY={shlex.quote(self.local_country)}")
        if self.server_dns_catalog_in_container:
            env_bits.append(
                f"GOWAVE_SERVER_DNS_CATALOG_FILE={shlex.quote(self.server_dns_catalog_in_container)}"
            )
        prefix = (" ".join(env_bits) + " ") if env_bits else ""
        return f"{prefix}{self.routing_prefix()}bash {REPO_IN_CONTAINER}/gowave-auto.sh install {pack}{quoted}"

    def install(self) -> InstallOutcome:
        """Run the real operator install, unmodified, inside the target."""
        return self._install("aio-install")

    def reinstall(self) -> InstallOutcome:
        """Run the same operator command again against the already installed host.

        The product documents installation as repeatable, so this is the operator's
        own command rather than a second entry point. The two runs keep separate
        evidence files so the second cannot overwrite what the first recorded.
        """
        return self._install("aio-reinstall")

    def install_vision_failure(self, vision_domain: str) -> InstallOutcome:
        """Run the install once more asking for a Vision domain that cannot be issued.

        The same operator command under its own evidence prefix: a failed attempt
        is evidence in its own right, and it must not overwrite the log of the run
        that installed the host.
        """
        return self._install("aio-vision-failure", vision_domain)

    def _install(self, evidence_prefix: str, vision_domain: Optional[str] = None) -> InstallOutcome:
        script = self.install_script(vision_domain)
        started = time.monotonic()
        proc = self.podman.exec_bash(
            self.target_name, script, check=False, timeout=INSTALL_TIMEOUT_SECONDS,
        )
        outcome = InstallOutcome(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration=time.monotonic() - started,
            command=script,
        )
        self.context.evidence_text(f"{evidence_prefix}.stdout.log", outcome.stdout)
        self.context.evidence_text(f"{evidence_prefix}.stderr.log", outcome.stderr)
        return outcome

    def install_must_succeed(self) -> InstallOutcome:
        outcome = self.install()
        if not outcome.ok:
            raise TopologyError(
                f"the operator full install failed with exit {outcome.returncode} after "
                f"{outcome.duration:.0f}s:\n{outcome.tail()}"
            )
        return outcome

    # ---------------------------------------------------------------- evidence
    def evidence(self, outcome: Optional[InstallOutcome] = None) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "distribution": self.distribution,
            "network": self.network,
            "subnet": self.plan.subnet,
            "target_ip": self.plan.target_ip,
            "target_container": self.target_name,
            "data_network": self.data_network,
            "data_subnet": self.plan.data_subnet,
            "data_target_ip": self.plan.data_target_ip,
            "data_echo_ip": self.plan.data_echo_ip,
            "client_ip": self.plan.client_ip,
            "client_container": self.client_name,
            "panel_domain": self.panel_domain,
            "reality_domain": self.reality_domain,
            "vision_domain": self.vision_domain or "",
            "acme_endpoint": acme_fixture.ACME_DIRECTORY_URL,
            "acme_fixture": self.acme.evidence() if self.acme else {},
            "resolvers": {
                "fixture": self.plan.dns_ip,
                "fixture_zone": DNS_ZONE_SUFFIX,
                "egress": list(self.egress_resolvers or []),
            },
            "pre_install": self._clean_facts,
            "images_resolved": dict(self.context.environment.get("images_resolved") or {}),
        }
        if outcome is not None:
            record.update({
                "install_returncode": outcome.returncode,
                "install_duration_seconds": round(outcome.duration, 1),
                "install_command": outcome.command,
            })
        return record


NODE_ADD_TIMEOUT_SECONDS = 5400
NODE_SSH_SETUP_SCRIPT = r"""
set -eu
umask 077
mkdir -p /root/.ssh
chmod 0700 /root/.ssh
# A shared test image is built once, so its host keys are identical in every
# container it starts. Real VPS hosts are not, and the trust cases depend on
# telling one node's key from another's.
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
systemctl restart ssh.service
"""


@dataclass
class MultiNodeTopology(AioTopology):
    """One Panel, one Node, the Control Machine, and an untrusted client.

    The Panel is the All-in-One host: the operator installs Panel, the local
    GoWave Node, NGINX and Xray there through the same command the All-in-One
    suite uses. The Node is a *separate* clean systemd host, provisioned only
    through the operator's real ``gowave-auto.sh node add`` path, so nothing in
    the harness reproduces a product installation step.
    """

    node_domain: str = NODE_DOMAIN
    node_reality_domain: str = NODE_REALITY_DOMAIN
    node_vision_domain: Optional[str] = None
    # The Panel runs with its IPv6 stack switched on and the Node without one,
    # so a single run covers both branches the product can take. The split is
    # declared here rather than inherited from whatever the container runtime
    # happens to enable.
    ipv6_host: bool = True
    target_role: str = "panel"
    setup_topology = "multi-node"
    # The prefix the registration's own two evidence files are named under. A
    # topology that reuses this command names them after itself, so a run
    # directory never files one contour's dispatch under another's name.
    node_add_evidence_prefix: str = "mn-node-add"

    def __post_init__(self) -> None:
        super().__post_init__()
        self.node_name = self.context.resource_name("node")
        self.untrusted_name = self.context.resource_name("untrusted")
        # What the Panel's argv observer reported before the dispatch ran: the
        # strace it found or installed, its version, the -s limit and any reason
        # the observer was unusable. ``None`` means the dispatch never ran.
        self.argv_observer: Optional[Dict[str, Any]] = None

    def zone(self) -> Dict[str, Any]:
        """The base zone plus the Node's own names, which only this topology has."""
        data = zone(self.plan)
        records = data["records"]
        records[self.node_domain] = {"A": [self.plan.node_ip]}
        records[self.node_reality_domain] = {"A": [self.plan.node_ip]}
        if self.node_vision_domain:
            records[self.node_vision_domain] = {"A": [self.plan.node_ip]}
        return data

    def node_domains(self) -> Set[str]:
        """The names the Node is published under, if the run configured them."""
        return {
            domain for domain in (
                self.node_domain, self.node_reality_domain, self.node_vision_domain,
            )
            if domain
        }

    def engine_hosts(self) -> Dict[str, str]:
        """The Panel's names plus the Node's, each pinned to the node serving it."""
        hosts = super().engine_hosts()
        for domain in self.node_domains():
            hosts[domain] = str(self.plan.node_ip)
        hosts.update(getattr(self, "_cascade_engine_hosts", {}))
        return hosts

    def subscription_domains(self) -> Dict[str, Set[str]]:
        """A subscription for this cluster has to publish the Node, not just the Panel."""
        domains = super().subscription_domains()
        domains["required_hosts"] = set(domains["required_hosts"]) | {self.node_domain}
        domains["required_snis"] = set(domains["required_snis"]) | {self.node_reality_domain}
        if self.node_vision_domain:
            domains["required_hosts"].add(self.node_vision_domain)
            domains["required_snis"].add(self.node_vision_domain)
        return domains

    def node_names(self, node: str = "") -> Dict[str, str]:
        """The names the named node is dialled by, and the SNI its REALITY inbound presents.

        Both nodes carry the same inbounds, so the names are what tell their
        tuples apart: a Node case that dialled the Panel's name would prove
        the Panel.
        """
        if node in ("", "panel"):
            return super().node_names()
        if node == "node":
            return {
                "dial": self.node_domain,
                "reality": self.node_reality_domain,
                "vision": self.node_vision_domain or "",
            }
        raise TopologyError(f"the Multi-Node topology has a Panel and a Node, not {node!r}")

    def node_data_ip(self, node: str = "") -> str:
        """The source address the named node's inbounds have to leave from."""
        if node in ("", "panel"):
            return super().node_data_ip()
        if node == "node":
            return str(self.plan.data_node_ip)
        raise TopologyError(f"the Multi-Node topology has a Panel and a Node, not {node!r}")

    def echo_allow_sources(self) -> List[str]:
        """Both node identities, and only those: the endpoint has two egress peers."""
        return [str(self.plan.data_target_ip), str(self.plan.data_node_ip)]

    def ingress_hosts(self) -> List["ingress.Host"]:
        """Both nodes, each under the name a client dials to reach it.

        A request is bracketed by a capture on *both* hosts, which is the whole
        difference from the All-in-One contour: with one node there is no second
        place the traffic could arrive, so "the other host saw nothing" is not a
        fact that contour can produce.
        """
        return [
            ingress.Host(role="panel", container=self.target_name, name=self.panel_domain),
            ingress.Host(role="node", container=self.node_name, name=self.node_domain),
        ]

    def ingress_role(self, node: str = "") -> str:
        """The capture host a node's traffic belongs to, as the evidence names it."""
        if node in ("", "panel"):
            return "panel"
        if node == "node":
            return "node"
        raise TopologyError(f"the Multi-Node topology has a Panel and a Node, not {node!r}")

    def create(self) -> "MultiNodeTopology":
        super().create()
        self._start_node()
        self._start_untrusted_client()
        # The base write happened before these two roles existed; this second,
        # atomic write is what makes the record describe the whole contour.
        self.persist_setup()
        return self

    def _setup_extra_containers(self) -> Dict[str, str]:
        return {"node": self.node_name, "untrusted": self.untrusted_name}

    def _restore_container_names(self, containers: Dict[str, Any]) -> None:
        super()._restore_container_names(containers)
        for attribute, role in (("node_name", "node"), ("untrusted_name", "untrusted")):
            name = str(containers.get(role) or "")
            if name:
                setattr(self, attribute, name)

    # ------------------------------------------------------------------ roles
    def roles(self) -> List[Dict[str, Any]]:
        """The roles this run creates, and what each of them is there for.

        The inventory is declared rather than inferred: a case that runs from the
        wrong vantage would otherwise pass for the wrong reason, and a denial that
        was really a missing role would read as a firewall success.
        """
        return [
            {
                "role": "control",
                "container": self.client_name,
                "addresses": [self.plan.client_ip],
                "product_installed": False,
                "trust_anchor": True,
                "on_demand": False,
                "purpose": "Independent Control Machine: standard-library probes, no product code.",
            },
            {
                "role": "panel",
                "container": self.target_name,
                "addresses": [self.plan.target_ip, self.plan.data_target_ip],
                "product_installed": True,
                "trust_anchor": True,
                "on_demand": False,
                "purpose": "Panel/Panel host the operator installs: Panel, local Node, NGINX, Xray.",
            },
            {
                "role": "node",
                "container": self.node_name,
                "addresses": [self.plan.node_ip, self.plan.data_node_ip],
                "product_installed": True,
                "trust_anchor": False,
                "on_demand": False,
                "purpose": "Separate clean host the operator provisions only through node add.",
            },
            {
                "role": "trusted-client",
                "container": self.engine_client_name,
                "addresses": [self.plan.engine_client_ip],
                "product_installed": False,
                "trust_anchor": True,
                # Started by the first case that consumes a Panel payload, so the
                # install and registration stages do not pay for it.
                "on_demand": True,
                "purpose": "Pinned Xray and Mihomo engines that consume what the Panel served.",
            },
            {
                "role": "untrusted-client",
                "container": self.untrusted_name,
                "addresses": [self.plan.untrusted_ip],
                "product_installed": False,
                "trust_anchor": False,
                "on_demand": False,
                "purpose": "Holds no product credential or node identity; every denial case runs here.",
            },
            {
                "role": "external-service",
                "container": self.echo_name,
                "addresses": [self.plan.echo_ip, self.plan.data_echo_ip],
                "product_installed": False,
                "trust_anchor": True,
                "on_demand": False,
                "purpose": "Controlled endpoint outside the nodes that records what actually reached it.",
            },
        ]

    def require_roles(self) -> List[Dict[str, Any]]:
        """The inventory, refusing to continue if a declared role never started."""
        inventory = self.roles()
        missing = [
            role["container"] for role in inventory
            if not role["on_demand"] and role["container"] not in self.started
        ]
        if missing:
            raise TopologyError(f"the run declares roles that never started: {', '.join(missing)}")
        return inventory

    def _start_node(self) -> None:
        image_tag = target_image.build(self.podman, self.distribution)
        self.podman.run(
            name=self.node_name,
            image_alias=image_tag,
            network=self.network,
            aliases=(self.node_domain,),
            privileged=True,
            # The Node's archives are as secret-bearing as the Panel's, so they
            # get their own run-owned volume and the same closed directory.
            volumes=(f"{self._backup_volume('node')}:{BACKUP_STORE}:Z",),
            # The Node installs its own packages and manages its own units, so
            # it needs the same egress resolver path the Panel has.
            environment={"DEBIAN_FRONTEND": "noninteractive"},
            systemd="always",
            extra_args=(
                "--ip", self.plan.node_ip,
                "--dns", self.plan.dns_ip,
                *[option for resolver in self.egress_resolvers for option in ("--dns", resolver)],
            ),
        )
        self.started.append(self.node_name)
        self.podman.wait_systemd(self.node_name, timeout_seconds=180)
        # The Node is the run's IPv4-only host: the product has to take its
        # disabled branch there no matter what the container runtime defaults to.
        self.podman.exec_bash(self.node_name, DISABLE_IPV6_SCRIPT, timeout=120)
        self.podman.exec_bash(self.node_name, NODE_SSH_SETUP_SCRIPT, timeout=120)
        # The Node's public address, for the egress-attribution cases: the
        # endpoint must see Node traffic leave from Node, not from Panel.
        self.podman.network_connect(self.node_name, self.data_network, ip=self.plan.data_node_ip)
        self.node_clean_facts = target_image.assert_clean(self.podman, self.node_name)

    def _start_untrusted_client(self) -> None:
        """A client role with the run CA and nothing else.

        It shares the control network with the fixtures, so it can reach every
        management endpoint by address; every case that must be *denied* runs
        from here rather than from the Control Machine, which owns the topology.

        The clean target image carries an SSH client, which the denial cases need
        to attempt a real login against the Node's open SSH port; the fixture
        image has none. It still holds no product package, credential, or node
        identity, so the vantage stays untrusted. ``target_image.build`` has
        already tagged it for this run, so ``Podman.ensure_image`` resolves it
        without another build.
        """
        self.podman.run(
            name=self.untrusted_name,
            image_alias=target_image.tag(self.distribution),
            network=self.network,
            privileged=False,
            volumes=(f"{self._ca_dir}:{CA_MOUNT}:ro,Z",),
            command=("sleep", "infinity"),
            systemd="false",
            extra_args=(
                "--ip", self.plan.untrusted_ip,
                "--dns", self.plan.dns_ip,
            ),
        )
        self.started.append(self.untrusted_name)

    # ------------------------------------------------------------------- trust
    def _panel_public_key(self) -> str:
        """The Panel's own SSH identity, created once and reused by every pin.

        Key generation is idempotent on purpose: a host the run pins later must be
        reached with the key the earlier pins already carry, not a fresh one that
        replaces it.
        """
        self.podman.exec_bash(
            self.target_name,
            "umask 077; mkdir -p /root/.ssh; chmod 0700 /root/.ssh; "
            "test -f /root/.ssh/id_ed25519 || "
            "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 >/dev/null",
            timeout=120,
        )
        public_key = self.podman.exec(
            self.target_name, ["cat", "/root/.ssh/id_ed25519.pub"],
        ).stdout.strip()
        if not public_key:
            raise TopologyError("the Panel did not produce an SSH identity for the pins")
        return public_key

    def pin_node_trust(self) -> Dict[str, Any]:
        """Give the Panel key access to the Node and pin the Node's host key.

        The operator refuses an unpinned host key on purpose, so the run pins one:
        the key is read from the Node's own filesystem, which is the trusted
        local control plane here, exactly as an operator would verify it out of
        band before adding the node. Nothing is learned from an unauthenticated
        ``ssh-keyscan``.
        """
        public_key = self._panel_public_key()
        # The key travels over stdin: an argv copy would be visible in the
        # container's process list for as long as the exec lasts.
        self.podman.exec(
            self.node_name,
            ["bash", "-c",
             "umask 077; mkdir -p /root/.ssh; chmod 0700 /root/.ssh; "
             "cat >> /root/.ssh/authorized_keys; chmod 0600 /root/.ssh/authorized_keys"],
            input_text=public_key + "\n",
            timeout=120,
        )
        # A write that never arrived exits 0 and leaves an empty file, so the
        # pin is proven by reading it back: an unverified pin would surface much
        # later as the product's own "host key is not pre-pinned" refusal.
        authorized = self.podman.exec(
            self.node_name, ["cat", "/root/.ssh/authorized_keys"], check=False,
        ).stdout
        if self._key_blob(public_key) not in authorized:
            raise TopologyError(
                f"the Panel key did not land in {self.node_name}:/root/.ssh/authorized_keys"
            )
        node_host_key = self.podman.exec(
            self.node_name, ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"],
        ).stdout.strip()
        if not node_host_key.startswith("ssh-ed25519 "):
            raise TopologyError("the Node has no ed25519 host key to pin")
        known_hosts = f"{self.plan.node_ip} {node_host_key}\n"
        self.podman.exec(
            self.target_name,
            ["bash", "-c", "umask 077; mkdir -p /root/.ssh; cat >> /root/.ssh/known_hosts"],
            input_text=known_hosts,
            timeout=120,
        )
        pinned = self.podman.exec(
            self.target_name, ["cat", "/root/.ssh/known_hosts"], check=False,
        ).stdout
        if self._key_blob(node_host_key) not in pinned:
            raise TopologyError(
                f"the Node host key did not land in {self.target_name}:/root/.ssh/known_hosts"
            )
        self._node_host_key = node_host_key
        self._node_public_key = public_key
        return {
            "node_host_key": node_host_key.split()[0] + " " + node_host_key.split()[1][:16] + "…",
            "known_hosts_entry": f"{self.plan.node_ip}",
            "panel_key_fingerprint": self._key_fingerprint(public_key),
        }

    def pin_node_address(self, address: str) -> str:
        """Pin the Node's own host key under a second address on the Panel.

        A second node record reaches the same host through its own address, and
        the operator's rule that a key is verified out of band and pinned before
        use applies to that address too. The key is read from the Node's own
        filesystem at the moment of the pin rather than reused from an earlier
        read: the suite's own SSH host-key case rotates the Node's keys, so a
        key captured before it is a pin of a key the host no longer presents,
        which OpenSSH refuses as a changed key instead of a new address.
        """
        node_host_key = self.podman.exec(
            self.node_name, ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"],
        ).stdout.strip()
        if not node_host_key.startswith("ssh-ed25519 "):
            raise TopologyError(
                f"the Node has no ed25519 host key to pin for {address}"
            )
        entry = f"{address} {node_host_key}\n"
        self.podman.exec(
            self.target_name,
            ["bash", "-c", "umask 077; mkdir -p /root/.ssh; cat >> /root/.ssh/known_hosts"],
            input_text=entry,
            timeout=120,
        )
        pinned = self.podman.exec(
            self.target_name, ["cat", "/root/.ssh/known_hosts"], check=False,
        ).stdout
        if entry.strip() not in pinned:
            raise TopologyError(
                f"{address} with the Node host key did not land in "
                f"{self.target_name}:/root/.ssh/known_hosts"
            )
        self._node_host_key = node_host_key
        return entry.strip()

    # -------------------------------------------------- secondary Node host
    def start_secondary_node(
        self, container: str, address: str, domains: Sequence[str],
    ) -> Dict[str, Any]:
        """Start a clean systemd host beside the Node, for a second registration.

        ``MN-ENV-CONTRACT`` drives the product's own ``node add`` a second time, and
        the Panel keys a node by its address, so that registration needs a host the
        first one does not already hold. The container gets the run's image,
        resolver and SSH preparation the Node had — the product's preflight reads
        both hosts the same way — but it is not one of the topology's declared
        roles: the case that needs it creates it, and its own teardown removes it.
        """
        image_tag = target_image.build(self.podman, self.distribution)
        self.podman.run(
            name=container,
            image_alias=image_tag,
            network=self.network,
            aliases=tuple(domains),
            privileged=True,
            environment={"DEBIAN_FRONTEND": "noninteractive"},
            systemd="always",
            extra_args=(
                "--ip", address,
                "--dns", self.plan.dns_ip,
                *[option for resolver in self.egress_resolvers for option in ("--dns", resolver)],
            ),
        )
        self.started.append(container)
        self.podman.wait_systemd(container, timeout_seconds=180)
        # The second Node is IPv4-only like the first one, so the product takes
        # the same branch on both hosts rather than one the runtime chose.
        self.podman.exec_bash(container, DISABLE_IPV6_SCRIPT, timeout=120)
        self.podman.exec_bash(container, NODE_SSH_SETUP_SCRIPT, timeout=120)
        return {
            "container": container,
            "address": address,
            "domains": sorted(domains),
            "systemd": "ready",
        }

    def pin_secondary_trust(self, container: str, address: str) -> Dict[str, str]:
        """Give the Panel access to a second Node host and pin its host key.

        The rule the first Node is held to applies to every address the operator
        provisions: the key is read from the host's own filesystem, pinned under
        the address the registration will use, and read back — an append that never
        arrived exits 0 and leaves an empty file.
        """
        public_key = self._panel_public_key()
        self.podman.exec(
            container,
            ["bash", "-c",
             "umask 077; mkdir -p /root/.ssh; chmod 0700 /root/.ssh; "
             "cat >> /root/.ssh/authorized_keys; chmod 0600 /root/.ssh/authorized_keys"],
            input_text=public_key + "\n",
            timeout=120,
        )
        authorized = self.podman.exec(
            container, ["cat", "/root/.ssh/authorized_keys"], check=False,
        ).stdout
        if self._key_blob(public_key) not in authorized:
            raise TopologyError(
                f"the Panel key did not land in {container}:/root/.ssh/authorized_keys"
            )
        host_key = self.podman.exec(
            container, ["cat", "/etc/ssh/ssh_host_ed25519_key.pub"],
        ).stdout.strip()
        if not host_key.startswith("ssh-ed25519 "):
            raise TopologyError(f"{container} has no ed25519 host key to pin for {address}")
        entry = f"{address} {host_key}\n"
        self.podman.exec(
            self.target_name,
            ["bash", "-c", "umask 077; mkdir -p /root/.ssh; cat >> /root/.ssh/known_hosts"],
            input_text=entry,
            timeout=120,
        )
        pinned = self.podman.exec(
            self.target_name, ["cat", "/root/.ssh/known_hosts"], check=False,
        ).stdout
        if entry.strip() not in pinned:
            raise TopologyError(
                f"{address} with the {container} host key did not land in "
                f"{self.target_name}:/root/.ssh/known_hosts"
            )
        return {
            "container": container,
            "address": address,
            "host_key_fingerprint": self._key_fingerprint(host_key),
            "panel_key_fingerprint": self._key_fingerprint(public_key),
        }

    def start_cascade_node(
        self, container: str, address: str, data_address: str, domains: Sequence[str],
    ) -> Dict[str, Any]:
        """Start a clean Cascade remote node host on both control and data subnets, pin SSH, and register DNS."""
        info = self.start_secondary_node(container, address, domains)
        self.podman.network_connect(container, self.data_network, ip=data_address)
        trust = self.pin_secondary_trust(container, address)
        self.add_dns_records({str(domain): {"A": [address]} for domain in domains})
        extra_hosts = getattr(self, "_cascade_engine_hosts", None)
        if extra_hosts is None:
            extra_hosts = {}
            self._cascade_engine_hosts = extra_hosts
        for domain in domains:
            extra_hosts[str(domain)] = str(address)
        if self._engine_image:
            lines = "".join(f"{address} {domain}\n" for domain in domains)
            self.podman.exec(
                self.engine_client_name,
                ["bash", "-c", "cat >> /etc/hosts"],
                input_text=lines,
                timeout=30,
            )
        info.update({
            "data_address": data_address,
            "trust": trust,
        })
        return info

    @staticmethod
    def _key_fingerprint(public_key: str) -> str:
        """The SHA256 fingerprint of an OpenSSH public key, computed without a key file."""
        fields = public_key.split()
        if len(fields) < 2:
            return ""
        blob = base64.b64decode(fields[1])
        digest = hashlib.sha256(blob).digest()
        return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")

    @staticmethod
    def _key_blob(public_key: str) -> str:
        """The base64 key material of a public key line, for substring proof of a pin."""
        fields = public_key.split()
        return fields[1] if len(fields) > 1 else ""

    # --------------------------------------------------------------- node add
    # The Panel registers the Node under this name; the container that runs
    # the Node image is named separately, so a later command that addresses
    # the registered node must not be handed the container's name.
    node_node_name = NODE_NODE_NAME

    def node_add_script(
        self, name: str = NODE_NODE_NAME, environment: Optional[Dict[str, str]] = None,
        address: Optional[str] = None, node_domain: Optional[str] = None,
        reality_domain: Optional[str] = None, vision_domain: Optional[str] = None,
        protocol_pack: Optional[int] = None,
    ) -> str:
        """The operator's ``node add`` for one Node, with optional inputs.

        The defaults address the topology's own Node; a case that provisions a
        disposable second host passes that host's address and names instead. An
        ``environment`` mapping becomes a command prefix, because a variable set
        in the container's creation environment never reaches the Node: the
        Panel's own shell is what forwards these over the SSH stdin stream.
        """
        address = address or self.plan.node_ip
        node_domain = node_domain or self.node_domain
        reality_domain = reality_domain or self.node_reality_domain
        if vision_domain is None:
            vision_domain = self.node_vision_domain
        arguments = [
            f"'{name}'",
            f"'{address}'",
            f"'{node_domain}'",
            f"'{reality_domain}'",
        ]
        vision = f"--vision-domain '{vision_domain}' " if vision_domain else ""
        pack_value = self.node_protocol_pack if protocol_pack is None else protocol_pack
        pack = f"--protocol-pack {matrix.normalize_pack(pack_value)} "
        command = f"bash {REPO_IN_CONTAINER}/gowave-auto.sh node add {pack}{vision}{' '.join(arguments)}"
        prefix = " ".join(
            f"{key}={shlex.quote(value)}" for key, value in sorted((environment or {}).items())
        )
        return f"{prefix} {command}" if prefix else command

    def node_add(
        self, name: str = NODE_NODE_NAME, *,
        environment: Optional[Dict[str, str]] = None,
        address: Optional[str] = None, node_domain: Optional[str] = None,
        reality_domain: Optional[str] = None, vision_domain: Optional[str] = None,
        protocol_pack: Optional[int] = None,
        observe: bool = True, evidence_prefix: Optional[str] = None,
    ) -> InstallOutcome:
        """Provision the Node through the operator's real ``node add`` path.

        The command runs on the Panel, over the same SSH transport and Panel API
        registration an operator uses; the harness only supplies the trusted
        host-key pin and the SSH identity the operator would establish first.

        The dispatch runs under the Panel-side argv observer, so this is the
        same observation the live runner makes: strace is installed on the
        Panel first, the trace is written there, and ``MN-ARGV-OBSERVER`` scans
        and removes it there. ``envp`` therefore never leaves this host. An
        observer that cannot be installed is recorded in the facts rather than
        raised — an unobserved deployment is still a deployment — and the case
        that needs the observation refuses without it.

        ``observe=False`` runs the command without touching that trace, so a
        dispatch that is not the deployment under observation cannot erase what
        the deployment left behind.
        """
        script = self.node_add_script(
            name, environment=environment, address=address,
            node_domain=node_domain, reality_domain=reality_domain,
            vision_domain=vision_domain, protocol_pack=protocol_pack,
        )
        if observe:
            self.argv_observer = argv_probe.ensure_strace(self.podman, self.target_name)
            if self.argv_observer["ok"]:
                self.podman.exec_bash(
                    self.target_name, argv_probe.trace_reset_script(), check=False,
                )
                script = argv_probe.strace_prefix(
                    argv_probe.TRACE_PATH, self.argv_observer["limit"],
                ) + script
        started = time.monotonic()
        proc = self.podman.exec_bash(
            self.target_name, script, check=False, timeout=NODE_ADD_TIMEOUT_SECONDS,
        )
        outcome = InstallOutcome(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration=time.monotonic() - started,
            command=script,
        )
        prefix = evidence_prefix or self.node_add_evidence_prefix
        self.context.evidence_text(f"{prefix}.stdout.log", outcome.stdout)
        self.context.evidence_text(f"{prefix}.stderr.log", outcome.stderr)
        return outcome

    def evidence(self, outcome: Optional[InstallOutcome] = None) -> Dict[str, Any]:
        record = super().evidence(outcome)
        record.update({
            "node_ip": self.plan.node_ip,
            "node_container": self.node_name,
            "node_domain": self.node_domain,
            "node_reality_domain": self.node_reality_domain,
            "node_vision_domain": self.node_vision_domain or "",
            "data_node_ip": self.plan.data_node_ip,
            "untrusted_ip": self.plan.untrusted_ip,
            "untrusted_container": self.untrusted_name,
            "role_inventory": self.roles(),
            "roles_started": list(self.started),
            "pre_install_node": getattr(self, "node_clean_facts", {}),
        })
        return record


@dataclass
class PanelOnlyTopology(MultiNodeTopology):
    """The Panel and the Cover site on one host, its nodes somewhere else.

    ``gowave-auto.sh install --panel-only`` deploys the Panel, the cover and
    nothing that listens for tunnel traffic: no GoWave Node, no Xray, no inbound
    port. A Panel-only deployment has no local node, so every node it ever has
    arrives through the operator's own ``node add`` — which is why this topology
    starts the same clean Node host the Multi-Node one does. A registration
    that no host could receive cannot be proven, and the first registration after
    this install is exactly what the squad fix has to answer for.

    What it keeps from the Panel contour is the Panel, the resolver, the ACME
    fixture and the API; what it drops is the traffic plane and the Vision
    lineage, which this mode has nowhere to terminate.
    """

    # The Panel's IPv6 stack is not part of what this mode claims, so the host
    # keeps the plain IPv4 shape the All-in-One contour installs.
    ipv6_host: bool = False
    target_role: str = "panel-only"
    setup_topology = "panel-only"
    # The registration is the same product command the Multi-Node contour runs,
    # and its evidence must not be filed under that contour's prefix.
    node_add_evidence_prefix: str = "panel-only-node-add"

    def __post_init__(self) -> None:
        if self.vision_domain is not None or self.node_vision_domain is not None:
            raise ValueError(
                "the Panel-only topology deploys no traffic plane, so it has no Vision domain"
            )
        super().__post_init__()
        # The host is not an All-in-One one, and two topologies in one run
        # directory must not share a container name.
        self.target_name = self.context.resource_name("panel")

    def roles(self) -> List[Dict[str, Any]]:
        """The Multi-Node inventory with the Panel described as what it now is."""
        inventory = super().roles()
        for role in inventory:
            if role["role"] == "panel":
                role["role"] = "panel"
                role["purpose"] = (
                    "Panel-only host the operator installs: Panel, NGINX and the Cover site, "
                    "with no Node, Xray or inbound listener."
                )
        return inventory

    def install_script(self, vision_domain: Optional[str] = None) -> str:
        """The operator's Panel-only command, which carries no Vision argument.

        ``_install`` offers every topology a domain slot because the All-in-One
        install can be re-run against a name that will fail to be issued; this
        mode has nowhere to terminate one, so a request for it is refused here
        instead of being dropped from the command line.
        """
        if vision_domain is not None:
            raise ValueError(
                "the Panel-only topology deploys no traffic plane, so it has no Vision domain"
            )
        arguments = [self.panel_domain, self.reality_domain, self.admin_email]
        quoted = " ".join(f"'{value}'" for value in arguments)
        return f"{self.routing_prefix()}bash {REPO_IN_CONTAINER}/gowave-auto.sh install --panel-only {quoted}"

    def install(self) -> InstallOutcome:
        return self._install("panel-only-install")

    def reinstall(self) -> InstallOutcome:
        return self._install("panel-only-reinstall")

    def echo_allow_sources(self) -> List[str]:
        """Authorize Panel + all up to 3 remote Cascade node data-plane egress IPs."""
        return [
            str(self.plan.data_target_ip),
            str(self.plan.data_node_ip),
            str(self.plan.data_second_node_ip),
            str(self.plan.data_third_node_ip),
        ]

    def evidence(self, outcome: Optional[InstallOutcome] = None) -> Dict[str, Any]:
        record = super().evidence(outcome)
        record["installation_mode"] = "panel-only"
        return record


# Which class rebuilds a kept run's contour, keyed by the name the record carries.
# A record naming a topology this module cannot rebuild is refused rather than
# guessed at.
ADOPTABLE = {
    "aio": AioTopology,
    "multi-node": MultiNodeTopology,
    "panel-only": PanelOnlyTopology,
}

# The containers every complete record of a contour must name. The engine client
# is absent on purpose: it is started on demand, so a cell that never needed one
# is complete without it. A record missing any of these was written by a create
# that stopped halfway, and adopting it would run cases against a half-built cell.
SETUP_CONTAINER_ROLES: Dict[str, Sequence[str]] = {
    "aio": ("dns", "target", "echo", "client", "acme"),
    "multi-node": ("dns", "target", "echo", "client", "acme", "node", "untrusted"),
    "panel-only": ("dns", "target", "echo", "client", "acme", "node", "untrusted"),
}


def adopt_acme_fixture(podman: Any, record: Dict[str, Any]) -> acme_fixture.AcmeFixture:
    """Rebuild the ACME fixture object for a kept container, without starting it.

    The fixture's CA material lives in the directory the kept container mounts, so
    the object is reconstructed around that directory and the published management
    port the record carries. Nothing is generated and nothing is started: a second
    Pebble would issue from a second root and invalidate the lineage the kept host
    already serves.
    """
    directory = Path(str(record["fixtures"]["acme"]))
    port = int((record.get("acme") or {}).get("management_host_port") or 0)
    fixture = acme_fixture.AcmeFixture(
        podman,
        str(record["network"]["control"]["name"]),
        directory=directory,
        extra_args=(
            "--ip", str(record["addresses"]["pebble"]),
            "--dns", str(record["addresses"]["dns"]),
        ),
        management_host_port=port or None,
    )
    fixture.ca = acme_fixture.FixtureCA(
        directory=directory,
        root_cert=directory / "fixture-root.crt",
        root_key=directory / "fixture-root.key",
    )
    # The container is addressed by the name the kept run gave it, not by the name
    # this instance's context would mint: the record is the only account of it.
    fixture.name = str(record["containers"]["acme"])
    return fixture


def adopt_topology(podman: Any, record: Dict[str, Any]) -> AioTopology:
    """Rebuild a kept run's topology from its setup record, creating nothing.

    The plan comes from the record rather than from ``allocate_plan``: the kept
    containers hold addresses in the recorded subnets, and a freshly allocated
    pair would address hosts that are not there. ``AioTopology.__post_init__``
    allocates only when it was given no plan, so passing one is what makes this
    path allocation-free, and ``create`` refuses once ``adopted_from`` is set.
    """
    kind = str(record["topology"])
    if kind not in ADOPTABLE:
        raise TopologyError(
            f"the setup record names topology {kind!r}, which this suite cannot rebuild "
            f"(known: {', '.join(sorted(ADOPTABLE))})"
        )
    domains = record["domains"]
    network = record["network"]
    plan = NetworkPlan(
        subnet=str(network["control"]["subnet"]),
        data_subnet=str(network["data"]["subnet"]),
    )
    shared: Dict[str, Any] = {
        "distribution": str(record["distribution"]),
        "panel_domain": str(domains["panel"]),
        "reality_domain": str(domains["reality"]),
        "vision_domain": str(domains["vision"]) or None,
        "admin_email": str(record["admin_email"]),
        "plan": plan,
        "egress_resolvers": [str(entry) for entry in record["egress_resolvers"]],
        "panel_version": str(record.get("panel_version") or "").strip() or None,
    }
    packs = record.get("protocol_pack") or {}
    if kind == "aio":
        host: AioTopology = AioTopology(
            podman,
            protocol_pack=int(packs.get("panel") or 3),
            **shared,
        )
    else:
        host = ADOPTABLE[kind](
            podman,
            node_domain=str(domains["node"]),
            node_reality_domain=str(domains["node_reality"]),
            node_vision_domain=str(domains["node_vision"]) or None,
            **(
                {
                    "protocol_pack": int(packs.get("panel") or 3),
                    "node_protocol_pack": int(packs.get("node") or 3),
                }
                if kind == "multi-node" else {}
            ),
            **shared,
        )
    return host._restore_from_setup(record)
