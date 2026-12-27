"""The versioned protocol/client matrix, enumerated as executable tuples.

``tests/cases/matrix.yaml`` is the checked-in contract: which inbounds each
protocol pack carries, which clients must traverse each of them, the stable
case id per tuple, and how many positive cases each topology/pack combination
owes. The suite builds its data-plane cases from this module, so a case id
cannot drift from the matrix and a matrix edit cannot silently add a case the
harness never runs.

A protocol pack is chosen per node: 1 is the basic set (REALITY, XHTTP and
Hysteria2), 2 adds TLS Vision, 3 adds the compatibility transports (WebSocket
and Trojan gRPC) to the basic set, and 4 carries both. An inbound belongs to a
pack when its ``packs`` list in the manifest names that number.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"

# The four protocol packs the product ships. A pack number is the only way to
# select an inbound set; nothing here infers a pack from a separate flag.
PROTOCOL_PACKS: Tuple[int, ...] = (1, 2, 3, 4)
# The packs that carry the optional Vision inbound need a third domain; the
# packs that carry WebSocket and Trojan gRPC are the compatibility sets.
VISION_PACKS: Tuple[int, ...] = (2, 4)
COMPAT_PACKS: Tuple[int, ...] = (3, 4)
VISION_INBOUND = "VISION"
COMPAT_INBOUNDS: Tuple[str, ...] = ("WS", "TROJAN-GRPC")

AIO = "aio"
MULTI_NODE = "multi-node"
# The Panel and the cover site without a traffic plane: it carries no protocol
# pack because it has no node to configure an inbound set on.
PANEL_ONLY = "panel-only"


def load(path: Path = MATRIX_PATH) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def geodata(data: Dict[str, Any]) -> Dict[str, Any]:
    """The pinned geodata delivery contract declared in ``tests/cases/matrix.yaml``."""
    section = data.get("geodata")
    if not isinstance(section, dict):
        raise ValueError("tests/cases/matrix.yaml must declare a geodata mapping")
    return section


def product(data: Dict[str, Any]) -> Dict[str, str]:
    """The product versions a deployment configures, as strings.

    Every consumer compares these against what a binary reported, so a key the
    matrix omits is absent rather than a `None` a matcher would read as "any
    version", and a pin that is present is always text.
    """
    pinned = data.get("product") or {}
    return {str(key): str(value) for key, value in pinned.items() if value is not None}


def normalize_pack(pack: Any) -> int:
    """A protocol pack number, refused unless it is one the product ships."""
    if isinstance(pack, bool) or not isinstance(pack, int) or pack not in PROTOCOL_PACKS:
        raise ValueError(
            f"protocol pack must be one of {', '.join(str(entry) for entry in PROTOCOL_PACKS)}, "
            f"not {pack!r}"
        )
    return pack


def pack_includes_vision(pack: Any) -> bool:
    return normalize_pack(pack) in VISION_PACKS


def pack_includes_compat(pack: Any) -> bool:
    return normalize_pack(pack) in COMPAT_PACKS


def vision_base_pack(pack: Any) -> int:
    """The same transport set without Vision: pack 2 becomes 1, pack 4 becomes 3."""
    selected = normalize_pack(pack)
    if selected in VISION_PACKS:
        return selected - 1
    return selected


def pack_inbounds(data: Dict[str, Any]) -> Dict[int, List[Dict[str, Any]]]:
    """Every declared protocol pack, mapped to the inbounds it carries."""
    return {pack: inbounds(data, pack) for pack in PROTOCOL_PACKS}


def _inbound_packs(inbound: Dict[str, Any]) -> Tuple[int, ...]:
    declared = inbound.get("packs")
    if not isinstance(declared, list) or not declared:
        raise ValueError(
            f"the inbound {inbound.get('id')!r} names no protocol packs it belongs to"
        )
    return tuple(normalize_pack(value) for value in declared)


def inbounds(data: Dict[str, Any], pack: int = 1) -> List[Dict[str, Any]]:
    """The inbounds an install carrying the selected protocol pack runs.

    Matrix order is preserved: it is the order the cases are declared and run.
    """
    selected = normalize_pack(pack)
    return [
        inbound
        for inbound in data.get("inbounds") or []
        if selected in _inbound_packs(inbound)
    ]


def inbound(data: Dict[str, Any], inbound_id: str) -> Dict[str, Any]:
    for candidate in data.get("inbounds") or []:
        if candidate.get("id") == inbound_id:
            return candidate
    raise KeyError(f"the matrix declares no inbound {inbound_id!r}")


def inbound_packs(inbound_id: str, data: Optional[Dict[str, Any]] = None) -> Tuple[int, ...]:
    """The protocol packs one declared inbound belongs to."""
    data = data if data is not None else load()
    return _inbound_packs(inbound(data, inbound_id))


def declared_inbounds(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every inbound the manifest declares, in matrix order, across all packs."""
    return list(data.get("inbounds") or [])


def declared_tuples(data: Dict[str, Any]) -> List[Tuple[Dict[str, Any], str]]:
    """Every declared (inbound, client) pair the matrix can exercise."""
    return [
        (candidate, client)
        for candidate in declared_inbounds(data)
        for client in clients(data, data_plane_only=True)
    ]


def clients(data: Dict[str, Any], data_plane_only: bool = False) -> List[str]:
    """Every client the matrix pins, or only those that carry proxy traffic."""
    rows = data.get("clients") or []
    return [
        str(client["id"])
        for client in rows
        if not data_plane_only or client.get("data_plane", True) is not False
    ]


def tuples(data: Dict[str, Any], pack: int = 1) -> List[Tuple[Dict[str, Any], str]]:
    """Every (inbound, client) pair the selected protocol pack must exercise.

    The tuple runs the client's own subscription and proxies through it.
    sing-box is pinned as a client of the `/singbox` representation only: its
    body is a whole configuration for every profile rather than a subscription a
    client can import, so it is checked with `sing-box check` instead of being
    launched as a data-plane client, and it adds no tuple.
    """
    return [
        (candidate, client)
        for candidate in inbounds(data, pack)
        for client in clients(data, data_plane_only=True)
    ]


def case_id(data: Dict[str, Any], topology: str, inbound_id: str, client: str, node: str = "") -> str:
    """The stable case id the matrix declares for one tuple."""
    pattern = str((data.get("topologies") or {}).get(topology, {}).get("case_id_pattern") or "")
    if not pattern:
        raise KeyError(f"the matrix declares no case id pattern for {topology!r}")
    values = {"node": node, "inbound": inbound_id, "client": client}
    try:
        return pattern.format(**values)
    except KeyError as exc:
        raise KeyError(f"the {topology} case id pattern needs {exc} which the tuple does not carry")


def pack_pairs(data: Dict[str, Any]) -> List[str]:
    """The Multi-Node pack pairs the manifest declares a positive count for."""
    declared = (data.get("topologies") or {}).get(MULTI_NODE, {}).get("protocol_pack_pairs")
    if not isinstance(declared, list) or not declared:
        raise KeyError("the matrix declares no protocol_pack_pairs for multi-node")
    return [str(entry) for entry in declared]


def combination(
    topology: str, pack: Optional[int] = None, node_pack: Optional[int] = None,
) -> str:
    """The matrix key that names the selected per-node protocol packs.

    The All-in-One topology has one node and therefore one pack number; the
    Multi-Node topology names both: the Panel's pack and the Node's pack as
    ``panel-node``. The Panel-only topology carries no traffic plane, so it has
    no pack combination.
    """
    if topology == AIO:
        if pack is None:
            raise KeyError("the AIO topology takes one protocol pack")
        if node_pack is not None:
            raise KeyError("the AIO topology has no Remote node to configure a pack on")
        return str(normalize_pack(pack))
    if topology == MULTI_NODE:
        if pack is None or node_pack is None:
            raise KeyError(
                "the Multi-Node topology names the Panel pack and the Node pack"
            )
        return f"{normalize_pack(pack)}-{normalize_pack(node_pack)}"
    if topology == PANEL_ONLY:
        if pack is not None or node_pack is not None:
            raise KeyError(
                "the Panel-only topology has no traffic plane, so it configures no protocol pack"
            )
        return "none"
    raise KeyError(f"no protocol pack combination is defined for {topology!r} yet")


def positive_count(
    data: Dict[str, Any], topology: str, pack: Optional[int] = None,
    node_pack: Optional[int] = None,
) -> int:
    """How many positive cases the matrix owes for the selected pack combination."""
    counts = (data.get("topologies") or {}).get(topology, {}).get("positive_case_counts") or {}
    key = combination(topology, pack, node_pack)
    if key not in counts:
        raise KeyError(f"the matrix declares no positive case count for {topology}/{key}")
    return int(counts[key])


def runtime_budget_seconds(data: Dict[str, Any], topology: str) -> int:
    """The wall-clock budget the manifest declares for one topology's suite.

    A suite that ran longer than this has left the envelope the matrix promised,
    so the value is the run's deadline rather than a suggestion: the entrypoint
    takes it as the default and refuses to widen it.
    """
    declared = (data.get("topologies") or {}).get(topology, {}).get("runtime_budget_seconds")
    if not isinstance(declared, int) or declared <= 0:
        raise KeyError(f"the matrix declares no runtime_budget_seconds for {topology!r}")
    return declared


def tier_budget_seconds(data: Dict[str, Any], tier: str) -> int:
    """The wall-clock budget the manifest declares for a whole gate tier.

    ``runtime_budget`` is a mapping of ``<tier>_total_seconds`` to seconds, so
    ``pre_push`` and ``pr`` are read out of it instead of being restated in the
    entrypoints that honour them.
    """
    budgets = data.get("runtime_budget") or {}
    declared = budgets.get(f"{tier}_total_seconds")
    if not isinstance(declared, int) or declared <= 0:
        raise KeyError(f"the matrix declares no runtime_budget.{tier}_total_seconds")
    return declared
