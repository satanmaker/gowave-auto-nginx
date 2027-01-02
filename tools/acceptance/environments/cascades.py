"""Каскадные переходы единой приёмки на уже установленной Панели."""
from tools.podman_e2e import cascade_e2e, cascade_upgrade


PO_CASES = {
    "po-cascade-pair": cascade_e2e.case_po_cascade_pair,
    "po-cascade-pair-neg": cascade_e2e.case_po_cascade_pair_neg,
    "po-cascade-direct": cascade_e2e.case_po_cascade_direct_probe,
    "po-cascade-auto": cascade_e2e.case_po_cascade_auto,
    "po-cascade-shared": cascade_e2e.case_po_cascade_shared,
    "po-cascade-upgrade": cascade_upgrade.case_po_cascade_upgrade,
    "po-cascade-fanout": cascade_e2e.case_po_cascade_fanout,
    "po-cascade-fanout-neg": cascade_e2e.case_po_cascade_fanout_neg,
}


def supported_keys(states=("panel-pair", "panel-three")):
    return {f"{state}/{case}" for state in states for case in PO_CASES}


def transition(product, key, facts):
    suffix = key.split("/", 1)[1] if "/" in key else key
    function = PO_CASES.get(suffix)
    if function is None:
        return None
    facts["phase"] = "cascade"
    result = function(product)
    facts["phase"] = "verified"
    facts["cascade"] = result
    return result
