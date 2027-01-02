"""Каскадные переходы единой приёмки на уже установленной Панели."""
from tools.podman_e2e import cascade_e2e, cascade_upgrade


PO_CASES = {
    "panel-pair": {
        "po-cascade-pair": cascade_e2e.case_po_cascade_pair,
        "po-cascade-upgrade": cascade_upgrade.case_po_cascade_upgrade,
        "po-cascade-pair-neg": cascade_e2e.case_po_cascade_pair_neg,
    },
    "panel-three": {
        "po-cascade-fanout": cascade_e2e.case_po_cascade_fanout,
        "po-cascade-fanout-neg": cascade_e2e.case_po_cascade_fanout_neg,
        "po-cascade-direct": cascade_e2e.case_po_cascade_direct_probe,
    },
}


def supported_keys():
    return {f"{state}/{case}" for state, cases in PO_CASES.items() for case in cases}


def transition(product, key, facts):
    state, _, suffix = key.partition("/")
    function = PO_CASES.get(state, {}).get(suffix)
    if function is None:
        raise ValueError(f"Неизвестный каскадный переход {key}")
    facts["phase"] = "cascade"
    result = function(product)
    facts["phase"] = "verified"
    facts["cascade"] = result
    return result
