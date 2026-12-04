# Proposal

## Why

The product has exactly one Panel: the one installed on the host that runs the entrypoint. That host is the single control plane for nodes and subscriptions, and GoWave has no second-Panel architecture to target. The keep/add-node flow nevertheless carries a "Panel not on this host" path — it asks for a Panel domain, verifies it over HTTPS, offers a certificate-fingerprint confirmation, and skips the node-inventory read with a note that the name is checked on registration.

That path cannot succeed and the note is false. Registration is a local operation: `gowave-auto.sh:1576` builds `GoWaveClient("http://127.0.0.1:3000")`, the admin password comes from this host's `/root/gowave-credentials.txt` (`:1542`), and the `PANEL_URL` that file carries is never read by `gowave-auto.sh` at all. On a host without the Panel the step either reports "Panel admin password is missing; refusing node registration" or fails to connect — after the operator has typed a domain, a certificate fingerprint and SSH credentials. The branch is also reachable on a host where the Panel *does* run: when `detect_local_panel` finds no evidence, the same path is taken and the inventory is refused for the wrong reason, so the name list and the name collision check disappear exactly where they would work.

## What Changes

- **BREAKING** (prompt surface): the add-node flow never asks for a Panel domain and never verifies a Panel over HTTPS. When no local Panel is found it refuses, names the reason, and changes nothing.
- Delete the "Use this local Panel? [y/N]" confirmation as well: with one possible Panel the question has a single answer, and in the code it only acts as a cancel switch — answering N prints "cancelled" and returns. The detection line becomes a statement carrying a `Ctrl+C` hint, and nothing is mutated before the first question.
- Delete the concept of Panel locality from the code: `panel_is_local` as a parameter, `wizard_panel_address_is_bare`, `wizard_panel_certificate_fingerprint`, the TLS/fingerprint half of `wizard_verify_panel_api`, and the twelve `wizard.add_node.enter_panel` / `wizard.panel_verify.*` message keys in both language blocks.
- Reword the UNVERIFIED result, which today says a Panel on another host cannot be read here; after the change the only reason is a failed loopback read, and the sentence has to say so.
- Decide the inventory read by capability instead of by flag: the read happens whenever this host's credentials can read the Panel over the loopback. A Panel detected on this host therefore always has its inventory listed and its names checked.
- Rewrite the two refusal messages to state the reason: the Panel is installed here but its service is not active, or no Panel is installed here at all.
- Rewrite the acceptance case `MN-ADD-NODE-REFUSED` from "a Panel whose API verification fails" to "a host where no local Panel is present", keeping its claim that no Worker mutation and no credential transmission happen.
- Correct the statements that currently promise the removed path in `README.md`, `README.ru.md` and `docs/SETUP_WIZARD.md`.

Out of scope: any way to manage a Panel over the network; the decision that the wizard runs on the Panel host is unchanged and this change only removes the leftover that contradicted it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `lifecycle-management`: the requirement "The unified menu can add nodes to an existing Panel" loses every statement about a Panel off this host — the HTTPS targeting, the certificate-fingerprint confirmation and the "ask for the Panel address" fallback — and gains the refusal.
- `podman-e2e`: the add-node refusal scenario inside "Independent Multi-Node acceptance topology" and "Independent Panel-only acceptance topology" changes its premise from a failed Panel API verification to the absence of a local Panel.

## Impact

`modules/wizard.sh` (verification, inventory read, name reader, and the `panel_is_local` argument threading through onboarding and retry helpers), `gowave-auto.sh` (the menu's no-local-Panel branch), `modules/i18n.sh` (both blocks), `tests/test_wizard.py`, the acceptance drivers `tools/podman_e2e/{aio,multi_node,panel_only}.py` with `tests/test_podman_multi_node.py` and `tests/test_podman_panel_only.py`, `tests/cases/catalog.yaml` and the crate's evidence facts, and the three documents. No data migration and no compatibility shim: a Panel that is not on this host was never supported, so no state or credentials exist for it.
