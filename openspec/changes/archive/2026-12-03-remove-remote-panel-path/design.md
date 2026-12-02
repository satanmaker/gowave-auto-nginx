# Design

## Context

See [proposal.md](proposal.md) for the motivation. The code that carries the removed path, measured on 2026-11-29 at `b77e60f`:

- `modules/wizard.sh:728-804` — `wizard_verify_panel_api` splits into a loopback branch and a `https://<domain>` branch with a certificate-fingerprint confirmation; `wizard_panel_address_is_bare` (`:698`) and `wizard_panel_certificate_fingerprint` (`:711`) exist only for that second branch.
- `modules/wizard.sh:1445-1510` — `wizard_panel_inventory_names(address, is_local, …)` refuses to read at all when `is_local != yes` (`:1449`), returning 2.
- `modules/wizard.sh:1559-1593` — `wizard_read_panel_worker_name` turns that 2 into the "remote Panel" notice and skips the collision check.
- `panel_is_local` is threaded as an argument through `wizard_verify_node_registration`, `_wizard_onboard_record`, `_retry_single_node`, `_retry_held_registration` and `_offer_selective_retry` (≈12 sites in `modules/wizard.sh`, 4 in `gowave-auto.sh`), and every one of those callers passes `yes` except the deleted menu branch.
- `gowave-auto.sh:2576-2581` — the only place an operator can type a Panel address.

Registration is loopback-only in all five call sites (`gowave-auto.sh:749, :1576, :2154, :2258, :2360`) and authenticates from `/root/gowave-credentials.txt` (`:559, :954, :1542`).

## Goals / Non-Goals

**Goals:**

- One Panel, local, as the only target of the add-node flow, expressed in the code as a fact rather than as a flag that callers can set wrongly.
- A refusal an operator can act on, printed before any question, credential or mutation.
- The node inventory available wherever the Panel is reachable from this host, regardless of how detection found it.

**Non-Goals:**

- Any network-facing Panel management, credentials for a foreign Panel, or an HTTPS API base.
- Changing how a Panel is detected (the three sources stay) or how onboarding authenticates the Worker.
- Touching the install flow's own Panel checks, which never used this path.

## Decisions

1. **Delete, do not soften.** The functions, keys and the `panel_is_local` parameter go; no always-`yes` parameter and no "reserved for future" comment stays behind. A vestigial flag is how the branch grows back, and every caller already passed `yes`. Alternative considered: keep the parameter and default it, which would leave a second way to express the same fact. The same rule reaches the wording: `wizard_verify_node_registration` still returns 2 when the loopback read fails (`modules/wizard.sh:1520`), so UNVERIFIED stays reachable and its sentence is rewritten to name the unreadable node list instead of another host.
2. **The Panel is proved present by the loopback, not by the detection flag.** `detect_local_panel` answers *where the domain comes from* and *why we refuse*; `curl http://127.0.0.1:3000/api/system/health` answers *is the API here*; the credentials file answers *may this host speak for it*. Only the first decides wording, the second two decide capability.
3. **The inventory read drops its locality argument.** `wizard_panel_inventory_names` always reads `127.0.0.1:3000` with `ADMIN_USERNAME`/`ADMIN_PASSWORD`; a failed read is rc 1 (retry offered, as today) and a missing password is the same rc 1 with its own reason. rc 2 disappears, and the association-check arguments move from `$3`/`$4` to `$2`/`$3` at the three internal call sites. Consequence: a Panel detected on this host can no longer be "unverifiable", because the read no longer depends on how it was found.
4. **Two refusals, chosen by the detection status.** Status 2 (unit installed, service inactive) names the unit to start; status 1 (no evidence on this host) states that nodes are added only from the Panel host. Both change nothing and ask nothing. Alternative considered: one generic message, rejected because the operator's next action differs — start a service versus move the script.
5. **The certificate check of a typed domain is dropped, not relocated.** The domain is no longer typed; it comes from this host's own configuration, and its certificate was validated by ACME when the Panel was installed. Alternative considered: verify `https://<detected-domain>` instead of the loopback — rejected because the mutations go to the loopback and a name that does not resolve from this host (split-horizon DNS, a fresh install) would refuse a perfectly valid local operation.
6. **The acceptance case keeps its identity and its claim.** `MN-ADD-NODE-REFUSED` still asserts that no Worker deployment and no credential transmission follow a Panel that cannot serve; only its trigger changes, and the evidence facts shrink to `refusal_reported`, `mutation_boundary_reached`, `wizard_returncode`, `panel_node_names_before/after`. The `cmd_node` sentinel that makes the claim observable stays. Alternative considered: delete the case — rejected, the "no mutation without a working local Panel" guard is worth keeping and the three drivers already exist.
7. **Delta scenario headings keep their names.** `openspec validate --strict` refuses a MODIFIED block that drops a heading the main spec holds, so "No local Panel or multiple candidates are found" and "An unverified certificate or a plaintext address is refused" keep their names and gain the refusal as their outcome. The second now means: any address that is not this host's Panel is refused before credentials, which is the truthful reading of the same guard.
8. **The "Use this local Panel? [y/N]" confirmation goes with the branch.** Measured in `gowave-auto.sh:2558-2564`: `Y` continues and `N` prints "Добавление узла отменено" and returns — the answer selects nothing, so the prompt is a cancel switch wearing the shape of a choice. With one possible Panel that shape is a lie about the surface. Alternative considered: keep it as `Продолжить? [Y/n]`, rejected because the operator has typed nothing yet, nothing is mutated, and the only thing a cancel buys is a message. The detection line keeps the domain and gains a `Ctrl+C` hint, so the exit is still named where it is needed.

## Risks / Trade-offs

- A Panel that runs here but is invisible to all three detection sources now refuses instead of proceeding into a registration that would have worked → accepted: this project's own install writes the unit and `/opt/gowave/.env`, so at least that source answers; a foreign or hand-made install was never a supported target.
- The certificate of the panel domain is no longer re-checked at add-node time → mitigated by ACME validation at install and by the fact that the domain is no longer operator-supplied.
- Removing `panel_is_local` shifts positional arguments inside `modules/wizard.sh` → mitigated by `bash -n`, ShellCheck, the `test_wizard.py` suite, and a grep proving no `panel_is_local` remains anywhere.
- The three acceptance drivers reuse `aio.ADD_NODE_REFUSED_PANEL` → their fakes are updated in one edit each, and the multi-node/panel-only unit tests that assert the case facts are updated with them.

## Migration Plan

No data migration: nothing was ever stored for a foreign Panel. Rollback is `git revert`; the deleted path wrote no state of its own.

## Open Questions

None.
