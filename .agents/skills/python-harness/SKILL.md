---
name: python-harness
description: Change the Python acceptance harness of GoWave Auto NGINX - tools/, tools/podman_e2e/ and modules/*.py - and prove it with standalone audits and real journeys without a unittest class registry. Use for a правка tools/podman_e2e, to fix a harness helper, change result/v2 or a catalog/audit command, or add a helper under modules/.
---

Change Python harness code so the static audits, case catalog and real-process
checks stay green. The old `tests/run_ci.py` suite registry and `tools/tests/`
were removed; do not add unit classes or a new registry.

## Procedure

1. **Find callers by grep**, not by symbol graph: the product path is Bash
   inside SSH heredocs and many references are literal strings. Grep the module
   stem, function name and case id before changing or deleting anything.
2. **Keep the case-catalog contract.** A case is declared in the suite module
   (`aio.py`/`multi_node.py`/`panel_only.py`) with literal evidence keys and in
   catalog/behaviors/traceability. Run `catalog generate` after edits.
3. **Keep static obligations in standalone audits**, not in unittest files:
   `tools.source_syntax`, `terminology_guard`, `readme_audit`, `ci_audit`,
   `mock_audit`, `runtime_inventory`, `podman_e2e.catalog`, `trace`,
   `podman_e2e.gate`, `podman_e2e.harness_audit`, `test_map`,
   `verification_migration`. `harness_audit` covers real blocked descendants in
   result/v2, `summary.json`, live status, `--only`/`--reuse`, heavy-step
   budgets, image-cache pinning and the pre-push CLI using real files and child
   processes.
4. **No semantic substitutes.** `python3 -m tools.mock_audit` refuses
   `unittest.mock`, `MagicMock`, monkeypatching and shadowed system binaries in
   active code. A fault is injected with a real file, process or network state.
5. **Check the side that makes the claim.** The harness audits read result/v2
   files, real CLI exit codes, `/proc` status and child exit statuses; do not
   assert wrapper exit statuses as if they were the product's.
6. **Syntax and targeted checks:** compile touched Python files
   (`python3 -m py_compile`), then run the cheapest relevant audit; after
   changing a case declaration run catalog/trace/gate checks; after changing an
   accounted file update `migration.yaml` baseline and run
   `verification_migration check`.

Python floor is 3.10+; prefer standard library and PyYAML (CI installs it
explicitly). A bounded poll is a `wait_` helper; avoid `while True` with an
unbounded sleep.

## Commands

```bash
python3 -m py_compile <changed.py>
python3 -m tools.source_syntax --self-check
python3 -m tools.mock_audit --self-check
python3 -m tools.podman_e2e.harness_audit --self-check
python3 -m tools.podman_e2e.catalog generate
python3 -m tools.podman_e2e.catalog check
python3 -m tools.podman_e2e.trace --strict
python3 -m tools.podman_e2e.gate --check
python3 -m tools.verification_migration check
```

## Reporting

Name the audits that ran and their actual output; if no real Podman or QEMU
journey ran, say so—declaration checks prove only mapping. If an audit fails
twice for the same cause, report the cause instead of another blind edit.
