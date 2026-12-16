# Spec Delta: Release Artifacts

## ADDED Requirements

### Requirement: Cascade runtime modules and CLI documentation stay synchronized
The checked-in runtime distribution allow-list (`packaging/runtime-files.txt`) SHALL list every shipped Cascade Python module (`modules/cascade.py`, `modules/cascade_backup.py`, `modules/cascade_cli.py`), and `README.md` and `README.ru.md` SHALL document the `cascade` subcommand with matching executable bash blocks, matching ASCII inline technical identifiers, and zero forbidden terminology.

#### Scenario: Runtime selection and paired bilingual documentation pass CI checks
- **WHEN** `tests.test_runtime_distribution`, `tests.test_readme`, and `tests.test_terminology_guard` run against the repository
- **THEN** all checked-in `modules/` and `assets/` files match `packaging/runtime-files.txt` and `gowave-auto.sh cascade` is documented consistently in both `README.md` and `README.ru.md`
