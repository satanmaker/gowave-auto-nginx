---
name: bash-change
description: Change Bash code here in the order that catches breakage cheapest first — locate the code and payload-heredoc copies, edit atomically, then run bash -n, ShellCheck (or report it not run) and the standalone static audits. Use when the user asks for a правка bash-модуля, to change gowave-auto.sh, gowave-node-auto.sh, assets/backup/gowave-backup.sh, a modules/*.sh submodule or a tests/*.sh case, or says "edit shell script", "fix the installer script", "правка скрипта".
---

Apply one shell change and report only the checks that actually ran. The old
unittest suites are removed; static checks are standalone commands. Do not add
unit-style checks in any language or form, including inside shell heredocs,
self-checks or CI steps; behaviour is proved by a real process on real files or
by an acceptance journey.

## Procedure

1. **Locate the code, including heredoc copies.** In `gowave-node-auto.sh` most
   of the file is payload text inside heredocs streamed over SSH and the same
   function bodies appear in several copies. For a mechanical rewrite count
   matches first (`grep -c '^func_name()' gowave-node-auto.sh`) and require
   exactly the expected number; re-anchor instead of widening a pattern.
2. **Keep failure paths intact.** Every script and SSH payload starts with
   `set -Eeuo pipefail`. Register `mktemp -d` via `track_temp_dir`
   (`modules/tempdir.sh`); never rely on a `RETURN` trap. Resolve `rm -rf`
   paths with `realpath -m` under an owned directory (`require_tree_under`).
   Quote expansions and redirect `< /dev/null` in loops or streamed commands.
3. **Syntax check** every edited script with `bash -n`.
4. **ShellCheck** exactly as CI does; if absent, report "ShellCheck not run on
   this host" and never present it as passing. `.shellcheckrc` carries the
   source paths; run from the repository root.
5. **Standalone static audits** after shell edits:
   `tools.source_syntax --self-check`, `tools.terminology_guard --self-check`,
   `tools.readme_audit --self-check` when docs changed,
   `tools.runtime_inventory --self-check` when files shipped in the runtime
   change, `tools.verification_migration check` after changing an accounted
   file (update its baseline and evidence), and `tools.mock_audit` after adding
   or changing any check (update the affected fingerprints in
   `tests/cases/check-inventory.yaml`; never add a new baseline violation).

## Commands

```bash
# from the repository root
grep -c '^func_name()' gowave-node-auto.sh
bash -n <file>
command -v shellcheck
shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh gowave-cleanup.sh \
  install.sh assets/backup/gowave-backup.sh modules/*.sh \
  tests/systemd/*.sh tests/systemd/guest/*.sh
python3 -m tools.source_syntax --self-check
python3 -m tools.terminology_guard --self-check
python3 -m tools.mock_audit
python3 -m tools.verification_migration check
```

## Reporting

State which commands ran and which did not, with the reason. A green `bash -n`
proves parsing, not behaviour; name what remains unverified (node payload on a
remote host, live ports, generated config). Name the file and function changed,
and the match count required for any bulk rewrite.
