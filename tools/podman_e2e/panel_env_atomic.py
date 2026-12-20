#!/usr/bin/env python3
"""PANEL-ENV-ATOMIC: the Panel .env is published by rename, never truncated.

The real ``generate_panel_env`` from ``modules/panel.sh`` runs on a disposable
host over a real ``.env``. A read-only bind mount makes the write fail: the old
``APP_SECRET`` and ``PANEL_BASE_PATH`` must remain byte-for-byte and mode-for-mode
and no temporary sibling may survive. With the directory writable the same run
publishes the new file at mode 0640 while preserving the existing secret and
base path and leaves only ``.env`` behind.
"""
from __future__ import annotations

from typing import Any, Dict

from tools.podman_e2e.runner import require

CASE_ID = "PANEL-ENV-ATOMIC"


def case_panel_env_atomic(product: Any, context: Any = None) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate

    driver = r"""set -Eeuo pipefail
report() { printf '%s=%s\n' "$1" "$2"; }
target=/opt/gowave-env-atomic
rm -rf "$target"
mkdir -p "$target"
cat > "$target/.env" <<'OLD'
# Managed by GoWave Auto NGINX
APP_SECRET=0123456789abcdef0123456789abcdef
PANEL_BASE_PATH=abcdefghijklmnopqrst
OLD
chmod 0640 "$target/.env"
old_digest=$(sha256sum "$target/.env" | cut -d' ' -f1)

# Real write failure: the target directory is a read-only bind mount.
mount --bind "$target" "$target"
mount -o remount,ro,bind "$target"
set +e
bash -c 'source /repo/modules/panel.sh; generate_panel_env /opt/gowave-env-atomic panel.example.com' \
    >/tmp/gowave-env-fail.out 2>&1
fail_rc=$?
set -e
umount "$target"
report failed_write_refused "$([[ "$fail_rc" -ne 0 ]] && echo 1 || echo 0)"
report failed_write_left_env "$([[ "$(sha256sum "$target/.env" | cut -d' ' -f1)" == "$old_digest" && "$(stat -c '%a' "$target/.env")" == "640" ]] && echo 1 || echo 0)"
report failed_write_left_no_temp "$([[ -z "$(find "$target" -maxdepth 1 -name '.env.tmp.*' -print -quit)" ]] && echo 1 || echo 0)"

# A writable run publishes the new bytes and keeps the existing identity.
set +e
bash -c 'source /repo/modules/panel.sh; generate_panel_env /opt/gowave-env-atomic panel.example.com' \
    >/tmp/gowave-env-ok.out 2>&1
ok_rc=$?
set -e
report successful_write_rc "$([[ "$ok_rc" -eq 0 ]] && echo 1 || echo 0)"
report secret_preserved "$(grep -qxF 'APP_SECRET=0123456789abcdef0123456789abcdef' "$target/.env" && echo 1 || echo 0)"
report base_path_preserved "$(grep -qxF 'PANEL_BASE_PATH=abcdefghijklmnopqrst' "$target/.env" && echo 1 || echo 0)"
report external_proxy_set "$(grep -qxF 'GOWAVE_PROXY=external' "$target/.env" && echo 1 || echo 0)"
report published_mode "$([[ "$(stat -c '%a' "$target/.env")" == "640" ]] && echo 1 || echo 0)"
report only_env_left "$([[ "$(find "$target" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)" == ".env" ]] && echo 1 || echo 0)"
rm -rf "$target"
exit 0
"""
    with environment_gate._gate_host(product, CASE_ID, "panel-env-atomic") as gate:
        result = gate.ssh.run("bash -s", input_data=driver, timeout=300)
    require(CASE_ID, result.returncode == 0,
            f"the env-atomic probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    evidence = {
        "failed_write_refused": values.get("failed_write_refused") == "1",
        "failed_write_left_env": values.get("failed_write_left_env") == "1",
        "failed_write_left_no_temp": values.get("failed_write_left_no_temp") == "1",
        "successful_write_rc": values.get("successful_write_rc") == "1",
        "secret_preserved": values.get("secret_preserved") == "1",
        "base_path_preserved": values.get("base_path_preserved") == "1",
        "external_proxy_set": values.get("external_proxy_set") == "1",
        "published_mode": values.get("published_mode") == "1",
        "only_env_left": values.get("only_env_left") == "1",
    }
    refused = [key for key, ok in evidence.items() if not ok]
    if refused:
        raise AssertionError(f"{CASE_ID}: env atomicity failed: {', '.join(refused)}")
    return evidence
