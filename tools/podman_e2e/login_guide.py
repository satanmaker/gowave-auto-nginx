"""Podman acceptance cases for first-login guidance, menu item [i], and note removal.

All checks execute against the real Panel, real NGINX listener, real systemd
units, real PTY sessions, and real kernel files/locks/mounts. Secrets are
compared strictly in memory inside the target container and are never emitted
to stdout, stderr, logs, or test artifacts.
"""
from __future__ import annotations

import json
import shlex
from typing import Any, Dict

from . import argv_probe, topology
from .runner import require

CASE_ID = "PANEL-LOGIN-GUIDE"
NEG_CASE_ID = "PANEL-LOGIN-GUIDE-NEG"
TIMEOUT_SECONDS = 1800
NEG_TIMEOUT_SECONDS = 600


_POSITIVE_PROBE = r"""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import signal
import ssl
import struct
import subprocess
import sys
import termios
import time
import urllib.error
import urllib.request

sys.path.insert(0, "/repo")
from modules.api_client import GoWaveClient
from modules.panel_access import LOCAL, verify_pair
from modules.panel_credentials import (
    NOTE, SERVICE, note_text, panel_settings, read_document, read_note,
    read_service, save_note,
)

MODE = sys.argv[1]
PANEL_DOMAIN = sys.argv[2]
REALITY_DOMAIN = sys.argv[3]
ADMIN_EMAIL = sys.argv[4]
COVER_DOMAIN = sys.argv[5]
PARTIAL_NODE_DOMAIN = sys.argv[6]
PARTIAL_REALITY_DOMAIN = sys.argv[7]
CA_FILE = sys.argv[8]
ENV_JSON = json.loads(sys.argv[9])
VISION_DOMAIN = sys.argv[10]
PROTOCOL_PACK = (sys.argv[11] if len(sys.argv) > 11 else "").strip()
if not PROTOCOL_PACK:
    PROTOCOL_PACK = "2" if VISION_DOMAIN else "1"
STATE_PATH = Path("/var/lib/gowave-auto-nginx/state.json")
DRAFT_PATH = Path("/var/lib/gowave-auto-nginx/deployment/active.json")
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")


def clean(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


# Values that must never reach a failure message; filled once they are read.
REDACT = []


def redact(text: str) -> str:
    for value in REDACT:
        if value:
            text = text.replace(value, "<redacted>")
    return text


def tail(text: str, size: int = 700) -> str:
    return repr(redact(text[-size:]))


def rewrite_note(lang, url, username, password):
    # write_document refuses to replace a file it was not shown, so the
    # current identity of the note is the precondition of the rewrite.
    try:
        previous = NOTE.lstat()
    except FileNotFoundError:
        previous = None
    save_note(lang, url, username, password, previous)


def run_pty(argv, steps, *, env=None, timeout=300.0):
    controller, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~(termios.ECHO | termios.ECHOE | termios.ECHOK | termios.ECHONL)
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    proc_env = dict(os.environ)
    proc_env["TERM"] = "xterm-256color"
    proc_env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc_env["GOWAVE_REACHABILITY"] = "never"
    if env:
        proc_env.update(env)

    def _setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        argv,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=proc_env,
        cwd="/",
        close_fds=True,
        preexec_fn=_setup,
    )
    os.close(slave)
    buf = ""
    cursor = 0
    deadline = time.monotonic() + timeout
    try:
        for name, pattern, answer in steps:
            rx = re.compile(pattern)
            while True:
                view = clean(buf)[cursor:]
                m = rx.search(view)
                if m:
                    cursor += m.end()
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"PTY timeout waiting for {name!r}; tail={tail(clean(buf))}")
                ready, _, _ = select.select([controller], [], [], 0.05)
                if ready:
                    try:
                        chunk = os.read(controller, 8192)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            chunk = b""
                        else:
                            raise
                    if chunk:
                        buf += chunk.decode("utf-8", errors="replace")
                        continue
                if proc.poll() is not None:
                    view = clean(buf)[cursor:]
                    m = rx.search(view)
                    if m:
                        cursor += m.end()
                        break
                    raise RuntimeError(
                        f"PTY EOF before {name!r} (rc={proc.returncode}); tail={tail(clean(buf))}"
                    )
            if answer is not None:
                os.write(controller, (answer + "\n").encode("utf-8"))
        while time.monotonic() < deadline:
            ready, _, _ = select.select([controller], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(controller, 8192)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        chunk = b""
                    else:
                        raise
                if chunk:
                    buf += chunk.decode("utf-8", errors="replace")
                    continue
            if proc.poll() is not None:
                break
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise RuntimeError(f"PTY process did not exit within timeout; tail={tail(clean(buf))}")
        return proc.returncode, clean(buf)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        try:
            os.close(controller)
        except OSError:
            pass


def https_request(url, *, method="GET", body=None):
    ctx = ssl.create_default_context(cafile=CA_FILE)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def change_password_rescue(username, new_password):
    res = subprocess.run(
        ["./gowave-server", "rescue"],
        cwd="/opt/gowave",
        user="gowave",
        group="gowave",
        extra_groups=[],
        umask=0o077,
        input=(f"2\n{username}\n{new_password}\n0\n").encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=True,
    )
    assert b"updated successfully" in res.stdout, "rescue did not confirm password update"
    db_stat = os.stat("/opt/gowave/gowave.db")
    assert (db_stat.st_mode & 0o777) == 0o600 and db_stat.st_uid != 0, "gowave.db ownership/mode drifted"


origin, prefix = panel_settings(LOCAL)
login_url = origin + (prefix.rstrip("/") + "/" if prefix else "")
(orig_lang, orig_user, orig_pass), orig_note_info = read_note(login_url)
orig_service_raw, orig_service_info = read_document(SERVICE)
orig_service_vals, _ = read_service(origin)
secrets_to_guard = [
    orig_pass,
    orig_service_vals["MANAGEMENT_API_TOKEN"],
    orig_service_vals["SCOPED_API_TOKEN"],
]
REDACT.extend(secrets_to_guard)
orig_state_bytes = STATE_PATH.read_bytes()
orig_state_stat = STATE_PATH.stat()
orig_env_bytes = Path("/opt/gowave/.env").read_bytes()
orig_env_stat = Path("/opt/gowave/.env").stat()
password_changed = False
primary_failed = False

try:
    # 1. Positional install with GOWAVE_WIZARD_LANG=ru must stay English, prompt-free,
    # single block, include Panel Web UI with prefix, [i], cat (no sudo), password warning,
    # no secrets and no re-run command.
    pos_cmd = ["bash", "/repo/gowave-auto.sh", "install"]
    if MODE == "panel-only":
        pos_cmd.append("--panel-only")
    else:
        pos_cmd.extend(["--protocol-pack", PROTOCOL_PACK])
    pos_cmd.extend([PANEL_DOMAIN, REALITY_DOMAIN, ADMIN_EMAIL])
    if VISION_DOMAIN:
        pos_cmd.append(VISION_DOMAIN)
    pos_env = dict(os.environ)
    pos_env.update(ENV_JSON)
    pos_env["GOWAVE_WIZARD_LANG"] = "ru"
    pos_env["GOWAVE_REACHABILITY"] = "never"
    pos_proc = subprocess.run(
        pos_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
        env=pos_env, timeout=300, check=False,
    )
    assert pos_proc.returncode == 0, f"positional install failed rc={pos_proc.returncode}"
    pos_out = pos_proc.stdout
    assert pos_out.count("Panel Web UI:") == 1, "expected exactly one Panel Web UI block"
    m_prefix = re.search(r"Panel Web UI:\s+https://[^/\s]+/([A-Za-z0-9]+)/", pos_out)
    assert m_prefix and f"/{m_prefix.group(1)}/" == f"{prefix.rstrip('/')}/", "prefix extraction mismatch"
    assert "[i] Panel login credentials" in pos_out
    assert "cat /root/gowave-credentials.txt" in pos_out
    assert "sudo cat" not in pos_out and "sudo less" not in pos_out
    assert "finishes on its own" in pos_out
    assert "not updated" in pos_out
    assert "Вход в Панель" not in pos_out and "Откройте в браузере:" not in pos_out
    block_start = pos_out.index("Panel Web UI:")
    block_text = pos_out[block_start:pos_out.index("GoWave Subscription Links")]
    assert "install.sh" not in block_text and "gowave-auto.sh install" not in block_text
    for sec in secrets_to_guard:
        assert sec not in pos_out and sec not in pos_proc.stderr, "secret leaked in positional install"

    # 2. Interactive PTY installs (menu option 2 and bare `install`) in both ru and en,
    # plus partial multi-node result preserving exit code 2 alongside the single login block.
    country_pat = (
        r"(?:Enter the two-letter code of its exit country|"
        r"Press Enter to confirm, or type a two-letter country code|"
        r"Введите двухбуквенный код страны выхода|"
        r"Нажмите Enter, чтобы подтвердить, или введите двухбуквенный код страны): "
    )
    install_env_base = dict(ENV_JSON)
    install_env_base["GOWAVE_COUNTRY_LOOKUP_URL"] = "http://127.0.0.1:1/country"

    def run_interactive_install(entry_mode, lang, partial=False):
        if DRAFT_PATH.exists():
            DRAFT_PATH.unlink()
        if entry_mode == "menu":
            argv = ["bash", "/repo/gowave-auto.sh"]
        else:
            argv = ["bash", "/repo/gowave-auto.sh", "install"]
        steps = [("lang", r"(?:Select language|Выберите язык)[^:]+: ", lang)]
        if entry_mode == "menu":
            menu_pat = r"Выберите пункт \[0-9/i/r/d/c/n/x\]: " if lang == "ru" else r"Select option \[0-9/i/r/d/c/n/x\]: "
            steps.append(("menu-2", menu_pat, "2"))
        # The installed mode is never re-planned: a Panel-only host stays
        # Panel-only (2), an All-in-One host stays All-in-One (1) and gains a
        # planned remote node only through the mixed scheme (3).
        if MODE == "panel-only":
            deploy_choice = "2"
        else:
            deploy_choice = "3" if partial else "1"
        has_local = deploy_choice != "2"
        has_remote = deploy_choice != "1"
        yes_no = r"\[y/N\]: "
        preset_pat = r"(?:or preset|или пресет) \[[^\n]*\]: "
        steps.append(("variant", r"> ", deploy_choice))
        steps.append(("panel-domain", r"(?:Panel domain|Домен панели) \([^\n]*\): ", PANEL_DOMAIN))
        steps.append(("reality-domain", r"(?:REALITY domain|Домен REALITY) \(SNI;[^\n]*\): ", REALITY_DOMAIN))
        if has_local:
            steps.append(("local-protocol-pack",
                          r"(?:Select protocol pack|Выберите набор протоколов)[\s\S]*?"
                          r"(?:Your choice|Ваш выбор) \[[1-4]\]: ", PROTOCOL_PACK))
            if PROTOCOL_PACK in ("2", "4"):
                steps.append(("vision-domain", r"(?:Vision domain|Домен Vision)[^\n]*: ", VISION_DOMAIN))
            steps.append(("cover", r"(?:Cover domain|Домен сайта-прикрытия) [\[(][^\n]*[\])]: ", COVER_DOMAIN))
        steps.append(("email", r"Email [^\n]*Let's Encrypt[^\n]*: ", ADMIN_EMAIL))
        if has_local:
            steps.append(("local-sr", preset_pat, "off"))
        if has_remote:
            steps.append(("node-count", r"(?:How many remote nodes should be onboarded|Сколько удалённых нод подключить)\? ", "1"))
            steps.append(("node1-domain", r"(?:Node 1 primary domain|Основной домен ноды 1) \([^\n]*\): ", PARTIAL_NODE_DOMAIN))
            steps.append(("node1-reality", r"(?:Node 1 REALITY domain|Домен REALITY ноды 1) \([^\n]*\): ", PARTIAL_REALITY_DOMAIN))
            steps.append(("node1-protocol-pack",
                          r"(?:Select protocol pack|Выберите набор протоколов)[\s\S]*?"
                          r"(?:Your choice|Ваш выбор) \[[1-4]\]: ", "1"))
            steps.append(("node1-sr", preset_pat, "off"))
        steps.append(("shared", yes_no, "n"))
        steps.append(("client-routing", r"\[1\]: ", "1"))
        if deploy_choice == "3":
            steps.append(("cascades", yes_no, "n"))
        steps.append(("review-apply", r"(?:Choose an action|Выберите действие): ", "1"))
        if has_local:
            steps.append(("country", country_pat, "NL"))
        if has_remote:
            fp_pat = r"(?:Type the confirmed fingerprint in full|Введите подтверждённый отпечаток целиком)[^:]+: "
            retry_pat = r"(?:Choice|Выбор): "
            steps.append(("bad-fp", fp_pat, "SHA256:intentional-mismatch-for-partial-check"))
            steps.append(("skip-retry", retry_pat, "2"))
        if entry_mode == "menu":
            ret_pat = r"(?:Нажмите Enter, чтобы вернуться в меню|Press Enter to return to the menu): "
            menu_pat = r"Выберите пункт \[0-9/i/r/d/c/n/x\]: " if lang == "ru" else r"Select option \[0-9/i/r/d/c/n/x\]: "
            steps.append(("menu-pause", ret_pat, ""))
            steps.append(("menu-exit", menu_pat, "0"))
        rc, out = run_pty(argv, steps, env=install_env_base, timeout=480.0)
        expected_rc = 0 if entry_mode == "menu" else (2 if has_remote else 0)
        assert rc == expected_rc, (
            f"interactive {entry_mode}/{lang} rc={rc}, expected {expected_rc}; tail={tail(out)}"
        )
        if lang == "ru":
            assert out.count("Вход в Панель") == 1, f"{entry_mode}/ru expected 1 login block"
            assert f"Откройте в браузере: {login_url}" in out
            assert f"Логин: {orig_user}" in out
            assert "[i] Данные для входа в Панель" in out
            assert "cat /root/gowave-credentials.txt" in out
            assert "Просмотр завершится сам" in out
            assert "в памятке он не обновится" in out
            assert "Panel Web UI:" not in out
        else:
            assert out.count("Panel login\n") == 1, f"{entry_mode}/en expected 1 login block"
            assert f"Open in your browser: {login_url}" in out
            assert f"Username: {orig_user}" in out
            assert "[i] Panel login credentials" in out
            assert "cat /root/gowave-credentials.txt" in out
            assert "finishes on its own" in out
            assert "not updated" in out
            assert "Panel Web UI:" not in out
        assert "sudo cat" not in out and "sudo less" not in out
        if has_remote:
            summary_marker = "=== Итог подключения нод ===" if lang == "ru" else "=== Node Onboarding Summary ==="
            assert summary_marker in out, "partial result summary missing"
            if entry_mode == "menu":
                status_marker = "статусом 2" if lang == "ru" else "status 2"
                assert status_marker in out, "menu partial exit status 2 not reported"
        for sec in secrets_to_guard:
            assert sec not in out, f"secret leaked in interactive {entry_mode}/{lang}"

    for entry_mode in ("menu", "install"):
        for lang in ("ru", "en"):
            run_interactive_install(entry_mode, lang, partial=(MODE == "panel-only"))
    if MODE == "aio":
        run_interactive_install("install", "ru", partial=True)
    if DRAFT_PATH.exists():
        DRAFT_PATH.unlink()

    # 3. Manual `cat /root/gowave-credentials.txt` without sudo on the verified v1 note.
    cat_proc = subprocess.run(
        ["cat", str(NOTE)], capture_output=True, text=True, timeout=15, check=True,
    )
    assert login_url in cat_proc.stdout and orig_user in cat_proc.stdout and orig_pass in cat_proc.stdout
    assert orig_service_vals["MANAGEMENT_API_TOKEN"] not in cat_proc.stdout
    assert orig_service_vals["SCOPED_API_TOKEN"] not in cat_proc.stdout

    # 4. Real menu in PTY: pre-selection warning, full URL, single-input return (Enter and 0)
    # without second pause, next command handled directly (status, r/R, c/C, 0-9 dispatch).
    for lang, ret_key in (("ru", ""), ("en", "0")):
        menu_pat = r"Выберите пункт \[0-9/i/r/d/c/n/x\]: " if lang == "ru" else r"Select option \[0-9/i/r/d/c/n/x\]: "
        choice_pat = r"Выбор \[0\]: " if lang == "ru" else r"Choice \[0\]: "
        pause_pat = r"(?:Нажмите Enter, чтобы вернуться в меню|Press Enter to return to the menu): "
        rc, out = run_pty(
            ["bash", "/repo/gowave-auto.sh"],
            [
                ("lang", r"(?:Select language|Выберите язык)[^:]+: ", lang),
                ("menu-i", menu_pat, "i"),
                ("return-i", choice_pat, ret_key),
                ("menu-status", menu_pat, "1"),
                ("pause-status", pause_pat, ""),
                ("menu-exit", menu_pat, "0"),
            ],
            timeout=90.0,
        )
        assert rc == 0, f"menu {lang} rc={rc}"
        warn_text = (
            "Внимание: при просмотре пароль будет виден на экране и попадёт в запись сеанса."
            if lang == "ru"
            else "Warning: viewing shows the password on screen and saves it in any session recording."
        )
        assert out.index(warn_text) < out.index(orig_pass), "session recording warning must precede password"
        assert login_url in out and orig_user in out and orig_pass in out
        assert orig_service_vals["MANAGEMENT_API_TOKEN"] not in out
        assert orig_service_vals["SCOPED_API_TOKEN"] not in out
        # Verify order: password manager -> sign in -> delete
        if lang == "ru":
            p1 = out.index("менеджере паролей")
            p2 = out.index("Проверьте, что можете войти")
            p3 = out.index("Только после этого удалите памятку")
            assert p1 < p2 < p3
            assert "Начальный пароль" in out and "не обновится" in out or "остаётся начальный пароль" in out
        else:
            p1 = out.index("password manager")
            p2 = out.index("Check that you can sign in")
            p3 = out.index("Only then delete this note")
            assert p1 < p2 < p3
            assert "Initial password" in out and "still holds the initial password" in out
        # Exactly ONE menu pause in the whole session (for option 1, NOT after i!)
        pause_phrase = "Нажмите Enter, чтобы вернуться в меню:" if lang == "ru" else "Press Enter to return to the menu:"
        assert out.count(pause_phrase) == 1, f"expected 1 menu pause (after 1, none after i), got {out.count(pause_phrase)}"
        assert "GoWave Auto NGINX Service Status" in out

    # Verify r/R and c/C work right after single-input return from i
    for key, next_pat, next_ans in (
        ("r", r"Action \(status\|set\|disable\): ", "status"),
        ("R", r"Action \(status\|set\|disable\): ", "status"),
        ("c", r"Action \(status\|add\|remove\|reapply\): ", "status"),
        ("C", r"Action \(status\|add\|remove\|reapply\): ", "status"),
    ):
        steps = [
            ("lang", r"(?:Select language|Выберите язык)[^:]+: ", "en"),
            ("menu-i", r"Select option \[0-9/i/r/d/c/n/x\]: ", "I"),
            ("return-i", r"Choice \[0\]: ", ""),
            ("menu-letter", r"Select option \[0-9/i/r/d/c/n/x\]: ", key),
            ("sub-action", next_pat, next_ans),
        ]
        if key.lower() == "r":
            steps.append(("r-node", r"Node UUID or unique name: ", ""))
        steps.extend([
            ("pause-after", r"Press Enter to return to the menu: ", ""),
            ("menu-exit", r"Select option \[0-9/i/r/d/c/n/x\]: ", "0"),
        ])
        rc, out = run_pty(["bash", "/repo/gowave-auto.sh"], steps, timeout=60.0)
        assert rc == 0, f"menu {key} after i failed rc={rc}"

    # 5. Browser/HTTPS login with initial password, change password via GoWave rescue,
    # verify new password login (200) and old password rejected (401).
    ui_status, ui_body = https_request(login_url)
    assert ui_status == 200 and "<html" in ui_body.lower(), f"Panel browser login page returned {ui_status}"
    old_login_status, _ = https_request(
        f"{origin}/api/auth/login", method="POST",
        body={"username": orig_user, "password": orig_pass},
    )
    assert old_login_status == 200, f"initial HTTPS login returned {old_login_status}"

    new_pass = "NwP!" + secrets.token_urlsafe(20)
    REDACT.append(new_pass)
    change_password_rescue(orig_user, new_pass)
    password_changed = True

    new_login_status, _ = https_request(
        f"{origin}/api/auth/login", method="POST",
        body={"username": orig_user, "password": new_pass},
    )
    assert new_login_status == 200, f"new password HTTPS login returned {new_login_status}"
    stale_login_status, _ = https_request(
        f"{origin}/api/auth/login", method="POST",
        body={"username": orig_user, "password": orig_pass},
    )
    assert stale_login_status in (401, 403), f"old password should fail after rescue, got {stale_login_status}"

    # 6. Re-open i after password change: file untouched, old value shown as initial password
    # with warning, then delete note via i -> 1 -> explicit consent -> verify note gone,
    # credentials.env byte-identical, re-open i without TXT, and management works without TXT.
    rc, out = run_pty(
        ["bash", "/repo/gowave-auto.sh"],
        [
            ("lang", r"(?:Select language|Выберите язык)[^:]+: ", "ru"),
            ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("choose-del", r"Выбор \[0\]: ", "1"),
            ("confirm-del", r"\[д/Н\]: ", "д"),
            ("after-del-ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
            ("reopen-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("absent-ret", r"0\) Вернуться в главное меню \(или Enter\): ", "0"),
            ("menu-exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
        ],
        timeout=90.0,
    )
    assert rc == 0, f"delete flow rc={rc}"
    assert orig_pass in out and new_pass not in out, "i must show unchanged initial password, never new password"
    assert "Начальный пароль" in out and "остаётся начальный пароль" in out
    assert f"Путь: {NOTE}" in out and "больше не получится" in out
    assert f"Памятка {NOTE} удалена." in out
    assert "Памятки с начальными данными нет. Используйте данные из менеджера паролей." in out
    assert f"Адрес Панели: {login_url}" in out
    assert not os.path.lexists(NOTE), "note still exists after confirmed deletion"
    after_service_raw, after_service_info = read_document(SERVICE)
    assert after_service_raw == orig_service_raw and os.path.samestat(after_service_info, orig_service_info)
    assert after_service_info.st_ctime_ns == orig_service_info.st_ctime_ns

    # Verify inspect-install reports absent (so install_finish omits cat/delete hints)
    insp = subprocess.run(
        ["python3", "-B", "-P", "-m", "modules.panel_credentials", "inspect-install", str(STATE_PATH), login_url],
        cwd="/repo",
        env={**os.environ, "PYTHONPATH": "/repo", "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True, text=True, check=True, timeout=15,
    )
    assert insp.stdout == "absent\t\n", f"unexpected inspect-install without note: {insp.stdout!r}"

    # Verify Panel management works without TXT
    st_proc = subprocess.run(["bash", "/repo/gowave-auto.sh", "status"], capture_output=True, text=True, timeout=30)
    hl_proc = subprocess.run(["bash", "/repo/gowave-auto.sh", "health"], capture_output=True, text=True, timeout=30)
    assert st_proc.returncode == 0 and hl_proc.returncode == 0
    verify_pair(orig_service_vals)
    assert not os.path.lexists(NOTE), "note was recreated unexpectedly"

    print(json.dumps({
        "mode": MODE,
        "prefix_verified": True,
        "positional_ru_stays_en": True,
        "interactive_wizard_ru_en_menu_and_install": True,
        "partial_exit_code_2_preserved": True,
        "cat_without_sudo_ok": True,
        "browser_login_initial_and_new_ok": True,
        "note_deleted_via_menu_i": True,
        "service_file_unchanged": True,
        "management_without_note_ok": True,
    }, sort_keys=True))
except BaseException:
    primary_failed = True
    raise
finally:
    # Cleanup never masks the first failure: its errors are reported on their
    # own line, and the original traceback stays the last thing on stderr.
    cleanup_errors = []

    def attempt(label, action):
        try:
            action()
        except Exception as exc:
            cleanup_errors.append(f"{label}: {type(exc).__name__}: {redact(str(exc))}")

    def restore_files():
        STATE_PATH.write_bytes(orig_state_bytes)
        os.chmod(STATE_PATH, orig_state_stat.st_mode & 0o777)
        os.chown(STATE_PATH, orig_state_stat.st_uid, orig_state_stat.st_gid)
        Path("/opt/gowave/.env").write_bytes(orig_env_bytes)
        os.chmod("/opt/gowave/.env", orig_env_stat.st_mode & 0o777)
        os.chown("/opt/gowave/.env", orig_env_stat.st_uid, orig_env_stat.st_gid)

    def reconcile_host():
        reconcile_env = dict(os.environ)
        reconcile_env.update(ENV_JSON)
        reconcile_env["GOWAVE_REACHABILITY"] = "never"
        subprocess.run(
            pos_cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=reconcile_env,
            timeout=300,
            check=True,
        )

    attempt("draft", lambda: DRAFT_PATH.unlink(missing_ok=True))
    attempt("files", restore_files)
    if password_changed:
        attempt("password", lambda: change_password_rescue(orig_user, orig_pass))
    attempt("reconcile", reconcile_host)
    attempt("note", lambda: rewrite_note(orig_lang, login_url, orig_user, orig_pass))
    attempt("login", lambda: GoWaveClient().login(orig_user, orig_pass))
    if cleanup_errors:
        sys.stderr.write("cleanup failed: " + "; ".join(cleanup_errors) + "\n")
        sys.stderr.flush()
        if not primary_failed:
            raise RuntimeError("cleanup failed after a passing lifecycle")
"""


_NEGATIVE_PROBE = r"""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import pwd
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

sys.path.insert(0, "/repo")
from modules.panel_access import LOCAL
from modules.panel_credentials import (
    NOTE, SERVICE, note_text, panel_settings, read_document, read_note,
    read_service, save_note, write_document,
)

STATE_PATH = Path("/var/lib/gowave-auto-nginx/state.json")
ENV_PATH = Path("/opt/gowave/.env")
LOCK_PATH = Path("/run/lock/gowave-managed-mutation.lock")
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")


def clean(text: str) -> str:
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


# Values that must never reach a failure message; filled once they are read.
REDACT = []


def redact(text: str) -> str:
    for value in REDACT:
        if value:
            text = text.replace(value, "<redacted>")
    return text


def tail(text: str, size: int = 700) -> str:
    return repr(redact(text[-size:]))


def rewrite_note(lang, url, username, password):
    # write_document refuses to replace a file it was not shown, so the
    # current identity of the note is the precondition of the rewrite.
    try:
        previous = NOTE.lstat()
    except FileNotFoundError:
        previous = None
    save_note(lang, url, username, password, previous)


def run_pty(argv, steps, *, env=None, timeout=60.0, user=None, before_step=None):
    controller, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~(termios.ECHO | termios.ECHOE | termios.ECHOK | termios.ECHONL)
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    if user is not None:
        pw = pwd.getpwnam(user)
        os.chown(os.ttyname(slave), pw.pw_uid, pw.pw_gid)
    proc_env = dict(os.environ)
    proc_env["TERM"] = "xterm-256color"
    proc_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        proc_env.update(env)

    def _setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        if user is not None:
            pw = pwd.getpwnam(user)
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)

    proc = subprocess.Popen(
        argv, stdin=slave, stdout=slave, stderr=slave, env=proc_env,
        cwd="/", close_fds=True, preexec_fn=_setup,
    )
    os.close(slave)
    buf = ""
    cursor = 0
    deadline = time.monotonic() + timeout
    try:
        for name, pattern, answer in steps:
            rx = re.compile(pattern)
            while True:
                view = clean(buf)[cursor:]
                m = rx.search(view)
                if m:
                    cursor += m.end()
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"PTY timeout waiting for {name!r}; tail={tail(clean(buf))}")
                ready, _, _ = select.select([controller], [], [], 0.05)
                if ready:
                    try:
                        chunk = os.read(controller, 8192)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            chunk = b""
                        else:
                            raise
                    if chunk:
                        buf += chunk.decode("utf-8", errors="replace")
                        continue
                if proc.poll() is not None:
                    view = clean(buf)[cursor:]
                    m = rx.search(view)
                    if m:
                        cursor += m.end()
                        break
                    raise RuntimeError(
                        f"PTY EOF before {name!r} (rc={proc.returncode}); tail={tail(clean(buf))}"
                    )
            if before_step is not None:
                before_step(name)
            if answer == "__EOF__":
                os.write(controller, b"\x04")
            elif answer is not None:
                os.write(controller, (answer + "\n").encode("utf-8"))
        while time.monotonic() < deadline:
            ready, _, _ = select.select([controller], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(controller, 8192)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        chunk = b""
                    else:
                        raise
                if chunk:
                    buf += chunk.decode("utf-8", errors="replace")
                    continue
            if proc.poll() is not None:
                break
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
            raise RuntimeError(f"PTY process did not exit; tail={tail(clean(buf))}")
        return proc.returncode, clean(buf)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        try:
            os.close(controller)
        except OSError:
            pass


origin, prefix = panel_settings(LOCAL)
login_url = origin + (prefix.rstrip("/") + "/" if prefix else "")
(orig_lang, orig_user, orig_pass), orig_note_info = read_note(login_url)
orig_note_bytes = NOTE.read_bytes()
orig_service_bytes = SERVICE.read_bytes()
orig_state_bytes = STATE_PATH.read_bytes()
orig_state_stat = STATE_PATH.stat()
orig_env_bytes = ENV_PATH.read_bytes()
orig_env_stat = ENV_PATH.stat()
orig_service_vals, _ = read_service(origin)
REDACT.extend([orig_pass, orig_service_vals["MANAGEMENT_API_TOKEN"], orig_service_vals["SCOPED_API_TOKEN"]])
mount_ro_active = False

os.chdir("/")
work = Path(tempfile.mkdtemp(prefix="gowave-login-neg-", dir="/root"))
os.chmod(work, 0o700)

try:
    # 1. Shared fixtures from split-panel-credentials task 2.1
    for fx_lang in ("ru", "en"):
        fx_copy = work / f"panel-note-{fx_lang}.txt"
        shutil.copy2(f"/repo/tests/fixtures/panel-note-{fx_lang}.txt", fx_copy)
        os.chmod(fx_copy, 0o600)
        os.chown(fx_copy, 0, 0)
        (parsed_lang, parsed_user, parsed_pass), _ = read_note(
            "https://panel.example.org/AbCd1234EfGh5678/", path=fx_copy,
        )
        assert parsed_lang == fx_lang and parsed_user == "example-user" and parsed_pass == "sample: a=b"

    # 2. Full EN/RU i18n key parity
    parity = subprocess.run(
        ["bash", "-c",
         'source /repo/modules/i18n.sh; diff -u <(printf "%s\\n" "${!GOWAVE_I18N_EN[@]}" | sort) '
         '<(printf "%s\\n" "${!GOWAVE_I18N_RU[@]}" | sort)'],
        capture_output=True, text=True, timeout=15,
    )
    assert parity.returncode == 0, f"i18n parity failed: {parity.stdout}"

    # 3. All 4 combinations of note language x menu language, file untouched, no migration
    combos_ok = []
    for nlang in ("ru", "en"):
        rewrite_note(nlang, login_url, orig_user, orig_pass)
        before_stat = NOTE.lstat()
        before_sha = hashlib.sha256(NOTE.read_bytes()).hexdigest()
        for mlang in ("ru", "en"):
            menu_pat = r"Выберите пункт \[0-9/i/r/d/c/n/x\]: " if mlang == "ru" else r"Select option \[0-9/i/r/d/c/n/x\]: "
            choice_pat = r"Выбор \[0\]: " if mlang == "ru" else r"Choice \[0\]: "
            rc, out = run_pty(
                ["bash", "/repo/gowave-auto.sh"],
                [("menu-i", menu_pat, "i"), ("ret", choice_pat, ""), ("exit", menu_pat, "0")],
                env={"GOWAVE_WIZARD_LANG": mlang},
            )
            assert rc == 0
            assert orig_pass in out and login_url in out and orig_user in out
            assert orig_service_vals["MANAGEMENT_API_TOKEN"] not in out
            assert orig_service_vals["SCOPED_API_TOKEN"] not in out
            expected_label = "Начальный пароль:" if mlang == "ru" else "Initial password:"
            assert expected_label in out
            after_stat = NOTE.lstat()
            assert os.path.samestat(before_stat, after_stat)
            assert before_stat.st_ctime_ns == after_stat.st_ctime_ns
            assert hashlib.sha256(NOTE.read_bytes()).hexdigest() == before_sha
            combos_ok.append(f"{nlang}:{mlang}")
    rewrite_note(orig_lang, login_url, orig_user, orig_pass)

    # 4. Pre-read refusals: non-root, no controlling terminal, and each redirected stream
    # (stdin, stdout, stderr) with GOWAVE_WIZARD_LANG=ru — strace proves NOTE is never opened.
    pre_read_checks = []
    # The private work directory lives under /root, which nobody cannot
    # traverse; the non-root trace gets a directory of its own.
    nb_pw = pwd.getpwnam("nobody")
    nonroot_dir = Path(tempfile.mkdtemp(prefix="gowave-login-nonroot-", dir="/tmp"))
    os.chown(nonroot_dir, nb_pw.pw_uid, nb_pw.pw_gid)
    trace_nonroot = nonroot_dir / "nonroot.strace"
    rc, out = run_pty(
        ["strace", "-f", "-e", "trace=openat,newfstatat,statx", "-o", str(trace_nonroot),
         "bash", "/repo/gowave-auto.sh"],
        [
            ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
            ("exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
        ],
        env={"GOWAVE_WIZARD_LANG": "ru"},
        user="nobody",
    )
    assert rc == 0 and "интерактивном сеансе root" in out and orig_pass not in out, f"non-root rc={rc}; tail={tail(out)}"
    assert "gowave-credentials.txt" not in trace_nonroot.read_text(encoding="utf-8", errors="replace")
    shutil.rmtree(nonroot_dir, ignore_errors=True)
    pre_read_checks.append("non-root")

    # No controlling terminal (setsid without TIOCSCTTY)
    trace_notty = work / "notty.strace"
    notty_proc = subprocess.run(
        ["strace", "-f", "-e", "trace=openat,newfstatat,statx", "-o", str(trace_notty),
         "bash", "/repo/gowave-auto.sh"],
        input="i\n0\n", capture_output=True, text=True, start_new_session=True,
        env={**os.environ, "GOWAVE_WIZARD_LANG": "ru", "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=30,
    )
    assert notty_proc.returncode == 0
    assert "интерактивном сеансе root" in notty_proc.stderr
    assert orig_pass not in notty_proc.stdout and orig_pass not in notty_proc.stderr
    assert "gowave-credentials.txt" not in trace_notty.read_text(encoding="utf-8", errors="replace")
    pre_read_checks.append("no-ctty")

    # Redirected stdin, stdout, stderr individually inside a PTY with GOWAVE_WIZARD_LANG=ru
    for stream_name, shell_cmd, check_file in (
        ("stdin", 'printf "i\\n0\\n" > "$WORK/in"; strace -f -e trace=openat,newfstatat,statx -o "$WORK/t_in" bash /repo/gowave-auto.sh < "$WORK/in" 2> "$WORK/e_in"', "e_in"),
        ("stdout", 'strace -f -e trace=openat,newfstatat,statx -o "$WORK/t_out" bash /repo/gowave-auto.sh > "$WORK/o_out"', None),
        ("stderr", 'strace -f -e trace=openat,newfstatat,statx -o "$WORK/t_err" bash /repo/gowave-auto.sh 2> "$WORK/e_err"', "e_err"),
    ):
        trace_file = work / f"t_{stream_name.replace('std', '')}"
        if stream_name == "stdin":
            rc, out = run_pty(
                ["bash", "-c", shell_cmd], [],
                env={"GOWAVE_WIZARD_LANG": "ru", "WORK": str(work)},
            )
            msg = (work / "e_in").read_text(encoding="utf-8")
            assert rc == 0 and "интерактивном сеансе root" in msg and orig_pass not in msg and orig_pass not in out
            assert "gowave-credentials.txt" not in (work / "t_in").read_text(encoding="utf-8", errors="replace")
        elif stream_name == "stdout":
            rc, out = run_pty(
                ["bash", "-c", shell_cmd],
                [("send-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"), ("send-0", r"интерактивном сеансе root", "0")],
                env={"GOWAVE_WIZARD_LANG": "ru", "WORK": str(work)},
            )
            captured = (work / "o_out").read_text(encoding="utf-8")
            assert rc == 0 and "интерактивном сеансе root" in out
            assert orig_pass not in out and orig_pass not in captured
            assert "gowave-credentials.txt" not in (work / "t_out").read_text(encoding="utf-8", errors="replace")
        else:
            rc, out = run_pty(
                ["bash", "-c", shell_cmd],
                # `read -p` prints its prompt on stderr, which is the redirected
                # stream here; the menu body on stdout is what the terminal shows.
                [("menu-i", r" 0\) Выход", "i"),
                 ("menu-exit", r" 0\) Выход", "0")],
                env={"GOWAVE_WIZARD_LANG": "ru", "WORK": str(work)},
            )
            err_txt = (work / "e_err").read_text(encoding="utf-8")
            assert rc == 0 and "интерактивном сеансе root" in err_txt
            assert orig_pass not in out and orig_pass not in err_txt
            assert "gowave-credentials.txt" not in (work / "t_err").read_text(encoding="utf-8", errors="replace")
        pre_read_checks.append(f"redirect-{stream_name}")

    # 5. Protected /dev/tty write proof: 0 password bytes on fd 1/2, argv, environ, Bash xtrace,
    # state/journal/security-report; password written exclusively to fd opened on /dev/tty.
    xtrace_file = work / "bash.xtrace"
    tty_strace = work / "tty.strace"
    xtrace_file.write_text("", encoding="utf-8")
    os.chmod(xtrace_file, 0o600)
    rc, out = run_pty(
        ["strace", "-f", "-s", "512", "-e", "trace=openat,write,execve", "-o", str(tty_strace),
         "bash", "-c",
         'exec 7>"$WORK/bash.xtrace"; export BASH_XTRACEFD=7; set -x; bash /repo/gowave-auto.sh'],
        [
            ("menu-i", r"Select option \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("ret", r"Choice \[0\]: ", ""),
            ("exit", r"Select option \[0-9/i/r/d/c/n/x\]: ", "0"),
        ],
        env={"GOWAVE_WIZARD_LANG": "en", "WORK": str(work)},
    )
    assert rc == 0 and orig_pass in out
    xtrace_txt = xtrace_file.read_text(encoding="utf-8", errors="replace")
    assert orig_pass not in xtrace_txt, "password leaked into Bash xtrace"
    strace_lines = tty_strace.read_text(encoding="utf-8", errors="replace").splitlines()
    # Identify pid(s) running panel_credentials and verify /dev/tty open & zero password on fd 1/2
    tty_fds = {}
    pw_writes = []
    for line in strace_lines:
        if "execve(" in line and orig_pass in line:
            raise AssertionError("password leaked into execve argv/env")
        m_open = re.search(r'^(\d+)\s+openat\([^,]+,\s*"/dev/tty"[^)]*\)\s*=\s*(\d+)', line)
        if m_open:
            tty_fds.setdefault(m_open.group(1), set()).add(int(m_open.group(2)))
        if orig_pass in line:
            m_wr = re.search(r"^(\d+)\s+write\((\d+),", line)
            if m_wr:
                pw_writes.append((m_wr.group(1), int(m_wr.group(2))))
    assert pw_writes, "expected strace to observe protected /dev/tty write"
    for pid, fd in pw_writes:
        assert fd not in (1, 2), f"password written to standard stream fd={fd}"
        assert fd in tty_fds.get(pid, set()), f"password written to non-/dev/tty fd={fd}"
    for report_path in (
        STATE_PATH,
        Path("/var/lib/gowave-auto-nginx/security-report.json"),
        Path("/var/lib/gowave-auto-nginx/recovery/journal.json"),
    ):
        if report_path.is_file():
            assert orig_pass not in report_path.read_text(encoding="utf-8", errors="replace")
    # Immediately scrub private trace files holding password bytes
    tty_strace.unlink()
    xtrace_file.unlink()

    # 6. Refusal & corruption matrix: verify distinct messages, single explanation (no
    # menu.action.failed, no second pause), no partial secret, no delete option, no cat hint.
    def expect_refusal(label, expected_substrings):
        rc, out = run_pty(
            ["bash", "/repo/gowave-auto.sh"],
            [
                ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
                ("ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
                ("exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
            ],
            env={"GOWAVE_WIZARD_LANG": "ru"},
        )
        assert rc == 0, f"{label}: rc={rc}"
        assert "Действие завершилось со статусом" not in out, f"{label}: unexpected second error banner"
        assert "Нажмите Enter, чтобы вернуться в меню:" not in out, f"{label}: unexpected second pause"
        assert "Удалить памятку с сервера" not in out, f"{label}: offered deletion on refusal"
        assert "cat /root/gowave-credentials.txt" not in out, f"{label}: suggested cat on refusal"
        assert orig_pass not in out, f"{label}: leaked password"
        for sub in expected_substrings:
            assert sub in out, f"{label}: missing expected diagnostic {sub!r}"
        insp = subprocess.run(
            ["python3", "-B", "-P", "-m", "modules.panel_credentials", "inspect-install", str(STATE_PATH), login_url],
            cwd="/repo",
            env={**os.environ, "PYTHONPATH": "/repo", "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, check=True, timeout=15,
        )
        assert insp.stdout == "unverified\t\n", f"{label}: inspect-install returned {insp.stdout!r}"

    refusals_verified = []

    def restore_all():
        if os.path.lexists(NOTE):
            NOTE.unlink()
        NOTE.write_bytes(orig_note_bytes)
        os.chmod(NOTE, 0o600)
        os.chown(NOTE, 0, 0)
        STATE_PATH.write_bytes(orig_state_bytes)
        os.chmod(STATE_PATH, orig_state_stat.st_mode & 0o777)
        os.chown(STATE_PATH, orig_state_stat.st_uid, orig_state_stat.st_gid)
        ENV_PATH.write_bytes(orig_env_bytes)
        os.chmod(ENV_PATH, orig_env_stat.st_mode & 0o777)
        os.chown(ENV_PATH, orig_env_stat.st_uid, orig_env_stat.st_gid)

    # 6a. Legacy format 1 (ADMIN_USERNAME=)
    NOTE.write_text(
        f"PANEL_URL={origin}\nADMIN_USERNAME={orig_user}\nADMIN_PASSWORD={orig_pass}\nSCOPED_API_TOKEN=tok\n",
        encoding="utf-8",
    )
    os.chmod(NOTE, 0o600)
    expect_refusal("legacy-env", ["старый смешанный формат"])
    refusals_verified.append("legacy-env")

    # 6b. Legacy format 2 (Admin Username:)
    NOTE.write_text(
        f"Panel URL: {origin}\nAdmin Username: {orig_user}\nAdmin Password: {orig_pass}\nScoped API Token: tok\n",
        encoding="utf-8",
    )
    os.chmod(NOTE, 0o600)
    expect_refusal("legacy-colon", ["старый смешанный формат"])
    refusals_verified.append("legacy-colon")

    # 6c. Unreadable (invalid UTF-8)
    NOTE.write_bytes(b"\xff\xfe\x00invalid")
    os.chmod(NOTE, 0o600)
    expect_refusal("unreadable", ["нечитаем"])
    refusals_verified.append("unreadable")

    # 6d. Symlink substitution
    NOTE.unlink()
    os.symlink("/etc/hostname", NOTE)
    expect_refusal("symlink", ["символической ссылкой"])
    refusals_verified.append("symlink")

    # 6e. FIFO
    NOTE.unlink()
    os.mkfifo(NOTE, 0o600)
    expect_refusal("fifo", ["FIFO"])
    refusals_verified.append("fifo")

    # 6f. Wrong mode (0640)
    restore_all()
    os.chmod(NOTE, 0o640)
    expect_refusal("bad-mode", ["0600"])
    refusals_verified.append("bad-mode")

    # 6g. Wrong owner (nobody)
    restore_all()
    nb = pwd.getpwnam("nobody")
    os.chown(NOTE, nb.pw_uid, nb.pw_gid)
    expect_refusal("bad-owner", ["не root"])
    refusals_verified.append("bad-owner")

    # 6h. Empty field
    restore_all()
    bad_empty = note_text("ru", login_url, orig_user, orig_pass).replace(f"Логин: {orig_user}", "Логин: ")
    NOTE.write_text(bad_empty, encoding="utf-8")
    os.chmod(NOTE, 0o600)
    expect_refusal("empty-field", ["пустое обязательное поле"])
    refusals_verified.append("empty-field")

    # 6i. Duplicate field
    restore_all()
    bad_dup = note_text("ru", login_url, orig_user, orig_pass).replace(
        f"Логин: {orig_user}\n", f"Логин: {orig_user}\nЛогин: {orig_user}\n",
    )
    NOTE.write_text(bad_dup, encoding="utf-8")
    os.chmod(NOTE, 0o600)
    expect_refusal("duplicate-field", ["повторяющиеся поля"])
    refusals_verified.append("duplicate-field")

    # 6j. Control characters (CRLF / BEL)
    restore_all()
    bad_ctrl = note_text("ru", login_url, orig_user, orig_pass).replace("\n", "\r\n", 1)
    NOTE.write_text(bad_ctrl, encoding="utf-8")
    os.chmod(NOTE, 0o600)
    expect_refusal("control-chars", ["управляющие символы"])
    refusals_verified.append("control-chars")

    # 6k. Wrong URL (foreign domain)
    restore_all()
    bad_domain = note_text("ru", "https://foreign.example.org/AbCd1234EfGh5678/", orig_user, orig_pass)
    NOTE.write_text(bad_domain, encoding="utf-8")
    os.chmod(NOTE, 0o600)
    expect_refusal("wrong-domain", ["не совпадает с активным адресом входа"])
    refusals_verified.append("wrong-domain")

    # 6l. Bare API URL missing configured prefix
    if prefix:
        restore_all()
        bad_api_url = note_text("ru", origin, orig_user, orig_pass)
        NOTE.write_text(bad_api_url, encoding="utf-8")
        os.chmod(NOTE, 0o600)
        expect_refusal("api-url-not-login-url", ["не совпадает с активным адресом входа"])
        refusals_verified.append("api-url-not-login-url")

    # 6m. Unfinished migration state
    restore_all()
    st_mig = json.loads(orig_state_bytes.decode("utf-8"))
    st_mig["panelAccess"] = {"version": 1, "phase": "issue", "migration": True}
    STATE_PATH.write_text(json.dumps(st_mig), encoding="utf-8")
    os.chmod(STATE_PATH, 0o600)
    expect_refusal("migration-incomplete", ["Переход на раздельные файлы доступа не завершён"])
    refusals_verified.append("migration-incomplete")

    # 6n. Legacy state without panelAccess (must not launch migration!)
    st_old = json.loads(orig_state_bytes.decode("utf-8"))
    st_old.pop("panelAccess", None)
    STATE_PATH.write_text(json.dumps(st_old), encoding="utf-8")
    os.chmod(STATE_PATH, 0o600)
    expect_refusal("migration-required", ["старая установка", "не запускают переход"])
    assert "panelAccess" not in json.loads(STATE_PATH.read_text(encoding="utf-8"))
    refusals_verified.append("migration-required")

    # 6o. Incomplete installation
    st_inc = json.loads(orig_state_bytes.decode("utf-8"))
    st_inc["panelAccess"] = {"version": 1, "phase": "register"}
    STATE_PATH.write_text(json.dumps(st_inc), encoding="utf-8")
    os.chmod(STATE_PATH, 0o600)
    expect_refusal("incomplete-install", ["Установка Панели не завершена"])
    refusals_verified.append("incomplete-install")

    # 6p. No installation (both .env and state.json absent)
    STATE_PATH.unlink()
    ENV_PATH.unlink()
    expect_refusal("no-install", ["ещё не установлена"])
    refusals_verified.append("no-install")

    restore_all()

    # 7. Deletion refusals & failure modes: default Enter, explicit n/н, unknown, cross-lang,
    # EOF, busy lock, mid-dialog substitution, and real unlink EROFS failure.
    deletion_guards = []
    for label, lang, ans in (
        ("default-enter", "ru", ""),
        ("cancel-n", "ru", "н"),
        ("unknown-answer", "en", "maybe"),
        ("cross-lang-y-in-ru", "ru", "y"),
        ("cross-lang-d-in-en", "en", "д"),
        ("eof-before-confirm", "ru", "__EOF__"),
    ):
        menu_pat = r"Выберите пункт \[0-9/i/r/d/c/n/x\]: " if lang == "ru" else r"Select option \[0-9/i/r/d/c/n/x\]: "
        choice_pat = r"Выбор \[0\]: " if lang == "ru" else r"Choice \[0\]: "
        conf_pat = r"\[д/Н\]: " if lang == "ru" else r"\[y/N\]: "
        steps = [
            ("menu-i", menu_pat, "i"),
            ("choose-del", choice_pat, "1"),
            ("decline", conf_pat, ans),
        ]
        if ans != "__EOF__":
            ret_pat = r"0\) Вернуться в главное меню \(или Enter\): " if lang == "ru" else r"0\) Return to the main menu \(or press Enter\): "
            steps.append(("ret", ret_pat, ""))
        # After end of input in the dialog the menu is back and still reads.
        steps.append(("exit", menu_pat, "0"))
        rc, out = run_pty(["bash", "/repo/gowave-auto.sh"], steps, env={"GOWAVE_WIZARD_LANG": lang})
        assert rc == 0 and NOTE.exists(), f"{label}: note was deleted or rc={rc}"
        cancel_marker = "Удаление отменено" if lang == "ru" else "Deletion cancelled"
        assert cancel_marker in out, f"{label}: missing cancellation message"
        deletion_guards.append(label)

    # 7b. Busy mutation lock
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rc, out = run_pty(
            ["bash", "/repo/gowave-auto.sh"],
            [
                ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
                ("choose-del", r"Выбор \[0\]: ", "1"),
                ("confirm", r"\[д/Н\]: ", "д"),
                ("ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
                ("exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
            ],
            env={"GOWAVE_WIZARD_LANG": "ru"},
        )
        assert rc == 0 and NOTE.exists() and "другая операция установщика" in out
        deletion_guards.append("busy-lock")
    finally:
        os.close(lock_fd)

    # 7c. Mid-dialog file replacement before confirmation
    def replace_note_on_confirm(step_name):
        if step_name == "confirm":
            rewrite_note(orig_lang, login_url, orig_user, orig_pass)

    rc, out = run_pty(
        ["bash", "/repo/gowave-auto.sh"],
        [
            ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("choose-del", r"Выбор \[0\]: ", "1"),
            ("confirm", r"\[д/Н\]: ", "д"),
            ("ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
            ("exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
        ],
        env={"GOWAVE_WIZARD_LANG": "ru"},
        before_step=replace_note_on_confirm,
    )
    assert rc == 0 and NOTE.exists() and "изменён или подменён" in out
    deletion_guards.append("mid-dialog-replacement")

    # 7d. Real unlink failure via read-only bind mount on /root (EROFS)
    subprocess.run(["mount", "--bind", "/root", "/root"], check=True, timeout=15)
    mount_ro_active = True
    subprocess.run(["mount", "-o", "remount,ro,bind", "/root"], check=True, timeout=15)
    rc, out = run_pty(
        ["bash", "/repo/gowave-auto.sh"],
        [
            ("menu-i", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "i"),
            ("choose-del", r"Выбор \[0\]: ", "1"),
            ("confirm", r"\[д/Н\]: ", "д"),
            ("ret", r"0\) Вернуться в главное меню \(или Enter\): ", ""),
            ("exit", r"Выберите пункт \[0-9/i/r/d/c/n/x\]: ", "0"),
        ],
        env={"GOWAVE_WIZARD_LANG": "ru"},
    )
    assert rc == 0 and NOTE.exists()
    assert "Не удалось удалить памятку" in out and "удалена." not in out
    deletion_guards.append("unlink-erofs")
    subprocess.run(["umount", "/root"], check=True, timeout=15)
    mount_ro_active = False

    assert SERVICE.read_bytes() == orig_service_bytes, "service file modified during negative checks"

    print(json.dumps({
        "fixtures_verified": ["ru", "en"],
        "i18n_parity": True,
        "language_combos": combos_ok,
        "pre_read_refusals": pre_read_checks,
        "tty_only_write_verified": True,
        "refusals_verified": refusals_verified,
        "deletion_guards": deletion_guards,
    }, sort_keys=True))
finally:
    if mount_ro_active:
        subprocess.run(["umount", "/root"], check=False, timeout=15)
    shutil.rmtree(work, ignore_errors=True)
    if os.path.lexists(NOTE):
        NOTE.unlink()
    NOTE.write_bytes(orig_note_bytes)
    os.chmod(NOTE, 0o600)
    os.chown(NOTE, 0, 0)
    STATE_PATH.write_bytes(orig_state_bytes)
    os.chmod(STATE_PATH, orig_state_stat.st_mode & 0o777)
    os.chown(STATE_PATH, orig_state_stat.st_uid, orig_state_stat.st_gid)
    ENV_PATH.write_bytes(orig_env_bytes)
    os.chmod(ENV_PATH, orig_env_stat.st_mode & 0o777)
    os.chown(ENV_PATH, orig_env_stat.st_uid, orig_env_stat.st_gid)
"""


def case_login_guide(product: Any) -> Dict[str, Any]:
    """PANEL-LOGIN-GUIDE: first-login block, menu [i], password change, and confirmed deletion."""
    host = product.require_installed()
    mode = "panel-only" if getattr(product, "case_topology", "") == "panel-only" else "aio"
    partial_node = "partial-node.testbed.internal"
    partial_reality = "partial-cdn.testbed.internal"
    host.add_dns_records({
        partial_node: {"A": [str(host.plan.target_ip)]},
        partial_reality: {"A": [str(host.plan.target_ip)]},
    })
    ca_file = f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}"
    install_env = host.install_environment()
    cmd = (
        "python3 -B - "
        + " ".join(shlex.quote(arg) for arg in (
            mode,
            host.panel_domain,
            host.reality_domain,
            host.admin_email,
            topology.COVER_DOMAIN,
            partial_node,
            partial_reality,
            ca_file,
            json.dumps(install_env),
            getattr(host, "vision_domain", "") or "",
            "" if mode == "panel-only" else str(getattr(product, "protocol_pack", "") or ""),
        ))
        + " <<'PY'\n"
        + _POSITIVE_PROBE
        + "\nPY\n"
    )
    proc = product.host_script(cmd, timeout=TIMEOUT_SECONDS)
    require(
        CASE_ID,
        proc.returncode == 0,
        f"login guide lifecycle failed (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-1500:]}",
    )
    facts = json.loads((proc.stdout or "").strip().splitlines()[-1])
    require(CASE_ID, facts.get("prefix_verified") is True, "Panel Web UI prefix was not verified")
    require(CASE_ID, facts.get("positional_ru_stays_en") is True, "positional install did not stay English")
    require(
        CASE_ID,
        facts.get("interactive_wizard_ru_en_menu_and_install") is True,
        "interactive wizard login guide failed across ru/en or menu/install",
    )
    require(CASE_ID, facts.get("partial_exit_code_2_preserved") is True, "partial onboarding exit 2 not preserved")
    require(CASE_ID, facts.get("note_deleted_via_menu_i") is True, "confirmed deletion via menu [i] failed")
    require(CASE_ID, facts.get("management_without_note_ok") is True, "management failed after note deletion")
    return {
        "mode": facts["mode"],
        "prefix_verified": facts["prefix_verified"],
        "positional_ru_stays_en": facts["positional_ru_stays_en"],
        "interactive_wizard_ru_en_menu_and_install": facts["interactive_wizard_ru_en_menu_and_install"],
        "partial_exit_code_2_preserved": facts["partial_exit_code_2_preserved"],
        "cat_without_sudo_ok": facts["cat_without_sudo_ok"],
        "browser_login_initial_and_new_ok": facts["browser_login_initial_and_new_ok"],
        "note_deleted_via_menu_i": facts["note_deleted_via_menu_i"],
        "service_file_unchanged": facts["service_file_unchanged"],
        "management_without_note_ok": facts["management_without_note_ok"],
    }


def case_login_guide_neg(product: Any) -> Dict[str, Any]:
    """PANEL-LOGIN-GUIDE-NEG: pre-read gates, /dev/tty isolation, corrupt/legacy refusals, deletion guards."""
    host = product.require_installed()
    argv_probe.ensure_strace(product.podman, host.target_name)
    cmd = "python3 -B - <<'PY'\n" + _NEGATIVE_PROBE + "\nPY\n"
    proc = product.host_script(cmd, timeout=NEG_TIMEOUT_SECONDS)
    require(
        NEG_CASE_ID,
        proc.returncode == 0,
        f"login guide negative checks failed (rc={proc.returncode}): {(proc.stderr or proc.stdout)[-1500:]}",
    )
    facts = json.loads((proc.stdout or "").strip().splitlines()[-1])
    require(NEG_CASE_ID, facts.get("i18n_parity") is True, "EN/RU i18n catalogs drifted")
    require(NEG_CASE_ID, len(facts.get("language_combos") or []) == 4, "did not cover all 4 language combinations")
    require(NEG_CASE_ID, facts.get("tty_only_write_verified") is True, "protected /dev/tty write proof failed")
    require(
        NEG_CASE_ID,
        len(facts.get("pre_read_refusals") or []) == 5,
        f"missing pre-read refusals: {facts.get('pre_read_refusals')!r}",
    )
    require(
        NEG_CASE_ID,
        len(facts.get("refusals_verified") or []) >= 15,
        f"missing refusal categories: {facts.get('refusals_verified')!r}",
    )
    require(
        NEG_CASE_ID,
        len(facts.get("deletion_guards") or []) == 9,
        f"missing deletion guards: {facts.get('deletion_guards')!r}",
    )
    return {
        "fixtures_verified": facts["fixtures_verified"],
        "i18n_parity": facts["i18n_parity"],
        "language_combos": facts["language_combos"],
        "pre_read_refusals": facts["pre_read_refusals"],
        "tty_only_write_verified": facts["tty_only_write_verified"],
        "refusals_verified": facts["refusals_verified"],
        "deletion_guards": facts["deletion_guards"],
    }
