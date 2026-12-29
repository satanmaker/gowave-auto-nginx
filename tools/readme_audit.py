#!/usr/bin/env python3
"""Offline audit of the paired operator guides; never executes their examples.

Run ``python3 -m tools.readme_audit [--root PATH] [--self-check]``.
Only Bash's syntax parser is invoked. Self-check uses disposable file copies and
real CLI processes, including a positive control before the negative inputs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parent.parent
SECTIONS = (
    "purpose", "features", "architecture", "requirements", "domains",
    "installation", "first-connection", "remote-nodes", "operations",
    "reference", "security", "troubleshooting", "testing", "project",
)
PAGES = ("README.md", "README.ru.md")
SHELL_BLOCK = r"```(?:bash|sh)\n(.*?)```"
QUICK_START = '''(
  set -e
  apt-get update && apt-get install -y python3 curl ca-certificates util-linux
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl --fail --show-error --location --proto '=https' --proto-redir '=https' \\
    https://github.com/satanmaker/gowave-auto-nginx/releases/download/v0.4.2/install.sh \\
    --output "$installer"
  bash "$installer"
)'''
OWNER_FILES = (
    "gowave-auto.sh", "gowave-node-auto.sh", "modules/os.sh", "modules/xray_core.sh",
    "modules/panel.sh", "modules/node.sh", "modules/server_routing_runtime.py",
    "modules/api_client.py", "tests/cases/matrix.yaml",
    "assets/xray/vless-reality.json",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read(root: Path, relative: str) -> str:
    return (root / relative).read_text(encoding="utf-8")


def anchors(text: str) -> list[str]:
    explicit = re.findall(r'<a\s+(?:id|name)=["\']([^"\']+)["\']\s*></a>', text)
    headings = []
    seen: dict[str, int] = {}
    for heading in re.findall(r"^#{1,6}\s+(.+)$", text, re.MULTILINE):
        slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        headings.append(f"{slug}-{count}" if count else slug)
    return explicit + headings


def local_links(page: Path, text: str):
    for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^\s)]+)\)", text):
        parsed = urlsplit(target)
        if not parsed.scheme and not parsed.netloc:
            destination = (page.parent / unquote(parsed.path)).resolve() if parsed.path else page
            yield target, destination, unquote(parsed.fragment)


def check_links(page: Path, text: str) -> None:
    for target, destination, fragment in local_links(page, text):
        require(destination.exists(), f"{page.name}: missing link target: {target}")
        if fragment:
            require(destination.suffix == ".md", f"{page.name}: unsupported local fragment: {target}")
            content = text if destination == page else destination.read_text(encoding="utf-8")
            require(fragment in anchors(content), f"{page.name}: missing fragment: {target}")


def examples(text: str) -> list[list[str]]:
    return [tokens for block in re.findall(SHELL_BLOCK, text, re.S)
            if (tokens := shlex.split(block, comments=True))]


def between(text: str, start: str, end: str) -> str:
    match = re.search(rf"^{re.escape(start)}\n(.*?)^{re.escape(end)}$", text, re.M | re.S)
    require(match is not None, f"missing or reordered headings: {start} / {end}")
    return match[1]


def assignment(root: Path, module: str, variable: str) -> str:
    match = re.search(rf'^{re.escape(variable)}="([^"]+)"', read(root, module), re.M)
    require(match is not None, f"{module}: missing default {variable}")
    return match[1]


def py_assignment(root: Path, module: str, variable: str) -> str:
    match = re.search(rf'^{re.escape(variable)}\s*=\s*"([^"]+)"', read(root, module), re.M)
    require(match is not None, f"{module}: missing default {variable}")
    return match[1]


def result_section(text: str, heading: str) -> str:
    require(heading in text, f"missing result section: {heading}")
    start = text.index(heading)
    end = text.find("\n<a id=", start)
    if end == -1:
        end = text.find("\n### ", start + len(heading))
    require(end != -1, f"missing result section boundary: {heading}")
    body = text[start:end]
    require(bool(body.strip()), f"empty result section: {heading}")
    return body


def audit(root: Path) -> None:
    texts = [read(root, name) for name in PAGES]
    source = read(root, "gowave-auto.sh")
    require("# CLI Entrypoint Router" in source, "missing CLI router")
    router = source[source.index("# CLI Entrypoint Router"):]
    commands = set(re.findall(r"^        ([a-z][a-z-]*)\)", router, re.M))
    require(bool(commands) and "cascade" in commands, "CLI router has no cascade command")
    matrix = yaml.safe_load(read(root, "tests/cases/matrix.yaml"))["product"]
    os_versions = re.findall(
        r'\[\[ "\$os_version" == "([\d.]+)" \|\| "\$os_version" == "([\d.]+)" \]\]',
        read(root, "modules/os.sh"),
    )
    require(bool(os_versions), "no supported platform versions found")
    core = assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_XRAY_VERSION")
    for key in (
        "GOWAVE_PINNED_XRAY_VERSION",
        "GOWAVE_PINNED_XRAY_AMD64_URL",
        "GOWAVE_PINNED_XRAY_AMD64_SHA256",
        "GOWAVE_PINNED_XRAY_ARM64_URL",
        "GOWAVE_PINNED_XRAY_ARM64_SHA256",
        "GOWAVE_PINNED_GEOIP_RELEASE",
        "GOWAVE_PINNED_GEOIP_URL",
        "GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256",
        "GOWAVE_PINNED_GEOIP_SHA256",
        "GOWAVE_PINNED_GEOSITE_RELEASE",
        "GOWAVE_PINNED_GEOSITE_URL",
        "GOWAVE_PINNED_GEOSITE_SHA256",
    ):
        require(
            assignment(root, "modules/xray_core.sh", key) == assignment(root, "gowave-node-auto.sh", key),
            f"{key} differs between modules/xray_core.sh and gowave-node-auto.sh",
        )
    require(
        py_assignment(root, "modules/server_routing_runtime.py", "PINNED_XRAY_CORE_VERSION") == core,
        "PINNED_XRAY_CORE_VERSION disagrees with modules/xray_core.sh",
    )
    require(str(matrix["xray_version"]) == core, "matrix xray_version disagrees with modules/xray_core.sh")
    matrix_doc = yaml.safe_load(read(root, "tests/cases/matrix.yaml"))
    xray_client = next((c for c in matrix_doc.get("clients") or [] if c.get("id") == "xray"), {})
    require(
        (xray_client.get("artifact") or {}).get("url") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_XRAY_AMD64_URL")
        and (xray_client.get("artifact") or {}).get("sha256") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_XRAY_AMD64_SHA256"),
        "matrix xray client artifact disagrees with modules/xray_core.sh amd64 pin",
    )
    geodata_doc = matrix_doc.get("geodata") or {}
    require(
        (geodata_doc.get("geoip") or {}).get("release") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOIP_RELEASE")
        and (geodata_doc.get("geoip") or {}).get("sha256") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOIP_SHA256")
        and (geodata_doc.get("geosite") or {}).get("release") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOSITE_RELEASE")
        and (geodata_doc.get("geosite") or {}).get("sha256") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOSITE_SHA256"),
        "matrix geodata pins disagree with modules/xray_core.sh",
    )
    require(
        py_assignment(root, "modules/api_client.py", "GEOSITE_RELEASE") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOSITE_RELEASE")
        and py_assignment(root, "modules/api_client.py", "GEOSITE_SHA256") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOSITE_SHA256")
        and py_assignment(root, "modules/api_client.py", "GEOIP_RELEASE") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOIP_RELEASE")
        and py_assignment(root, "modules/api_client.py", "GEOIP_SHA256") == assignment(root, "modules/xray_core.sh", "GOWAVE_PINNED_GEOIP_SHA256"),
        "modules/api_client.py geodata pins disagree with modules/xray_core.sh",
    )
    pins = []
    for component, module, default, variable in (
        ("panel", "modules/panel.sh", "GOWAVE_DEFAULT_VERSION", "GOWAVE_PANEL_VERSION"),
        ("node", "modules/node.sh", "GOWAVE_NODE_DEFAULT_VERSION", "GOWAVE_NODE_VERSION"),
    ):
        version = assignment(root, module, default)
        require(version != "latest", f"{component} default follows latest instead of a pin")
        require(version == str(matrix[f"{component}_version"]), f"{component} default and matrix disagree")
        pins.append((component, version, variable))
    require("cmd_user_links() {" in source, "missing subscription link owner")
    link_start = source.index("cmd_user_links() {")
    links = source[link_start:link_start + 4000]
    template = json.loads(read(root, "assets/xray/vless-reality.json"))
    require(
        template.get("listen") == "127.0.0.1" and template.get("port") == 8443,
        "REALITY bind warning no longer matches template",
    )

    headings = (("Quick start", "Contents"), ("Быстрый старт", "Содержание"))
    install_headings = (
        ("## 6. Installation", "## 7. First login and first client connection"),
        ("## 6. Установка", "## 7. Первый вход и первое подключение"),
    )
    notices = (
        ("**Before you deploy.**", "**No warranty; lawful use only.**"),
        ("**Перед развёртыванием.**", "**Гарантий нет, только законное использование.**"),
    )
    for index, (name, text) in enumerate(zip(PAGES, texts)):
        for command in sorted(commands - {"recover"}):
            require(bool(re.search(r"gowave-auto\.sh\s+" + re.escape(command) + r"\b", text)),
                    f"{name}: undocumented command: {command}")
        ids = re.findall(r'<a\s+id="([a-z-]+)"\s*></a>', text)
        require(tuple(section for section in ids if section in SECTIONS) == SECTIONS,
                f"{name}: missing or reordered operator-guide section")
        require(len(ids) == len(set(ids)), f"{name}: duplicate explicit anchor")
        for section in SECTIONS:
            require(f"](#{section})" in text, f"{name}: contents missing {section}")
        require(f"]({PAGES[1 - index]})" in text, f"{name}: missing language link")
        check_links(root / name, text)
        quick, contents = headings[index]
        block = between(text, f"## {quick}", f"## {contents}")
        require(not re.search(r"^## ", block, re.M), f"{name}: interrupted quick start")
        require(examples(block) == [shlex.split(QUICK_START)], f"{name}: unsafe or changed quick start")
        require("ca-certificates" in block and "git clone" not in block and "| bash" not in block,
                f"{name}: unsafe quick start delivery")
        fallback = examples(between(text, *install_headings[index]))
        require(examples(block)[0] in fallback, f"{name}: installation fallback differs from quick start")
        require(all(tokens[:2] != ["sudo", "apt-get"] for tokens in fallback),
                f"{name}: root installation fallback starts with sudo apt-get")
        for notice in notices[index]:
            require(notice in text and text.index(notice) < text.index(f"## {contents}"),
                    f"{name}: missing pre-contents notice: {notice}")
        for number, shell in enumerate(re.findall(SHELL_BLOCK, text, re.S), 1):
            result = subprocess.run(["bash", "-n"], input=shell, text=True,
                                    capture_output=True, timeout=10, check=False)
            require(result.returncode == 0, f"{name}: Bash block {number}: {result.stderr.strip()}")
        for version in (version for pair in os_versions for version in pair):
            require(version in text, f"{name}: missing supported platform: {version}")
        for profile in ("amd64", "arm64", "REALITY", "XHTTP", "WebSocket", "Trojan", "Vision"):
            require(profile in text, f"{name}: missing architecture/profile: {profile}")
        for engine in ("xray_client_version", "mihomo_client_version"):
            require(str(matrix[engine]) in text, f"{name}: missing client version: {engine}")
        for suffix in ("", "/v2ray-json", "/mihomo", "/clash"):
            require(f"/api/sub/<shortUuid>{suffix}" in text, f"{name}: missing subscription path: {suffix}")
            require(f"/api/sub/$short_uuid{suffix}" in links, f"product subscription path missing: {suffix}")
        require(core in text, f"{name}: missing pinned Xray version: {core}")
        rows = [line for line in text.splitlines() if line.startswith("| `8443` |")]
        phrase = ("binds REALITY to `127.0.0.1:8443`", "привязывает REALITY к `127.0.0.1:8443`")[index]
        require(bool(rows) and phrase in rows[0], f"{name}: missing REALITY bind statement")
        for component, version, variable in pins:
            row = next((line for line in text.splitlines() if line.startswith(f"| `{variable}` |")), "")
            require(bool(row) and version in row and "latest" in row,
                    f"{name}: missing pinned {component} release or explicit latest opt-out")

    require(bool(examples(texts[0])) and examples(texts[0]) == examples(texts[1]),
            "paired executable Bash blocks differ")
    identifiers = []
    for text in texts:
        prose = re.sub(r"```.*?```", "", text, flags=re.S)
        identifiers.append({value for value in re.findall(r"`([^`\n]+)`", prose) if value.isascii()})
    require(identifiers[0] == identifiers[1],
            f"paired inline ASCII identifiers differ: {sorted(identifiers[0] ^ identifiers[1])}")
    english = result_section(texts[0], "### Read the final result and retry only the failed node")
    russian = result_section(texts[1], "### Читайте итог и повторяйте только упавшую ноду")
    require(english.count("\n- **") == russian.count("\n- **"), "paired result sections lost outcomes")
    paragraphs = lambda body: len([part for part in body.split("\n\n") if part.strip()])
    require(paragraphs(english) == paragraphs(russian), "paired result sections lost paragraphs")
    require(texts[1].count("### Закреплённое ядро Xray") == 1, "duplicate or missing Russian pin section")

    contribution = read(root, "CONTRIBUTING.md")
    check_links(root / "CONTRIBUTING.md", contribution)
    for value in ("`develop`", "set -Eeuo pipefail",
                  "`gh pr merge <N> --squash --delete-branch`",
                  "Never push directly to `develop`"):
        require(value in contribution, f"CONTRIBUTING.md: missing {value}")
    for topology in ("aio", "multi-node", "panel-only"):
        require(f"tools.run_podman_e2e --topology {topology}" in contribution,
                f"CONTRIBUTING.md: missing topology entrypoint: {topology}")
    agents = read(root, "AGENTS.md")
    for value in ("`gh pr merge <N> --squash --delete-branch`",
                  "Never push directly to `develop`"):
        require(value in agents, f"AGENTS.md: missing {value}")


def snapshot(root: Path, destination: Path) -> None:
    """Copy audit inputs and actual local link targets, not a fake repository."""
    files = {root / name for name in (*PAGES, "CONTRIBUTING.md", "AGENTS.md", *OWNER_FILES)}
    for name in (*PAGES, "CONTRIBUTING.md"):
        for _target, path, _fragment in local_links(root / name, read(root, name)):
            require(path.is_relative_to(root), f"self-check link escapes root: {path}")
            files.add(path)
    for path in sorted(files):
        target = destination / path.relative_to(root)
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def self_check(root: Path) -> None:
    cases = (
        ("positive-control", None, None),
        ("missing-cascade", "cascade", "undocumented command: cascade"),
        ("mismatched-bash", "bash", "paired executable Bash blocks differ"),
        ("differing-ascii", "ascii", "paired inline ASCII identifiers differ"),
    )
    with tempfile.TemporaryDirectory(prefix="gowave-readme-audit-") as temporary:
        for name, mutation, diagnostic in cases:
            copied = Path(temporary) / name
            snapshot(root, copied)
            page = copied / PAGES[0]
            text = page.read_text(encoding="utf-8")
            if mutation == "cascade":
                text, count = re.subn(r"gowave-auto\.sh\s+cascade\b", "gowave-auto.sh missing-cascade", text)
                require(count > 0, "self-check has no cascade command to remove")
            elif mutation == "bash":
                text += "\n```bash\ntrue\n```\n"
            elif mutation == "ascii":
                text += "\n`README_AUDIT_NEGATIVE_IDENTIFIER`\n"
            if mutation:
                page.write_text(text, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "tools.readme_audit", "--root", str(copied)],
                cwd=ROOT, text=True, capture_output=True, timeout=60, check=False,
            )
            if mutation is None:
                require(result.returncode == 0, f"self-check positive control failed: {result.stderr}")
            else:
                require(result.returncode != 0 and diagnostic in result.stderr,
                        f"self-check {name} did not reject for {diagnostic}: {result.stdout} {result.stderr}")
            print(f"SELF-CHECK: PASS {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository tree to audit")
    parser.add_argument("--self-check", action="store_true", help="also reject three real mutated copies via CLI")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve()
        audit(root)
        print("README AUDIT: PASS (paired guides, links, Bash syntax, router, pins and safety)")
        if args.self_check:
            self_check(root)
    except (ValueError, OSError, KeyError, TypeError, yaml.YAMLError, subprocess.SubprocessError) as error:
        print(f"README AUDIT: FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
