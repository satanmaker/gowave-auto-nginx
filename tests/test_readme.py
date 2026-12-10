#!/usr/bin/env python3
"""Offline contracts for the paired operator guides."""
import json
import re
import shlex
import subprocess
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parent.parent
PAGES = (ROOT / "README.md", ROOT / "README.ru.md")
SECTIONS = (
    "purpose", "features", "architecture", "requirements", "domains",
    "installation", "first-connection", "remote-nodes", "operations",
    "reference", "security", "troubleshooting", "testing", "project",
)


def anchors(text):
    explicit = re.findall(r'<a\s+(?:id|name)=["\']([^"\']+)["\']\s*></a>', text)
    headings = []
    seen = {}
    for heading in re.findall(r"^#{1,6}\s+(.+)$", text, re.MULTILINE):
        slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        headings.append(f"{slug}-{count}" if count else slug)
    return explicit + headings


def check_structure(text):
    actual = re.findall(r'<a\s+id="([a-z-]+)"\s*></a>', text)
    if tuple(section for section in actual if section in SECTIONS) != SECTIONS:
        raise AssertionError("missing or reordered operator-guide section")
    for section in SECTIONS:
        if f"](#{section})" not in text:
            raise AssertionError(f"contents missing {section}")


def check_links(page, text):
    for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^\s)]+)\)", text):
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc:
            continue
        destination = (page.parent / unquote(parsed.path)).resolve() if parsed.path else page
        if not destination.exists():
            raise AssertionError(f"missing link target: {target}")
        if parsed.fragment:
            if destination.suffix != ".md":
                raise AssertionError(f"unsupported local fragment: {target}")
            content = text if destination == page else destination.read_text(encoding="utf-8")
            if unquote(parsed.fragment) not in anchors(content):
                raise AssertionError(f"missing fragment: {target}")


def executable_examples(text):
    examples = []
    for block in re.findall(r"```(?:bash|sh)\n(.*?)```", text, re.DOTALL):
        tokens = shlex.split(block, comments=True)
        if tokens:
            examples.append(tokens)
    return examples


def check_commands(text, source):
    router = source[source.index("# CLI Entrypoint Router"):]
    commands = re.findall(r"^        ([a-z][a-z-]*)\)", router, re.MULTILINE)
    for command in commands:
        if command == "recover":
            continue
        if not re.search(r"gowave-auto\.sh\s+" + re.escape(command) + r"\b", text):
            raise AssertionError(f"undocumented command: {command}")


def check_pinned_core(text, source):
    version = re.search(r'^GOWAVE_PINNED_XRAY_VERSION="([^"]+)"', source, re.MULTILINE).group(1)
    if version not in text:
        raise AssertionError(f"missing pinned Xray version: {version}")


class TestReadme(unittest.TestCase):
    def test_paired_sections_and_language_links(self):
        for page, other in zip(PAGES, reversed(PAGES)):
            with self.subTest(page=page.name):
                text = page.read_text(encoding="utf-8")
                check_structure(text)
                self.assertIn(f"]({other.name})", text)

    def test_quick_start_precedes_contents_and_runs_release_installer(self):
        expected = shlex.split('''(
  set -e
  apt-get update && apt-get install -y python3 curl ca-certificates util-linux
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl --fail --show-error --location --proto '=https' --proto-redir '=https' \\
    https://github.com/satanmaker/gowave-auto-nginx/releases/download/v0.3.0/install.sh \\
    --output "$installer"
  bash "$installer"
)''')
        headings = (("Quick start", "Contents"), ("Быстрый старт", "Содержание"))
        for page, (quick_start, contents) in zip(PAGES, headings):
            with self.subTest(page=page.name):
                text = page.read_text(encoding="utf-8")
                section = re.search(rf"^## {quick_start}\n(.*?)^## {contents}$", text, re.M | re.S)
                self.assertIsNotNone(section)
                self.assertNotRegex(section[1], r"(?m)^## ")
                self.assertEqual(executable_examples(section[1]), [expected])
                self.assertIn("ca-certificates", section[1])
                self.assertNotIn("git clone", section[1])
                self.assertNotIn("| bash", section[1])
                script = re.search(r'```bash\n(.*?)```', section[1], re.S).group(1)
                parsed = subprocess.run(['bash', '-n'], input=script, text=True,
                                        capture_output=True, timeout=10)
                self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_installation_fallback_repeats_the_quick_start_block(self):
        # A reader who skips the Quick start meets the same commands in the
        # installation section: one block, root-first, token for token.
        headings = (("Quick start", "Contents"), ("Быстрый старт", "Содержание"))
        sections = (
            ("## 6. Installation", "## 7. First login and first client connection"),
            ("## 6. Установка", "## 7. Первый вход и первое подключение"),
        )
        for page, (quick_start, contents), (start, end) in zip(PAGES, headings, sections):
            with self.subTest(page=page.name):
                text = page.read_text(encoding="utf-8")
                quick = re.search(rf"^## {quick_start}\n(.*?)^## {contents}$", text, re.M | re.S)
                self.assertIsNotNone(quick)
                quick_start_tokens = executable_examples(quick[1])
                self.assertEqual(len(quick_start_tokens), 1)
                installation = re.search(
                    rf"^{re.escape(start)}\n(.*?)^{re.escape(end)}$", text, re.M | re.S
                )
                self.assertIsNotNone(installation)
                fallback = executable_examples(installation[1])
                self.assertIn(quick_start_tokens[0], fallback)
                for block in fallback:
                    self.assertNotEqual(
                        block[:2], ["sudo", "apt-get"],
                        "obtaining Git must not begin with sudo: a root login has no sudo route",
                    )

    def test_reachability_and_legal_notice_precede_contents(self):
        # Prose is not compared by any other check, so a block that lands on one
        # page only would pass the rest of this suite.
        expected = (
            ("**Before you deploy.**", "**No warranty; lawful use only.**", "Contents"),
            (
                "**Перед развёртыванием.**",
                "**Гарантий нет, только законное использование.**",
                "Содержание",
            ),
        )
        for page, (reachability, legal, contents) in zip(PAGES, expected):
            with self.subTest(page=page.name):
                text = page.read_text(encoding="utf-8")
                boundary = text.index(f"## {contents}")
                for anchor in (reachability, legal):
                    self.assertIn(anchor, text)
                    self.assertLess(text.index(anchor), boundary)

    def test_local_files_and_fragments_resolve(self):
        for page in PAGES:
            with self.subTest(page=page.name):
                text = page.read_text(encoding="utf-8")
                check_links(page, text)
                ids = re.findall(r'<a\s+id="([a-z-]+)"\s*></a>', text)
                self.assertEqual(len(ids), len(set(ids)), "duplicate explicit anchor")

    def test_contribution_links_and_current_entrypoints(self):
        page = ROOT / "CONTRIBUTING.md"
        text = page.read_text(encoding="utf-8")
        check_links(page, text)
        self.assertIn("`develop`", text)
        self.assertIn("set -Eeuo pipefail", text)
        for topology in ("aio", "multi-node", "panel-only"):
            self.assertIn(f"tools.run_podman_e2e --topology {topology}", text)

    def test_executable_examples_match(self):
        english, russian = (executable_examples(page.read_text(encoding="utf-8")) for page in PAGES)
        self.assertTrue(english)
        self.assertEqual(english, russian)

    def test_shell_examples_have_valid_syntax(self):
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for index, block in enumerate(re.findall(r"```(?:bash|sh)\n(.*?)```", text, re.DOTALL)):
                with self.subTest(page=page.name, block=index):
                    result = subprocess.run(
                        ["bash", "-n"], input=block, text=True,
                        capture_output=True, timeout=10, check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_inline_technical_identifiers_match(self):
        identifiers = []
        for page in PAGES:
            text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.DOTALL)
            values = set(re.findall(r"`([^`\n]+)`", text))
            identifiers.append({value for value in values if value.isascii()})
        self.assertEqual(identifiers[0], identifiers[1])

    def test_commands_are_backed_by_router(self):
        source = (ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        for page in PAGES:
            with self.subTest(page=page.name):
                check_commands(page.read_text(encoding="utf-8"), source)

    def test_supported_platforms_and_profiles(self):
        os_source = (ROOT / "modules/os.sh").read_text(encoding="utf-8")
        versions = re.findall(r'\[\[ "\$os_version" == "([\d.]+)" \|\| "\$os_version" == "([\d.]+)" \]\]', os_source)
        self.assertTrue(versions)
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for pair in versions:
                for version in pair:
                    self.assertIn(version, text)
            for value in ("amd64", "arm64", "REALITY", "XHTTP", "WebSocket", "Trojan", "Vision"):
                self.assertIn(value, text)

    def test_client_versions_and_subscription_paths_match_owners(self):
        matrix = yaml.safe_load((ROOT / "tests/cases/matrix.yaml").read_text(encoding="utf-8"))
        product = matrix["product"]
        source = (ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        links = source[source.index("cmd_user_links() {"):source.index("cmd_user_links() {") + 4000]
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for engine in ("xray_client_version", "mihomo_client_version"):
                self.assertIn(product[engine], text)
            for suffix in ("", "/v2ray-json", "/mihomo", "/clash"):
                self.assertIn(f"/api/sub/<shortUuid>{suffix}", text)
                self.assertIn(f"/api/sub/$short_uuid{suffix}", links)
            for suite in ("nonroot", "root", "integration", "services", "systemd"):
                self.assertIn(f"`{suite}`", text)

    def test_reality_bind_warning_matches_template(self):
        template = json.loads((ROOT / "assets/xray/vless-reality.json").read_text(encoding="utf-8"))
        self.assertNotIn("listen", template)
        phrases = (
            (PAGES[0], "does not restrict the bind address"),
            (PAGES[1], "адрес привязки"),
        )
        for page, phrase in phrases:
            text = page.read_text(encoding="utf-8")
            row = next(line for line in text.splitlines() if line.startswith("| `8443` |"))
            self.assertIn(phrase, row)

    def test_pinned_core_matches_source(self):
        source = (ROOT / "modules/xray_core.sh").read_text(encoding="utf-8")
        for page in PAGES:
            with self.subTest(page=page.name):
                check_pinned_core(page.read_text(encoding="utf-8"), source)

    def test_guard_refuses_changed_pinned_default(self):
        source = (ROOT / "modules/xray_core.sh").read_text(encoding="utf-8")
        version = re.search(r'^GOWAVE_PINNED_XRAY_VERSION="([^"]+)"', source, re.MULTILINE).group(1)
        text = PAGES[0].read_text(encoding="utf-8").replace(version, "0.0.0")
        with self.assertRaisesRegex(AssertionError, "pinned Xray"):
            check_pinned_core(text, source)

    def test_guards_refuse_missing_section(self):
        text = (PAGES[0]).read_text(encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "section"):
            check_structure(text.replace('<a id="domains"></a>', ""))

    def test_guards_refuse_broken_file_and_fragment(self):
        for target in ("no-such-operator-guide.md", "#no-such-readme-section"):
            with self.subTest(target=target), self.assertRaises(AssertionError):
                check_links(PAGES[0], f"[broken]({target})")

    def test_guards_refuse_changed_command(self):
        text = PAGES[0].read_text(encoding="utf-8")
        source = (ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "status"):
            check_commands(text.replace("gowave-auto.sh status", "gowave-auto.sh state"), source)


class TestTheResultSectionsStayPaired(unittest.TestCase):
    """The Russian guide carries the whole result section, not a truncated one.

    Its first bullet stopped at «Трафик» and the rest of the section sat under a
    duplicated «Закреплённое ядро Xray» heading, so the reader lost two of the
    three outcomes and the pin section appeared twice.
    """

    def section(self, page, heading):
        text = (ROOT / page).read_text(encoding="utf-8")
        start = text.index(heading)
        try:
            end = text.index("\n<a id=", start)
        except ValueError:
            end = text.index("\n### ", start)
        body = text[start:end]
        self.assertTrue(body.strip(), f"{heading} is empty in {page}")
        return body, text

    def test_the_russian_section_has_the_english_sections_shape(self):
        english, _ = self.section("README.md", "### Read the final result and retry only the failed node")
        russian, russian_text = self.section("README.ru.md", "### Читайте итог и повторяйте только упавшую ноду")
        self.assertEqual(russian.count("\n- **"), english.count("\n- **"),
                         "the Russian result section lost one of its outcomes")
        self.assertEqual(
            len([block for block in russian.split("\n\n") if block.strip()]),
            len([block for block in english.split("\n\n") if block.strip()]),
            "the Russian section lost one of its paragraphs",
        )
        self.assertEqual(russian_text.count("### Закреплённое ядро Xray"), 1,
                         "the pin section appears more than once")


class TestThePinsAreTheDocumentedOnes(unittest.TestCase):
    """One release per component: the product default, the matrix and the guides.

    A deployment that follows `latest` changes under the operator between two
    runs — on 2026-12-03 the Node moved from 1.1.6 to 1.1.7 overnight and the
    applied-config cases failed on all four images. The places that name a
    release are therefore compared to each other, so a pin can only move in a
    commit that moves all of them.
    """

    def product_default(self, module: str, variable: str) -> str:
        text = (ROOT / "modules" / module).read_text(encoding="utf-8")
        match = re.search(rf'^{variable}="([^"]+)"', text, re.MULTILINE)
        self.assertIsNotNone(match, f"{module} declares no {variable}")
        return match.group(1)

    def pinned(self) -> dict:
        manifest = yaml.safe_load((ROOT / "tests/cases/matrix.yaml").read_text(encoding="utf-8"))
        return {
            "panel": (
                self.product_default("panel.sh", "GOWAVE_DEFAULT_VERSION"),
                str(manifest["product"]["panel_version"]),
                "GOWAVE_PANEL_VERSION",
            ),
            "node": (
                self.product_default("node.sh", "GOWAVE_NODE_DEFAULT_VERSION"),
                str(manifest["product"]["node_version"]),
                "GOWAVE_NODE_VERSION",
            ),
        }

    def test_the_product_defaults_and_the_matrix_name_the_same_release(self):
        for component, (product, matrix, _variable) in self.pinned().items():
            with self.subTest(component=component):
                self.assertNotEqual(product, "latest",
                                    f"the {component} default follows upstream instead of a pin")
                self.assertEqual(product, matrix,
                                 f"the {component} pin and the matrix disagree")

    def test_each_guide_names_the_pinned_release_and_the_opt_out(self):
        for component, (product, _matrix, variable) in self.pinned().items():
            for page in PAGES:
                with self.subTest(component=component, page=page.name):
                    row = next(
                        (line for line in page.read_text(encoding="utf-8").splitlines()
                         if line.startswith(f"| `{variable}` |")),
                        "",
                    )
                    self.assertTrue(row, f"{page.name} documents no {variable}")
                    self.assertIn(product, row,
                                  f"{page.name} does not name the pinned {component} release")
                    self.assertIn("latest", row,
                                  f"{page.name} does not name the explicit opt-out")


if __name__ == "__main__":
    unittest.main()
