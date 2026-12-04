#!/usr/bin/env python3
"""Suite nonroot: the architecture map in AGENTS.md names paths that exist.

The map carried a `config/` directory neither git nor the tree held, listed
`modules/systemd.sh`, `modules/api.sh` and `modules/ufw.sh` that were never
written, and omitted `gowave-cleanup.sh`. A reader — or an agent — following it
looked for systemd units in a directory that does not exist, because the units
are heredocs inside `modules/`.

Every entry is resolved here rather than trusted: the block is parsed with its
tree glyphs, each path is rebuilt from its parent, and a missing one fails.
"""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS = REPO_ROOT / "AGENTS.md"
INTRO = "The codebase adheres strictly to modular separation of concerns:"
ENTRY = re.compile(r"^(?P<prefix>(?:│   |    )*)(?:├── |└── )(?P<name>\S+)\s*(?:#.*)?$")


def map_block() -> str:
    text = AGENTS.read_text(encoding="utf-8")
    start = text.index(INTRO)
    opened = text.index("```", start)
    closed = text.index("```", opened + 3)
    block = text[opened + 3 : closed].strip("\n")
    assert block.strip(), "the architecture map is empty"
    return block


def map_paths():
    """Each entry as a repository-relative path, rebuilt from its parent."""
    stack = []
    paths = []
    for line in map_block().splitlines():
        match = ENTRY.match(line)
        if match is None:
            continue
        depth = len(match.group("prefix")) // 4
        del stack[depth:]
        stack.append(match.group("name").rstrip("/"))
        paths.append("/".join(stack))
    return paths


class TestAgentsArchitectureMap(unittest.TestCase):
    def test_every_path_in_the_map_exists(self):
        paths = map_paths()
        self.assertGreaterEqual(len(paths), 8, "the map names almost nothing, so this proves nothing")
        missing = [path for path in paths if not (REPO_ROOT / path).exists()]
        self.assertEqual(missing, [], "the architecture map names a path the tree does not hold")

    def test_the_map_names_no_directory_that_was_never_created(self):
        text = AGENTS.read_text(encoding="utf-8")
        for stale in ("config/ ", "modules/systemd.sh", "modules/api.sh", "modules/ufw.sh"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, text, "the map still names a path that never existed")

    def test_the_entrypoints_the_map_names_are_the_ones_that_ship(self):
        paths = map_paths()
        for expected in ("gowave-auto.sh", "gowave-node-auto.sh", "gowave-cleanup.sh"):
            with self.subTest(path=expected):
                self.assertIn(expected, paths)


if __name__ == "__main__":
    unittest.main()
