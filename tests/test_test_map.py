#!/usr/bin/env python3
"""Suite nonroot: `docs/TEST_MAP.md` is the registry rendered, not a second list.

The page exists so a reader can find the class that pins a behaviour without
grepping `tests/`. That only holds while the page and `tests/run_ci.py` name the
same classes, at the same lines, with the docstrings the files actually carry —
which is what these tests measure. A page that lists a class the runner does not
execute is worse than no page: it sends the reader to a test nobody runs.
"""
import re
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
import sys

sys.path.insert(0, str(REPO_ROOT))

from tools import test_map  # noqa: E402

ROW = re.compile(r"^\| `(?P<name>[A-Za-z_][A-Za-z0-9_]*)` \| (?P<methods>\d+) \| (?P<line>\d+) \|")


class TestTestMap(unittest.TestCase):
    def setUp(self):
        self.suites = test_map.inventory()

    def rows(self):
        """Every class row the page holds, with its suite and module."""
        current = None
        rows = []
        for line in test_map.PAGE.read_text(encoding="utf-8").splitlines():
            if line.startswith("### `tests/"):
                current = line.split("`")[1]
                continue
            match = ROW.match(line)
            if match and current:
                rows.append((current, match.group("name"), int(match.group("methods")),
                             int(match.group("line"))))
        return rows

    def test_the_page_is_what_the_registry_renders(self):
        self.assertEqual(test_map.PAGE.read_text(encoding="utf-8"), test_map.render(),
                         "the page drifted from the registry; regenerate it")

    def test_every_registered_class_is_on_the_page_once(self):
        expected = [f"{module['file']}.{cls['name']}"
                    for suite in self.suites for module in suite["modules"]
                    for cls in module["classes"]]
        listed = [f"{file}.{name}" for file, name, _methods, _line in self.rows()]
        self.assertGreaterEqual(len(expected), 500, "the registry is almost empty, so this proves nothing")
        self.assertEqual(sorted(listed), sorted(expected))
        self.assertEqual(len(listed), len(set(listed)), "a class is listed twice")

    def test_each_row_points_at_the_class_it_names(self):
        for file, name, _methods, line in self.rows():
            with self.subTest(file=file, name=name):
                source = (REPO_ROOT / file).read_text(encoding="utf-8").splitlines()
                self.assertIn(line, range(1, len(source) + 1))
                self.assertRegex(source[line - 1], rf"^class {re.escape(name)}\b")

    def test_the_summary_total_matches_the_rows(self):
        page = test_map.PAGE.read_text(encoding="utf-8")
        total = re.search(r"^\| \*\*total\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \|$",
                          page, re.MULTILINE)
        self.assertIsNotNone(total, "the page states no total row")
        rows = self.rows()
        self.assertEqual(int(total.group(2)), len(rows))
        self.assertEqual(int(total.group(3)), sum(row[2] for row in rows))

    def test_a_class_without_a_docstring_is_marked_not_described(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_undocumented.py"
            path.write_text("class TestNothing:\n    def test_it_runs(self):\n        pass\n",
                            encoding="utf-8")
            module_doc, classes = test_map.describe_module(path)
        self.assertIsNone(module_doc)
        self.assertIsNone(classes[0]["doc"])
        self.assertIsNone(classes[0]["hint"], "a class with no documented method invents nothing")
        self.assertEqual(classes[0]["names"], ["test_it_runs"])
        self.assertEqual(len(classes), 1)
        self.assertEqual(classes[0]["methods"], 1)

    def test_a_row_with_no_docstring_lists_its_methods(self):
        rendered = test_map.render([{
            "suite": "synthetic",
            "modules": [{
                "module": "test_synthetic", "file": "tests/test_synthetic.py", "doc": None,
                "classes": [{"name": "TestSynthetic", "line": 7, "methods": 2, "doc": None,
                             "hint": None, "names": ["test_alpha", "test_beta"]}],
            }],
        }])
        self.assertIn("| `TestSynthetic` | 2 | 7 | — (no docstring; methods: "
                      "`test_alpha`, `test_beta`) |", rendered)

    def test_a_class_without_a_docstring_borrows_its_first_documented_method(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_borrowed.py"
            path.write_text(
                "class TestBorrowed:\n"
                "    def test_undocumented(self):\n        pass\n"
                "    def test_documented(self):\n"
                "        \"\"\"The first sentence the class never wrote itself.\"\"\"\n",
                encoding="utf-8")
            _module_doc, classes = test_map.describe_module(path)
        self.assertIsNone(classes[0]["doc"])
        self.assertEqual(classes[0]["hint"],
                         "→ `test_documented`: The first sentence the class never wrote itself.")

    def test_a_registry_entry_the_file_does_not_define_is_refused(self):
        with self.assertRaises(test_map.MapError) as caught:
            test_map.inventory({"nonroot": ["test_readme.TestClassThatWasRenamed"]})
        self.assertIn("registered but the file does not define it", str(caught.exception))

    def test_a_class_assigned_to_two_suites_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = Path(tmp) / "run_ci.py"
            runner.write_text(
                "SUITES = {'a': ('test_readme.TestReadme',), "
                "'b': ('test_readme.TestReadme',)}\n", encoding="utf-8")
            with self.assertRaises(test_map.MapError) as caught:
                test_map.registry(runner)
        self.assertIn("assigned to a and b", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
