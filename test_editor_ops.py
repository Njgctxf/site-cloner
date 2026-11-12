#!/usr/bin/env python3
"""Tests for the editor's new operations: style, move, insert, and their server-side validation."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_DATA_DIR", str(ROOT / "data"))

import studio  # noqa: E402


class CleanOpsTests(unittest.TestCase):
    def test_style_is_kept_and_dangerous_values_are_dropped(self):
        ops = studio._clean_ops([
            {"act": "style", "sel": "body > div", "css": {"color": "#fff", "font-size": "18px"}},
            {"act": "style", "sel": "body > p", "css": {"color": "red;}body{display:none"}},
            {"act": "style", "sel": "body > a", "css": {"not-a-real-property": "x"}},
            {"act": "style", "sel": "body > b", "css": {}},
        ])
        self.assertEqual(len(ops), 1, "seule l'opération de style valide doit survivre")
        self.assertEqual(ops[0]["css"], {"color": "#fff", "font-size": "18px"})

    def test_move_requires_a_direction_and_clamps_steps(self):
        ops = studio._clean_ops([
            {"act": "move", "sel": "body > div", "dir": "up", "n": 3},
            {"act": "move", "sel": "body > p", "dir": "sideways"},
            {"act": "move", "sel": "body > a", "dir": "down", "n": 999},
        ])
        self.assertEqual(len(ops), 2, "une direction invalide doit être rejetée")
        self.assertEqual(ops[0]["dir"], "up")
        self.assertEqual(ops[0]["n"], 3)
        self.assertEqual(ops[1]["n"], 20, "le nombre de déplacements doit être borné")

    def test_insert_keeps_a_large_section(self):
        html = "<section>" + ("x" * 50000) + "</section>"
        ops = studio._clean_ops([{"act": "insert", "sel": "body > div", "html": html}])
        self.assertEqual(ops[0]["html"], html)

    def test_unknown_operation_is_refused(self):
        self.assertEqual(studio._clean_ops([{"act": "shell", "sel": "body"}]), [])


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.site = Path(tempfile.mkdtemp(prefix="sc-editor-"))
        (self.site / "index.html").write_text(
            "<html><body><h1>Titre</h1></body></html>", encoding="utf-8")
        (self.site / "_map.json").write_text(
            json.dumps({"/": {"f": "index.html", "t": "text/html"}}), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.site, ignore_errors=True)

    def test_publish_writes_the_runtime_and_injects_the_tag_once(self):
        data = {"pages": {"/": [{"act": "style", "sel": "body > h1", "css": {"color": "#fff"}}]}}
        studio._publish_ovr(self.site, data)
        studio._publish_ovr(self.site, data)

        page = (self.site / "index.html").read_text(encoding="utf-8")
        self.assertEqual(page.count("data-sc-overrides"), 1, "le tag ne doit être injecté qu'une fois")

        runtime = (self.site / "_edited" / "overrides.js").read_text(encoding="utf-8")
        self.assertIn('"act": "style"', runtime)
        for act in ("style", "move", "insert"):
            self.assertIn(f'case "{act}"', runtime, f"le runtime doit gérer {act} à l'export")


if __name__ == "__main__":
    unittest.main()
