#!/usr/bin/env python3
"""Tests for tools/privacy-audit.py (G7-01). Each test builds its own temp
tree, so none depends on the state of the real repository. No test skips."""

import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("privacy_audit", os.path.join(HERE, "privacy-audit.py"))
pa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pa)

# Planted values are joined at run time so this test file is not itself a hit.
PLANTED = {
    "home-path": "/ho" + "me/someone/file",
    "private-ipv4": "192." + "168.4.5",
    "private-ipv6": "fd12" + ":3456::1",
    "tailnet-host": "node.tail" + "1234.ts" + ".net",
    "owner-name": "Watch" + "er",
    "staff-name": "Mr Babb" + "age",
    "machine-name": "AI" + "Tower",
    "email": "person" + "@" + "mail.invalid-domain.org",
}


class Audit(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="privacy-audit-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "tools"))

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def run_audit(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = pa.main(["--root", self.root, *extra])
        return rc, out.getvalue()

    def test_clean_tree_exits_zero(self):
        self.write("a.go", "package a\n// node-a.example and 192.0.2.10 and noreply@example\n")
        rc, out = self.run_audit()
        self.assertEqual(rc, 0, out)

    def test_each_rule_fires(self):
        for rule, value in PLANTED.items():
            with self.subTest(rule=rule):
                self.write("hit.md", "before\nvalue " + value + "\n")
                rc, out = self.run_audit()
                self.assertEqual(rc, 1, out)
                self.assertIn("hit.md:2: " + rule, out)

    def test_ids_with_names_fire(self):
        self.write("seed.json", '{"id": "u-' + "watch" + 'er"}\n')
        rc, out = self.run_audit()
        self.assertEqual(rc, 1)
        self.assertIn("owner-name", out)

    def test_windows_home_path_fires(self):
        self.write("x.txt", "C:\\" + "Users\\someone\\x\n")
        rc, out = self.run_audit()
        self.assertEqual(rc, 1)
        self.assertIn("home-path", out)

    def test_allowlist_exempts(self):
        self.write("hit.md", "Watch" + "er\n")
        self.write("tools/privacy-allow.txt", "# reviewed\nhit.md:owner-name\n")
        rc, out = self.run_audit()
        self.assertEqual(rc, 0, out)

    def test_json_output(self):
        self.write("hit.md", "AI" + "Tower\n")
        rc, out = self.run_audit("--json")
        self.assertEqual(rc, 1)
        hits = json.loads(out)
        self.assertEqual(hits, [{"path": "hit.md", "line": 1, "rule": "machine-name"}])

    def test_skipped_dirs(self):
        self.write("node_modules/x.js", "Watch" + "er\n")
        self.write("backend/vendor/x.go", "Watch" + "er\n")
        rc, out = self.run_audit()
        self.assertEqual(rc, 0, out)

    def test_binary_files_scanned(self):
        with open(os.path.join(self.root, "img.png"), "wb") as f:
            f.write(b"\x89PNG" + ("Watch" + "er").encode() + b"\xff\xfe")
        rc, out = self.run_audit()
        self.assertEqual(rc, 1, out)
        self.assertIn("owner-name", out)

    def test_database_fixture_scanned(self):
        with open(os.path.join(self.root, "fixture.db"), "wb") as f:
            f.write(b"SQLite format 3\x00\xff" + ("u-" + "watch" + "er").encode() + b"\x00")
        rc, out = self.run_audit()
        self.assertEqual(rc, 1, out)
        self.assertIn("owner-name", out)

    def test_missing_root_exits_two(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = pa.main(["--root", os.path.join(self.root, "missing")])
        self.assertEqual(rc, 2)

    def test_bad_flag_exits_two(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = pa.main(["--nope"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
