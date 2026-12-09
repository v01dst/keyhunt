import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import keyhunt
from keyhunt import scan_file, scan_text, scan_tree

FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"      # AWS documentation example key (not real)
FAKE_GITHUB = "ghp_" + "a" * 36        # fabricated pattern-shaped string


class TestKeyhunt(unittest.TestCase):
    def test_scan_text_detects_kinds(self):
        findings = scan_text(f"key = {FAKE_AWS}\n", path="cfg.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, "aws-access-key-id")
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual((findings[0].line, findings[0].col), (1, 7))

    def test_preview_never_contains_full_secret(self):
        findings = scan_text(f"token {FAKE_GITHUB}\n")
        self.assertTrue(findings)
        for f in findings:
            self.assertNotIn(FAKE_GITHUB, f.preview)
            self.assertNotIn("aaaa", f.preview[5:])

    def test_context_line_is_masked(self):
        findings = scan_text(f"key = '{FAKE_AWS}' other={FAKE_GITHUB}\n")
        self.assertTrue(findings)
        for f in findings:
            self.assertNotIn(FAKE_AWS, f.line_preview)
            self.assertNotIn(FAKE_GITHUB, f.line_preview)

    def test_private_key_header(self):
        findings = scan_text("-----BEGIN RSA PRIVATE KEY-----\n")
        self.assertEqual([f.kind for f in findings], ["private-key"])

    def test_generic_assignment_warning(self):
        findings = scan_text('password = "correcthorsebattery"\n')
        kinds = [f.kind for f in findings]
        self.assertIn("generic-secret-assignment", kinds)

    def test_allow_marker_suppresses_line(self):
        findings = scan_text(f"{FAKE_AWS}  # keyhunt:allow fixture\n")
        self.assertEqual(findings, [])

    def test_clean_text(self):
        self.assertEqual(scan_text("nothing secret here, just prose.\n"), [])

    def test_scan_tree_skips_git_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f'KEY = "{FAKE_AWS}"\n', encoding="utf-8")
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text(f"x {FAKE_GITHUB}\n", encoding="utf-8")
            (root / "blob.png").write_bytes(FAKE_AWS.encode())
            findings = scan_tree(root)
            paths = [f.path for f in findings]
            self.assertEqual(len(findings), 1)
            self.assertTrue(paths[0].endswith("app.py"))

    def test_exclude_glob(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.md").write_text(FAKE_AWS, encoding="utf-8")
            (root / "b.py").write_text(FAKE_AWS, encoding="utf-8")
            findings = scan_tree(root, exclude=["*.md"])
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].path.endswith("b.py"))

    def test_scan_file_binary_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            img = root / "x.png"
            img.write_bytes(b"\x89PNG" + FAKE_AWS.encode())
            self.assertEqual(scan_file(img), [])

    def test_cli_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "dirty.txt"
            dirty.write_text(FAKE_AWS + "\n", encoding="utf-8")
            clean = root / "clean.txt"
            clean.write_text("hello\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(keyhunt.main([str(clean)]), 0)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(keyhunt.main([str(dirty)]), 1)
            self.assertIn("aws-access-key-id", out.getvalue())
            self.assertNotIn(FAKE_AWS, out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(keyhunt.main(["--json", str(dirty)]), 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload[0]["kind"], "aws-access-key-id")
            self.assertEqual(keyhunt.main([str(root / "nope")]), 2)


if __name__ == "__main__":
    unittest.main()
