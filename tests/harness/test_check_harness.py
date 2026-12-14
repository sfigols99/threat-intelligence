"""Regression tests for the harness structure validator."""

from pathlib import Path
import tempfile
import unittest

from scripts.check_harness import AGENT_REFERENCES, REQUIRED, validate


class HarnessValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in REQUIRED:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture\n", encoding="utf-8")
        (self.root / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
        (self.root / "AGENTS.md").write_text(
            "\n".join(f"[context]({name})" for name in AGENT_REFERENCES),
            encoding="utf-8",
        )

    def test_valid_harness(self):
        self.assertEqual(validate(self.root), [])

    def test_missing_file(self):
        (self.root / "docs/MVP.md").unlink()
        self.assertIn("Missing or invalid required file: docs/MVP.md", validate(self.root))

    def test_empty_file(self):
        (self.root / "LICENSE").write_text(" ", encoding="utf-8")
        self.assertIn("Empty required file: LICENSE", validate(self.root))

    def test_missing_claude_import(self):
        (self.root / "CLAUDE.md").write_text("No import", encoding="utf-8")
        self.assertIn("CLAUDE.md must import @AGENTS.md", validate(self.root))

    def test_missing_agent_reference(self):
        (self.root / "AGENTS.md").write_text("No links", encoding="utf-8")
        self.assertIn("AGENTS.md must link to docs/MVP.md", validate(self.root))


if __name__ == "__main__":
    unittest.main()
