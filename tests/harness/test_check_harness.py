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

    def test_every_required_file_is_enforced(self):
        for name in REQUIRED:
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.unlink()
                try:
                    self.assertIn(f"Missing or invalid required file: {name}", validate(self.root))
                finally:
                    path.write_bytes(original)

    def test_application_checks_and_decisions_are_required(self):
        for name in (
            ".github/workflows/ci.yml",
            "docs/DEVELOPMENT.md",
            "docs/adr/0001-backend-framework.md",
            "docs/adr/0002-application-stack-and-layout.md",
            "docs/adr/0003-authentication-and-user-isolation.md",
            "docs/adr/0004-intelligence-ingestion-engine.md",
            "docs/INGESTION.md",
        ):
            with self.subTest(name=name):
                self.assertIn(name, REQUIRED)
                if name.startswith("docs/"):
                    self.assertIn(name, AGENT_REFERENCES)

    def test_missing_development_guide_link(self):
        agents = self.root / "AGENTS.md"
        agents.write_text(
            agents.read_text(encoding="utf-8").replace("[context](docs/DEVELOPMENT.md)", ""),
            encoding="utf-8",
        )
        self.assertIn("AGENTS.md must link to docs/DEVELOPMENT.md", validate(self.root))

    def test_broken_local_link(self):
        agents = self.root / "AGENTS.md"
        with agents.open("a", encoding="utf-8") as handle:
            handle.write("\n[gone](docs/adr/0099-missing.md)")
        self.assertIn(
            "AGENTS.md links to a missing file: docs/adr/0099-missing.md", validate(self.root)
        )

    def test_external_links_and_anchors_are_not_checked_as_files(self):
        agents = self.root / "AGENTS.md"
        with agents.open("a", encoding="utf-8") as handle:
            handle.write(
                "\n[site](https://example.com/x.md) [top](#top)"
                " [mail](mailto:owner@example.com) [section](docs/MVP.md#p0)"
            )
        self.assertEqual(validate(self.root), [])


if __name__ == "__main__":
    unittest.main()
