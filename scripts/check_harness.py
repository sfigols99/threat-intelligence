"""Check the lightweight development harness without external dependencies."""

from pathlib import Path
import re
import sys

REQUIRED = (
    "AGENTS.md",
    "CLAUDE.md",
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "Makefile",
    ".gitignore",
    "docs/PRODUCT.md",
    "docs/MVP.md",
    "docs/ROADMAP.md",
    "docs/SECURITY-BOUNDARIES.md",
    "docs/DEVELOPMENT.md",
    "docs/INGESTION.md",
    "docs/adr/README.md",
    "docs/adr/0001-backend-framework.md",
    "docs/adr/0002-application-stack-and-layout.md",
    "docs/adr/0003-authentication-and-user-isolation.md",
    "docs/adr/0004-intelligence-ingestion-engine.md",
    ".harness/policies/development.md",
    ".harness/policies/security.md",
    ".harness/policies/testing.md",
    ".harness/workflows/feature.md",
    ".harness/workflows/bugfix.md",
    ".harness/workflows/review.md",
    ".github/pull_request_template.md",
    ".github/workflows/harness.yml",
    ".github/workflows/ci.yml",
    "scripts/check_harness.py",
    "tests/harness/test_check_harness.py",
)

AGENT_REFERENCES = tuple(
    name for name in REQUIRED
    if name.startswith(".harness/") or name.startswith("docs/adr/0") or name in (
        "docs/PRODUCT.md", "docs/MVP.md", "docs/ROADMAP.md",
        "docs/SECURITY-BOUNDARIES.md", "docs/DEVELOPMENT.md", "docs/INGESTION.md",
    )
)

# Markdown link targets: [text](target). External URLs and in-page anchors are skipped.
LINK_PATTERN = re.compile(r"\]\(([^)\s]+)\)")


def local_link_targets(markdown: str) -> list[str]:
    targets = []
    for target in LINK_PATTERN.findall(markdown):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith("#"):
            continue
        targets.append(target.split("#", 1)[0])
    return targets


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    contents: dict[str, str] = {}
    for name in REQUIRED:
        path = root / name
        try:
            if not path.is_file() or path.is_symlink():
                errors.append(f"Missing or invalid required file: {name}")
                continue
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            errors.append(f"Cannot read {name}: {exc}")
            continue
        if not content.strip():
            errors.append(f"Empty required file: {name}")
        contents[name] = content
    if "CLAUDE.md" in contents:
        if "@AGENTS.md" not in contents["CLAUDE.md"].splitlines():
            errors.append("CLAUDE.md must import @AGENTS.md")
    if "AGENTS.md" in contents:
        for name in AGENT_REFERENCES:
            if f"]({name})" not in contents["AGENTS.md"]:
                errors.append(f"AGENTS.md must link to {name}")
        for target in local_link_targets(contents["AGENTS.md"]):
            if not (root / target).is_file():
                errors.append(f"AGENTS.md links to a missing file: {target}")
    return errors


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    errors = validate(root)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Harness structure valid ({len(REQUIRED)} required files).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
