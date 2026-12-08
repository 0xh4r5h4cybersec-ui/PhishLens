"""Check required project documentation and local Markdown link targets."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_DOCS = (
    "README.md",
    "SECURITY.md",
    "docs/architecture.md",
    "docs/dashboard.md",
    "docs/detection_logic.md",
    "docs/email_detection_logic.md",
    "docs/attachment_detection_logic.md",
    "docs/risk_scoring.md",
    "docs/threat_intelligence.md",
    "docs/analysis_history.md",
    "docs/report_generation.md",
    "docs/implementation_roadmap.md",
    "docs/deployment.md",
)
MARKDOWN_LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


def _local_target(markdown_file: Path, raw_target: str) -> Path | None:
    target = raw_target.strip().split(maxsplit=1)[0].strip("<>")
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or not parsed.path:
        return None
    return (markdown_file.parent / unquote(parsed.path)).resolve()


def check_docs(root: Path = ROOT) -> list[str]:
    errors = [f"Missing required documentation: {path}" for path in REQUIRED_DOCS if not (root / path).is_file()]
    for markdown_file in sorted((*root.glob("*.md"), *root.glob("docs/**/*.md"))):
        source = markdown_file.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK.finditer(source):
            target = _local_target(markdown_file, match.group(1))
            if target is not None and not target.is_file() and not target.is_dir():
                relative_source = markdown_file.relative_to(root)
                relative_target = target.relative_to(root) if target.is_relative_to(root) else target
                errors.append(f"{relative_source}: broken local link target {relative_target}")
    return errors


def main() -> int:
    errors = check_docs()
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print("Documentation files and local Markdown links are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
