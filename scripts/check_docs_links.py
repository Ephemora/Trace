#!/usr/bin/env python3
"""Check local Markdown links without contacting external URLs.

The release checklist is intentionally excluded: it is a review artifact, not
an active documentation page. Historical marketing files are included so their
links remain valid even when their contents are archived.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def documents() -> list[Path]:
    files = [ROOT / name for name in ("README.md", "SUPPORT.md", "CONTRIBUTING.md", "CHANGELOG.md")]
    files.extend(path for path in (ROOT / "docs").rglob("*.md") if path.name != "RELEASE_CHECKLIST.md")
    files.extend((ROOT / "marketing").rglob("*.md"))
    return sorted(path for path in files if path.is_file())


def main() -> int:
    errors: list[str] = []
    checked = 0
    for document in documents():
        text = document.read_text(encoding="utf-8")
        for match in LINK.finditer(text):
            raw = match.group(1).strip()
            # Markdown titles are not used by this repository's links; accepting
            # them here keeps the guard useful for future edits.
            if raw.startswith("<") and ">" in raw:
                raw = raw[1 : raw.index(">")]
            else:
                raw = raw.split()[0] if raw else ""
            raw = raw.split("#", 1)[0].split("?", 1)[0]
            if not raw or raw.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            checked += 1
            target = (document.parent / unquote(raw)).resolve()
            try:
                target.relative_to(ROOT.resolve())
            except ValueError:
                errors.append(f"{document.relative_to(ROOT)}: link leaves repository: {raw}")
                continue
            if not target.exists():
                line = text[: match.start()].count("\n") + 1
                errors.append(f"{document.relative_to(ROOT)}:{line}: missing local target {raw}")
    if errors:
        for error in errors:
            print(f"FAIL {error}", file=sys.stderr)
        return 1
    print(f"OK documentation links: {checked} local links checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
