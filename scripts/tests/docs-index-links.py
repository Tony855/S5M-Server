#!/usr/bin/env python3
"""Validate internal links in the repository's documentation entry points."""
from pathlib import Path
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    "README.md",
    "docs/README.md",
    "docs/deployment/DEPLOYMENT_GUIDE_CN.md",
    "docs/deployment/INSTALL_DEPLOY_RUNBOOK_CN.md",
)


def links_without_code_fences(text):
    in_fence = False
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(chr(96) * 3) or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        cursor = 0
        while True:
            start = line.find("](", cursor)
            if start < 0:
                break
            end = line.find(")", start + 2)
            if end < 0:
                break
            yield line[start + 2:end]
            cursor = end + 1


errors = []
checked = 0
for source in SOURCES:
    file_path = ROOT / source
    if not file_path.is_file():
        errors.append(f"{source}: required documentation entry is missing")
        continue
    for raw in links_without_code_fences(file_path.read_text(encoding="utf-8")):
        target = raw.strip().split()[0].strip("<>")
        if not target or target.startswith(("#", "http://", "https://", "mailto:", "tel:")):
            continue
        path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
        if not path_part:
            continue
        checked += 1
        resolved = (file_path.parent / path_part).resolve()
        if ROOT not in resolved.parents and resolved != ROOT:
            errors.append(f"{source}: link escapes repository: {target}")
        elif not resolved.exists():
            errors.append(f"{source}: broken internal link: {target}")

if errors:
    print(*errors, sep=chr(10), file=sys.stderr)
    raise SystemExit(1)

print(f"Documentation entry links verified: {checked} internal links across {len(SOURCES)} files.")
