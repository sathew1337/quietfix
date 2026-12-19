"""Turn two releases into a source diff, split into chunks a model can read."""
from __future__ import annotations

import difflib
from dataclasses import dataclass, field

from .fetch import Release

CODE_SUFFIXES = (
    ".php", ".inc", ".phtml", ".module",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue",
    ".py", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".c", ".h", ".cc", ".cpp",
    ".sh", ".sql",
)
MANIFESTS = ("package.json", "composer.json", "setup.py", "setup.cfg", "pyproject.toml")
SKIPPED_DIRS = ("vendor", "node_modules", "languages", "lang", "locale",
                "test", "tests", "__tests__", "spec", "docs", "examples", ".git")
# WordPress plugins ship bundled front-end code here; npm and PyPI packages ship their real code here.
BUNDLE_DIRS = ("dist", "build")
SKIPPED_ENDINGS = (".min.js", ".d.ts", ".map", ".lock", ".dist-info/metadata", ".dist-info/record")
MAX_LINE = 2000           # longer lines mean minified or generated code
CHUNK_CHARS = 200_000     # about 60k tokens
HARD_FILE_CHARS = 600_000  # a single-file diff above this is not sent


@dataclass
class Diff:
    chunks: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    not_reviewed: list[str] = field(default_factory=list)   # changed, but left out, with reason
    chars: int = 0


def is_code(path: str, skip_bundles: bool = False) -> bool:
    low = path.lower()
    parts = low.split("/")
    skipped = SKIPPED_DIRS + BUNDLE_DIRS if skip_bundles else SKIPPED_DIRS
    if any(p in skipped for p in parts[:-1]):
        return False
    if low.endswith(SKIPPED_ENDINGS):
        return False
    return low.endswith(CODE_SUFFIXES) or parts[-1] in MANIFESTS


def _lines(content: bytes) -> list[str] | None:
    lines = content.decode("utf-8", "replace").splitlines()
    if any(len(line) > MAX_LINE for line in lines):
        return None
    return lines


def build(old: Release, new: Release, chunk_chars: int = CHUNK_CHARS, context: int = 12,
          skip_bundles: bool = False) -> Diff:
    result = Diff()
    per_file: list[tuple[str, str]] = []
    oversized = set(old.oversized) | set(new.oversized)

    for path in sorted(p for p in oversized if is_code(p, skip_bundles)):
        result.not_reviewed.append(f"{path} (file too large)")

    for path in sorted((set(old.files) | set(new.files)) - oversized):
        if not is_code(path, skip_bundles):
            continue
        a, b = old.files.get(path), new.files.get(path)
        if a == b:
            continue
        la = _lines(a) if a is not None else []
        lb = _lines(b) if b is not None else []
        if la is None or lb is None:
            result.not_reviewed.append(f"{path} (minified or generated)")
            continue
        text = "\n".join(difflib.unified_diff(la, lb, "a/" + path, "b/" + path, n=context, lineterm=""))
        if not text:
            continue
        if len(text) > HARD_FILE_CHARS:
            result.not_reviewed.append(f"{path} (diff too large)")
            continue
        result.changed.append(path)
        per_file.append((path, text))

    current: list[str] = []
    size = 0
    for _, text in per_file:
        if current and size + len(text) > chunk_chars:
            result.chunks.append("\n".join(current))
            current, size = [], 0
        current.append(text)
        size += len(text) + 1
    if current:
        result.chunks.append("\n".join(current))
    result.chars = sum(len(c) for c in result.chunks)
    return result
