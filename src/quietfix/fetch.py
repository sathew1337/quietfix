"""Download two releases of a package and read their files in memory.

Nothing from an archive is written to disk or executed.
"""
from __future__ import annotations

import html
import io
import json
import re
import tarfile
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

USER_AGENT = "quietfix/0.1"
MAX_ARCHIVE = 40 * 1024 * 1024      # bytes downloaded per release
MAX_FILE = 400_000                  # bytes per file kept for diffing
MAX_UNPACKED = 300 * 1024 * 1024    # total bytes read from one archive


class FetchError(Exception):
    pass


@dataclass
class Release:
    label: str
    files: dict[str, bytes]     # relative path -> content, only files up to MAX_FILE
    oversized: list[str]        # paths skipped for size


def _get(url: str, limit: int = MAX_ARCHIVE) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(limit + 1)
    except Exception as exc:  # urllib raises several unrelated types
        raise FetchError(f"could not download {url}: {exc}") from exc
    if len(data) > limit:
        raise FetchError(f"{url} is larger than {limit // (1024 * 1024)} MB")
    return data


def _get_json(url: str) -> dict:
    try:
        return json.loads(_get(url, 20 * 1024 * 1024).decode("utf-8", "replace"))
    except json.JSONDecodeError as exc:
        raise FetchError(f"{url} did not return JSON") from exc


def _strip_common_top(files: dict[str, bytes], oversized: list[str]) -> tuple[dict[str, bytes], list[str]]:
    """Releases unpack into a versioned top folder (pkg-1.0/). Drop it so paths line up."""
    names = list(files) + oversized
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    if len(tops) == 1 and all("/" in n for n in names):
        cut = len(next(iter(tops))) + 1
        return {n[cut:]: c for n, c in files.items()}, [n[cut:] for n in oversized]
    return files, oversized


def read_archive(data: bytes, label: str) -> Release:
    files: dict[str, bytes] = {}
    oversized: list[str] = []
    total = 0
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                if info.file_size > MAX_FILE:
                    oversized.append(info.filename)
                    continue
                total += info.file_size
                if total > MAX_UNPACKED:
                    raise FetchError(f"{label}: archive unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB")
                files[info.filename] = z.read(info)
    else:
        try:
            tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except tarfile.TarError as exc:
            raise FetchError(f"{label}: not a zip or tar archive") from exc
        with tar:
            for member in tar:
                if not member.isfile():
                    continue  # links and devices are never followed
                if member.size > MAX_FILE:
                    oversized.append(member.name)
                    continue
                total += member.size
                if total > MAX_UNPACKED:
                    raise FetchError(f"{label}: archive unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB")
                handle = tar.extractfile(member)
                if handle is not None:
                    files[member.name] = handle.read()
    files, oversized = _strip_common_top(files, oversized)
    return Release(label, files, oversized)


def read_local(path: str) -> Release:
    p = Path(path)
    if p.is_dir():
        files, oversized = {}, []
        for f in sorted(p.rglob("*")):
            if f.is_symlink() or not f.is_file():
                continue
            rel = f.relative_to(p).as_posix()
            if f.stat().st_size > MAX_FILE:
                oversized.append(rel)
            else:
                files[rel] = f.read_bytes()
        return Release(str(p), files, oversized)
    if p.is_file():
        return read_archive(p.read_bytes(), str(p))
    raise FetchError(f"{path} is not a file or directory")


# --- registries -----------------------------------------------------------

def wordpress(slug: str, version: str) -> Release:
    if not re.fullmatch(r"[a-z0-9-]+", slug):
        raise FetchError(f"'{slug}' is not a WordPress.org plugin slug")
    url = f"https://downloads.wordpress.org/plugin/{slug}.{urllib.parse.quote(version)}.zip"
    return read_archive(_get(url), f"{slug} {version}")


def wordpress_changelog(slug: str, version: str) -> str:
    query = urllib.parse.urlencode({"action": "plugin_information", "slug": slug, "fields[sections]": 1})
    try:
        info = _get_json("https://api.wordpress.org/plugins/info/1.2/?" + query)
    except FetchError:
        return ""
    return changelog_entry((info.get("sections") or {}).get("changelog", ""), version)


def changelog_entry(changelog_html: str, version: str) -> str:
    """Pick the entry for one version out of a readme changelog section."""
    text = html.unescape(re.sub(r"<[^>]+>", "\n", changelog_html or ""))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    heading = re.compile(r"(^|[^\d.])" + re.escape(version) + r"($|[^\d.])")
    any_heading = re.compile(r"^=?\s*v?\d+(\.\d+)+")
    for i, line in enumerate(lines):
        if heading.search(line) and len(line) < 60:
            entry = []
            for nxt in lines[i + 1:]:
                if any_heading.match(nxt) and len(nxt) < 60:
                    break
                entry.append(nxt)
            return "\n".join(entry)[:4000]
    return ""


def npm(package: str, version: str) -> Release:
    name = urllib.parse.quote(package, safe="@")
    meta = _get_json(f"https://registry.npmjs.org/{name}/{urllib.parse.quote(version)}")
    tarball = (meta.get("dist") or {}).get("tarball")
    if not tarball or not tarball.startswith("https://registry.npmjs.org/"):
        raise FetchError(f"npm has no tarball for {package}@{version}")
    return read_archive(_get(tarball), f"{package}@{version}")


def pypi(package: str, version: str) -> Release:
    meta = _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/{urllib.parse.quote(version)}/json")
    urls = meta.get("urls") or []
    chosen = next((u for u in urls if u.get("packagetype") == "sdist"), None)
    chosen = chosen or next((u for u in urls if u.get("filename", "").endswith("-none-any.whl")), None)
    if not chosen or not chosen.get("url", "").startswith("https://files.pythonhosted.org/"):
        raise FetchError(f"PyPI has no source archive or pure-Python wheel for {package}=={version}")
    return read_archive(_get(chosen["url"]), f"{package}=={version}")
