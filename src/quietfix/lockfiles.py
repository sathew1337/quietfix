"""Read dependency lockfiles and work out which package versions changed."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

Versions = dict[str, set[str]]   # package name -> every version the lockfile pins


@dataclass(frozen=True)
class Change:
    ecosystem: str          # "npm" or "pypi"
    name: str
    old: str
    new: str
    lockfile: str
    direct: bool = False


def kind_of(path: str) -> str | None:
    """Which parser handles this file, or None when it is not a supported lockfile."""
    base = path.rsplit("/", 1)[-1].lower()
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm-lock"
    if base in ("uv.lock", "poetry.lock"):
        return "toml-lock"
    if re.fullmatch(r"requirements[\w.-]*\.txt", base):
        return "requirements"
    return None


def ecosystem_of(kind: str) -> str:
    return "npm" if kind == "npm-lock" else "pypi"


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_npm_lock(text: str) -> Versions:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    found: Versions = {}
    packages = data.get("packages")
    if isinstance(packages, dict):                      # lockfileVersion 2 and 3
        for path, meta in packages.items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = meta.get("version")
            resolved = meta.get("resolved")
            if isinstance(resolved, str) and not resolved.startswith("https://registry.npmjs.org/"):
                continue    # git, file or private registry: not the package npmjs.org would serve
            if isinstance(version, str) and "node_modules/" in path:
                found.setdefault(name, set()).add(version)
        return found

    def walk(deps: dict) -> None:                       # lockfileVersion 1
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and re.match(r"\d", version):
                found.setdefault(name, set()).add(version)
            if isinstance(meta.get("dependencies"), dict):
                walk(meta["dependencies"])

    if isinstance(data.get("dependencies"), dict):
        walk(data["dependencies"])
    return found


_TOML_PACKAGE = re.compile(r'^\[\[package\]\]\s*$(.*?)(?=^\[\[|\Z)', re.M | re.S)


def parse_toml_lock(text: str) -> Versions:
    """uv.lock and poetry.lock: [[package]] tables with name and version keys."""
    found: Versions = {}
    for block in _TOML_PACKAGE.findall(text):
        head = block.split("\n[", 1)[0]     # stop at the first sub-table of this package
        name = re.search(r'^name\s*=\s*"([^"]+)"', head, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', head, re.M)
        local = re.search(r'^source\s*=\s*\{\s*(editable|virtual|path|directory|git|url)\b', head, re.M)
        if name and version and not local:     # only packages that come from a registry
            found.setdefault(_normalize_pypi(name.group(1)), set()).add(version.group(1))
    return found


_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)(?![A-Za-z0-9.!+_*-])")


def parse_requirements(text: str) -> Versions:
    found: Versions = {}
    for line in text.splitlines():
        match = _PIN.match(line)
        if match:
            found.setdefault(_normalize_pypi(match.group(1)), set()).add(match.group(2))
    return found


PARSERS = {"npm-lock": parse_npm_lock, "toml-lock": parse_toml_lock, "requirements": parse_requirements}


def changes(kind: str, old_text: str, new_text: str, lockfile: str,
            direct_names: set[str] | None = None) -> tuple[list[Change], list[str]]:
    """Packages whose pinned version moved. Second value: names too ambiguous to pair up."""
    parse = PARSERS[kind]
    old, new = parse(old_text), parse(new_text)
    ecosystem = ecosystem_of(kind)
    direct_names = direct_names or set()
    found: list[Change] = []
    unclear: list[str] = []
    for name in sorted(set(old) & set(new)):
        removed, added = old[name] - new[name], new[name] - old[name]
        if not removed and not added:
            continue
        if len(removed) == 1 and len(added) == 1:
            found.append(Change(ecosystem, name, next(iter(removed)), next(iter(added)), lockfile,
                                direct=name in direct_names))
        elif added:
            unclear.append(name)
    found.sort(key=lambda c: (not c.direct, c.name))
    return found, unclear


def direct_npm_names(package_json_text: str) -> set[str]:
    try:
        data = json.loads(package_json_text)
    except json.JSONDecodeError:
        return set()
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        if isinstance(data.get(key), dict):
            names |= set(data[key])
    return names
