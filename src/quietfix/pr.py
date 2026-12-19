"""Review the dependency updates between two git commits and write a Markdown report."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

from . import diffing, fetch, lockfiles, review

MARKER = "<!-- quietfix -->"
DEFAULT_MAX_PACKAGES = 10
DEFAULT_MAX_CHARS = 800_000     # per package; larger diffs are listed, not sent


class GitError(Exception):
    pass


def _git(args: list[str], repo: str) -> str:
    try:
        done = subprocess.run(["git", *args], cwd=repo, capture_output=True, check=True)
    except FileNotFoundError as exc:
        raise GitError("git is not installed") from exc
    except subprocess.CalledProcessError as exc:
        raise GitError(exc.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed") from exc
    return done.stdout.decode("utf-8", "replace")


def _show(repo: str, ref: str, path: str) -> str | None:
    try:
        return _git(["show", f"{ref}:{path}"], repo)
    except GitError:
        return None     # the file does not exist at that commit


def changed_packages(repo: str, base: str, head: str) -> tuple[list[lockfiles.Change], list[str]]:
    """Version changes in every supported lockfile touched between base and head."""
    found: list[lockfiles.Change] = []
    notes: list[str] = []
    seen: set[tuple[str, str, str, str]] = set()
    for path in _git(["diff", "--name-only", base, head], repo).splitlines():
        kind = lockfiles.kind_of(path)
        if not kind:
            continue
        old_text, new_text = _show(repo, base, path), _show(repo, head, path)
        if old_text is None or new_text is None:
            continue    # lockfile added or deleted: nothing to compare
        direct: set[str] = set()
        if kind == "npm-lock":
            folder = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
            manifest = _show(repo, head, folder + "package.json")
            direct = lockfiles.direct_npm_names(manifest) if manifest else set()
        changes, unclear = lockfiles.changes(kind, old_text, new_text, path, direct)
        for name in unclear:
            notes.append(f"{name} ({path}): several versions changed at once, not reviewed")
        for change in changes:
            key = (change.ecosystem, change.name, change.old, change.new)
            if key not in seen:
                seen.add(key)
                found.append(change)
    found.sort(key=lambda c: (not c.direct, c.ecosystem, c.name))
    return found, notes


@dataclass
class Outcome:
    change: lockfiles.Change
    status: str                         # "fix", "clean", "skipped", "dry"
    detail: str = ""                    # reason for a skip, or size for a dry run
    review: review.Review | None = None
    not_reviewed: list[str] = field(default_factory=list)


def _load(change: lockfiles.Change) -> tuple[fetch.Release, fetch.Release, str]:
    if change.ecosystem == "npm":
        return fetch.npm(change.name, change.old), fetch.npm(change.name, change.new), "npm package"
    return fetch.pypi(change.name, change.old), fetch.pypi(change.name, change.new), "Python package"


def review_changes(changes: list[lockfiles.Change], max_packages: int = DEFAULT_MAX_PACKAGES,
                   max_chars: int = DEFAULT_MAX_CHARS, dry_run: bool = False,
                   model: str = review.DEFAULT_MODEL, effort: str = "high") -> list[Outcome]:
    outcomes: list[Outcome] = []
    for index, change in enumerate(changes):
        if index >= max_packages:
            outcomes.append(Outcome(change, "skipped", "over the package limit for one run"))
            continue
        try:
            old, new, kind = _load(change)
        except fetch.FetchError as exc:
            outcomes.append(Outcome(change, "skipped", str(exc)))
            continue
        diff = diffing.build(old, new)
        if not diff.chunks:
            reason = "only minified or generated code changed" if diff.not_reviewed else "no code changes"
            outcomes.append(Outcome(change, "skipped", reason, not_reviewed=diff.not_reviewed))
            continue
        if diff.chars > max_chars:
            outcomes.append(Outcome(change, "skipped", f"diff too large ({diff.chars} characters)"))
            continue
        if dry_run:
            outcomes.append(Outcome(change, "dry", f"{len(diff.changed)} files, {diff.chars} characters",
                                    not_reviewed=diff.not_reviewed))
            continue
        try:
            result = review.review_diff(diff.chunks, kind, None, model=model, effort=effort)
        except review.Refused:
            outcomes.append(Outcome(change, "skipped", "the model declined to review this diff"))
            continue
        outcomes.append(Outcome(change, "fix" if result.security_fix else "clean", review=result,
                                not_reviewed=diff.not_reviewed))
    return outcomes


# --- report ---------------------------------------------------------------

def safe(text: str) -> str:
    """Model and registry text goes into a pull request comment: keep it inert.

    No mentions, no HTML, no links, no table breaks.
    """
    text = str(text).replace("\r", " ").replace("\n", " ")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"(?i)\b(https?|ftp)://", lambda m: m.group(1) + "[:]//", text)
    text = re.sub(r"(?i)\bwww\.", "www[.]", text)
    text = text.replace("](", "] (").replace("@", "@\u200b").replace("|", "\\|").replace("`", "'")
    return text.strip()


def markdown(outcomes: list[Outcome], notes: list[str], dry_run: bool = False) -> str:
    fixes = [o for o in outcomes if o.status == "fix"]
    reviewed = [o for o in outcomes if o.status in ("fix", "clean")]
    lines = [MARKER]
    if dry_run:
        lines.append("### quietfix dry run")
    elif fixes:
        count = len(fixes)
        lines.append(f"### quietfix: {count} update{'s' if count != 1 else ''} in this pull request "
                     f"look{'' if count != 1 else 's'} like a security fix")
    else:
        lines.append("### quietfix: no security fixes found in these updates")
    lines += ["", "| Package | Update | Result |", "|---|---|---|"]
    for o in outcomes:
        c = o.change
        package = f"{safe(c.name)} ({c.ecosystem}{', direct' if c.direct else ''})"
        update = f"{safe(c.old)} → {safe(c.new)}"
        if o.status == "fix":
            classes = "; ".join(safe(f["vulnerability_class"]) for f in o.review.findings)
            result = f"**security fix**: {classes} (confidence {o.review.confidence:.2f})"
        elif o.status == "clean":
            result = f"no security fix found (confidence {o.review.confidence:.2f})"
        elif o.status == "dry":
            result = f"would review {safe(o.detail)}"
        else:
            result = f"not reviewed: {safe(o.detail)}"
        lines.append(f"| {package} | {update} | {result} |")

    for o in fixes:
        lines += ["", f"#### {safe(o.change.name)} {safe(o.change.old)} → {safe(o.change.new)}"]
        for f in o.review.findings:
            lines += [
                f"- Class: {safe(f['vulnerability_class'])}",
                f"- Who could reach it: {safe(f['attacker'])}",
                f"- Where: {safe(f['location'])}",
                f"- What changed: {safe(f['summary'])}",
            ]
        if o.not_reviewed:
            lines.append(f"- Not covered: {len(o.not_reviewed)} changed file(s) were minified, generated or too large")

    for note in notes:
        lines += ["", f"Note: {safe(note)}"]
    lines.append("")
    if reviewed:
        tokens_in = sum(o.review.input_tokens for o in reviewed)
        tokens_out = sum(o.review.output_tokens for o in reviewed)
        costs = [o.review.cost_usd for o in reviewed]
        cost = f", about ${sum(costs):.2f}" if all(c is not None for c in costs) else ""
        lines.append(f"<sub>{len(reviewed)} of {len(outcomes)} changed packages reviewed by "
                     f"[quietfix](https://github.com/sathew1337/quietfix), {tokens_in} input and "
                     f"{tokens_out} output tokens{cost}. This is a model's reading of the code diff "
                     f"between the two releases, not a verified vulnerability report.</sub>")
    else:
        lines.append("<sub>[quietfix](https://github.com/sathew1337/quietfix) reads the code diff "
                     "between two releases of each updated package.</sub>")
    return "\n".join(lines) + "\n"
