"""quietfix command line."""
from __future__ import annotations

import argparse
import json
import sys

import anthropic

from . import __version__, diffing, fetch, pr, review

EXIT_FIX_FOUND = 3


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="quietfix",
        description="Does this update quietly fix a security bug? Reads the code diff between two releases.",
    )
    p.add_argument("--version", action="version", version=f"quietfix {__version__}")
    sub = p.add_subparsers(dest="source", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--json", action="store_true", help="print the result as JSON")
        sp.add_argument("--dry-run", action="store_true", help="build the diff and show its size, call no model")
        sp.add_argument("--model", default=review.DEFAULT_MODEL, help=f"Claude model (default {review.DEFAULT_MODEL})")
        sp.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
        sp.add_argument("--exit-code", action="store_true", help=f"exit with {EXIT_FIX_FOUND} when a security fix is found")

    for name, what, example in (
        ("wp", "WordPress.org plugin", "quietfix wp contact-form-7 5.9.7 5.9.8"),
        ("npm", "npm package", "quietfix npm minimist 1.2.5 1.2.6"),
        ("pypi", "PyPI package", "quietfix pypi requests 2.31.0 2.32.0"),
    ):
        sp = sub.add_parser(name, help=f"compare two releases of a {what}", epilog=f"example: {example}")
        sp.add_argument("package")
        sp.add_argument("old")
        sp.add_argument("new")
        common(sp)

    sp = sub.add_parser("diff", help="compare two local folders or archives (.zip, .tar.gz, .whl)")
    sp.add_argument("old")
    sp.add_argument("new")
    sp.add_argument("--changelog", help="file with the changelog entry of the newer release")
    common(sp)

    sp = sub.add_parser(
        "pr", help="review every dependency update between two git commits (lockfile changes)",
        epilog="example: quietfix pr --base origin/main --markdown report.md",
    )
    sp.add_argument("--base", required=True, help="git commit or ref before the update")
    sp.add_argument("--head", default="HEAD", help="git commit or ref after the update (default HEAD)")
    sp.add_argument("--repo", default=".", help="path to the git repository (default: current folder)")
    sp.add_argument("--max-packages", type=int, default=pr.DEFAULT_MAX_PACKAGES,
                    help=f"review at most this many packages (default {pr.DEFAULT_MAX_PACKAGES})")
    sp.add_argument("--max-chars", type=int, default=pr.DEFAULT_MAX_CHARS,
                    help="skip a package whose diff is larger than this many characters")
    sp.add_argument("--markdown", metavar="FILE", help="also write the report as Markdown to FILE")
    common(sp)
    return p


def _load(args: argparse.Namespace) -> tuple[fetch.Release, fetch.Release, str, str | None, bool]:
    """Return old release, new release, kind for the prompt, changelog (None = not available), skip_bundles."""
    if args.source == "wp":
        old, new = fetch.wordpress(args.package, args.old), fetch.wordpress(args.package, args.new)
        return old, new, "WordPress plugin", fetch.wordpress_changelog(args.package, args.new), True
    if args.source == "npm":
        return fetch.npm(args.package, args.old), fetch.npm(args.package, args.new), "npm package", None, False
    if args.source == "pypi":
        return fetch.pypi(args.package, args.old), fetch.pypi(args.package, args.new), "Python package", None, False
    changelog = None
    if args.changelog:
        with open(args.changelog, encoding="utf-8", errors="replace") as handle:
            changelog = handle.read()
    return fetch.read_local(args.old), fetch.read_local(args.new), "software package", changelog, False


def _urgency(attacker: str) -> str:
    low = attacker.lower()
    if any(w in low for w in ("unauth", "anyone", "visitor", "remote", "logged-out", "anonymous")):
        return "high: reachable without an account"
    if any(w in low for w in ("admin", "editor", "manage_options")):
        return "low: needs a privileged account"
    return "medium: needs some account or a prepared input"


def _print_text(result: dict) -> None:
    print(f"{result['old']}  ->  {result['new']}")
    print(f"changed code files: {result['changed_files']}, diff {result['diff_chars']} chars in {result['chunks']} part(s)")
    if result["not_reviewed"]:
        shown = ", ".join(result["not_reviewed"][:5])
        more = f" and {len(result['not_reviewed']) - 5} more" if len(result["not_reviewed"]) > 5 else ""
        print(f"not reviewed: {shown}{more}")
    if result.get("dry_run"):
        return
    print()
    if not result["security_fix"]:
        print(f"No security fix found (confidence {result['confidence']:.2f}).")
    else:
        print(f"SECURITY FIX FOUND (confidence {result['confidence']:.2f})")
        for f in result["findings"]:
            print(f"  class:    {f['vulnerability_class']}")
            print(f"  attacker: {f['attacker']}")
            print(f"  urgency:  {_urgency(f['attacker'])}")
            print(f"  where:    {f['location']}")
            print(f"  what:     {f['summary']}")
            print()
        label = {
            "yes": "yes, the changelog says so",
            "vaguely": "only vaguely",
            "no": "NO, the changelog does not mention it",
            "no changelog": "there is no changelog entry for this release",
            "unknown": "not checked (no changelog available for this source)",
        }[result["disclosed"]]
        print(f"disclosed in changelog: {label}")
        if result["disclosure_quote"]:
            print(f"  changelog: \"{result['disclosure_quote']}\"")
    cost = f", about ${result['cost_usd']:.2f}" if result["cost_usd"] is not None else ""
    print(f"\n{result['input_tokens']} input / {result['output_tokens']} output tokens{cost}")
    print("This is a model's reading of a diff, not a verified vulnerability report.")


def _api_error(exc: Exception) -> str:
    if isinstance(exc, anthropic.AuthenticationError):
        return "no valid Claude API credentials. Run `ant auth login` or set ANTHROPIC_API_KEY."
    if isinstance(exc, anthropic.RateLimitError):
        return "rate limited by the API, try again later"
    if isinstance(exc, anthropic.APIStatusError):
        return f"API error {exc.status_code}: {exc.message}"
    return "could not reach the Claude API"


def _run_pr(args: argparse.Namespace) -> int:
    try:
        changes, notes = pr.changed_packages(args.repo, args.base, args.head)
    except pr.GitError as exc:
        print(f"quietfix: {exc}", file=sys.stderr)
        return 2
    try:
        outcomes = pr.review_changes(changes, args.max_packages, args.max_chars, args.dry_run,
                                     model=args.model, effort=args.effort)
    except (anthropic.APIStatusError, anthropic.APIConnectionError) as exc:
        print(f"quietfix: {_api_error(exc)}", file=sys.stderr)
        return 2
    fixes = sum(1 for o in outcomes if o.status == "fix")
    reviewed = sum(1 for o in outcomes if o.status in ("fix", "clean"))
    report = pr.markdown(outcomes, notes, args.dry_run) if outcomes else ""
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(report)
    if args.json:
        print(json.dumps({
            "changed_packages": len(outcomes), "reviewed": reviewed, "security_fixes": fixes, "notes": notes,
            "packages": [{
                "ecosystem": o.change.ecosystem, "name": o.change.name, "old": o.change.old, "new": o.change.new,
                "lockfile": o.change.lockfile, "direct": o.change.direct, "status": o.status, "detail": o.detail,
                "findings": o.review.findings if o.review else [],
            } for o in outcomes],
        }, indent=2))
    elif outcomes:
        print(report)
    else:
        print("No dependency version changes found in supported lockfiles.")
    return EXIT_FIX_FOUND if (args.exit_code and fixes) else 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.source == "pr":
        return _run_pr(args)
    try:
        old, new, kind, changelog, skip_bundles = _load(args)
    except fetch.FetchError as exc:
        print(f"quietfix: {exc}", file=sys.stderr)
        return 2
    diff = diffing.build(old, new, skip_bundles=skip_bundles)
    result: dict = {
        "old": old.label, "new": new.label,
        "changed_files": len(diff.changed), "diff_chars": diff.chars, "chunks": len(diff.chunks),
        "not_reviewed": diff.not_reviewed,
    }
    if args.dry_run or not diff.chunks:
        result["dry_run"] = True
        if not diff.chunks and not args.dry_run:
            print("quietfix: no code changes to review between these releases", file=sys.stderr)
        print(json.dumps(result, indent=2)) if args.json else _print_text(result)
        return 0

    try:
        r = review.review_diff(diff.chunks, kind, changelog, model=args.model, effort=args.effort)
    except review.Refused as exc:
        print(f"quietfix: {exc}", file=sys.stderr)
        return 2
    except (anthropic.APIStatusError, anthropic.APIConnectionError) as exc:
        print(f"quietfix: {_api_error(exc)}", file=sys.stderr)
        return 2

    result.update({
        "security_fix": r.security_fix, "confidence": r.confidence, "findings": r.findings,
        "disclosed": r.disclosed, "disclosure_quote": r.disclosure_quote,
        "model": r.model, "served_by": sorted(r.served_by),
        "input_tokens": r.input_tokens, "output_tokens": r.output_tokens, "cost_usd": r.cost_usd,
    })
    print(json.dumps(result, indent=2)) if args.json else _print_text(result)
    return EXIT_FIX_FOUND if (args.exit_code and r.security_fix) else 0


if __name__ == "__main__":
    sys.exit(main())
