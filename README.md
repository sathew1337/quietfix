# quietfix

Changelogs say "minor fixes" and "compatibility with the latest release". Sometimes the code under that line adds a missing permission check or escapes an output that was injectable. If you maintain sites or dependencies, that difference decides whether the update can wait until next month.

quietfix downloads two releases of a package, diffs the source, and asks Claude one question: does the newer release close a security hole that the older one had? For WordPress plugins it then compares the answer with the changelog entry and tells you whether the fix was announced.

```
$ quietfix npm minimist 1.2.5 1.2.6
minimist@1.2.5  ->  minimist@1.2.6
changed code files: 2, diff 2172 chars in 1 part(s)

SECURITY FIX FOUND (confidence 0.97)
  class:    prototype pollution
  attacker: anyone who controls the command-line arguments or argument array passed to minimist
  urgency:  high: reachable without an account
  where:    index.js setKey / isConstructorOrProto
  what:     setKey only blocked the '__proto__' key. Dotted option names such as
            'constructor.prototype.x' could still walk through obj.constructor to
            Object.prototype and pollute it. The new isConstructorOrProto check also
            rejects 'constructor' when it resolves to a function.

1767 input / 192 output tokens, about $0.01
```

## Install

```
pipx install quietfix
```

or `uv tool install quietfix`.

You need access to the Claude API. Either sign in with Anthropic's CLI (`ant auth login`) or set `ANTHROPIC_API_KEY`. Requests are billed to your own account.

## Use

```
quietfix wp <plugin-slug> <old> <new>      # WordPress.org plugin
quietfix npm <package> <old> <new>         # npm, scoped names work
quietfix pypi <package> <old> <new>        # PyPI, source archive or pure-Python wheel
quietfix diff <old> <new>                  # two local folders or archives
```

Options:

- `--dry-run` builds the diff and prints its size without calling the model.
- `--json` prints the result as JSON.
- `--exit-code` exits with 3 when a security fix is found, for use in scripts and CI.
- `--model` and `--effort` change the Claude model and how hard it thinks. The default is `claude-opus-5-5` at `high`.
- `--changelog FILE` (with `diff`) supplies the changelog entry to compare against.

## How it works

1. Both releases are downloaded from the registry and read in memory. Nothing is unpacked to disk and nothing from the package is executed.
2. Source files are diffed. Tests, vendored code, translations and minified or generated files are left out. Anything changed but left out is listed under "not reviewed", so you know what the verdict does not cover.
3. A large diff is split by file into several requests. A fix found in any part counts.
4. The model sees only the diff. The changelog is checked in a separate request, after the verdict, so it cannot influence it.

The prompt asks for the class of the flaw and where it was. It asks for no exploit code and the tool prints none.

## How well it works

One benchmark so far, run in December 2026 on 47 WordPress plugins with a CVE published in the previous four months. Each plugin gave two pairs of adjacent releases: the one that fixed the CVE, and the ordinary update just before it. The model saw the diff and nothing else.

| | flagged | not flagged |
|---|---|---|
| release that fixed a known CVE (47) | 43 | 4 |
| update before it, no known fix (47) | 9 | 38 |

- 43 of 47 known fixes were found. Of the 12 whose changelog did not mention security, 11 were found.
- In 39 of the 43 the described flaw matched the CVE. In the other 4 the model described a different security change in the same release.
- All 9 flags on "ordinary" updates pointed at real security-related changes in the code. Two were announced fixes the benchmark had mislabelled. Seven had no CVE and no mention in the changelog.
- The 4 misses were all stored XSS.
- Cost: about 4 US cents per update through the Batch API.

This is a small sample of small plugins. The seven unannounced changes were checked by reading the added lines, not by exploiting the older release, and at least two of them may be hardening of code that was not reachable. Treat the numbers as a first measurement.

## Limits

- The output is a model's reading of a diff. It can be wrong in both directions. It is a reason to look closer or to update sooner, not a vulnerability report.
- Minified and bundled code is not reviewed. For npm packages that ship only a bundle, most of the change may be listed as "not reviewed".
- Files over 400 KB and single-file diffs over 600k characters are skipped and listed.
- The changelog comparison works for WordPress plugins only. For npm and PyPI use `quietfix diff` with `--changelog`.
- Not built yet: Composer packages, release notes from GitHub for npm and PyPI, a GitHub Action that comments on dependency update pull requests.

## Development

```
uv run --with pytest pytest
```

The tests need no network and no API access.

## License

MIT
