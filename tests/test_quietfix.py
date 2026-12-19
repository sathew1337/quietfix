import io
import json
import tarfile
import zipfile
from types import SimpleNamespace

import pytest

from quietfix import cli, diffing, fetch, review


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def make_tar(files: dict[str, bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            t.addfile(info, io.BytesIO(content))
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            t.addfile(info)
    return buf.getvalue()


def release(files: dict[str, str], label: str = "r") -> fetch.Release:
    return fetch.Release(label, {k: v.encode() for k, v in files.items()}, [])


# --- fetch ---------------------------------------------------------------

def test_zip_top_folder_is_stripped():
    r = fetch.read_archive(make_zip({"plugin/a.php": b"<?php", "plugin/inc/b.php": b"x"}), "p 1.0")
    assert sorted(r.files) == ["a.php", "inc/b.php"]


def test_no_strip_when_files_sit_at_top_level():
    r = fetch.read_archive(make_zip({"a.py": b"1", "pkg/b.py": b"2"}), "w")
    assert sorted(r.files) == ["a.py", "pkg/b.py"]


def test_tar_is_read_and_links_are_ignored():
    r = fetch.read_archive(make_tar({"package/index.js": b"x"}, symlink="package/evil"), "n@1")
    assert list(r.files) == ["index.js"]


def test_large_files_are_listed_not_loaded():
    big = b"a" * (fetch.MAX_FILE + 1)
    r = fetch.read_archive(make_zip({"p/big.php": big, "p/ok.php": b"1"}), "p")
    assert list(r.files) == ["ok.php"] and r.oversized == ["big.php"]


def test_not_an_archive():
    with pytest.raises(fetch.FetchError):
        fetch.read_archive(b"hello", "x")


def test_wordpress_slug_is_validated():
    with pytest.raises(fetch.FetchError):
        fetch.wordpress("../etc", "1.0")


def test_changelog_entry_picks_one_version():
    html_text = "<h4>2.1</h4><ul><li>Fix: escaping in list</li><li>New: option</li></ul><h4>2.0</h4><ul><li>Old</li></ul>"
    entry = fetch.changelog_entry(html_text, "2.1")
    assert "escaping" in entry and "Old" not in entry
    assert fetch.changelog_entry(html_text, "9.9") == ""


def test_changelog_entry_does_not_confuse_version_prefixes():
    html_text = "<h4>1.2.10</h4><p>ten</p><h4>1.2.1</h4><p>one</p>"
    assert fetch.changelog_entry(html_text, "1.2.1") == "one"


# --- diffing -------------------------------------------------------------

def test_only_changed_code_files_are_diffed():
    old = release({"a.php": "one\n", "readme.txt": "v1\n", "same.js": "x\n", "tests/t.php": "a\n"})
    new = release({"a.php": "two\n", "readme.txt": "v2\n", "same.js": "x\n", "tests/t.php": "b\n"})
    d = diffing.build(old, new)
    assert d.changed == ["a.php"]
    assert "-one" in d.chunks[0] and "+two" in d.chunks[0]


def test_added_and_removed_files_appear():
    d = diffing.build(release({"gone.py": "x\n"}), release({"new.py": "y\n"}))
    assert d.changed == ["gone.py", "new.py"]


def test_minified_code_is_reported_not_sent():
    d = diffing.build(release({"app.js": "a\n"}), release({"app.js": "b" * 3000 + "\n"}))
    assert d.chunks == [] and d.not_reviewed == ["app.js (minified or generated)"]


def test_bundle_folders_depend_on_ecosystem():
    old, new = release({"dist/index.js": "a\n"}), release({"dist/index.js": "b\n"})
    assert diffing.build(old, new, skip_bundles=True).changed == []
    assert diffing.build(old, new, skip_bundles=False).changed == ["dist/index.js"]


def test_manifests_count_as_code():
    old = release({"package.json": '{"scripts":{}}\n'})
    new = release({"package.json": '{"scripts":{"postinstall":"node x.js"}}\n'})
    assert diffing.build(old, new).changed == ["package.json"]


def test_large_diff_is_split_without_losing_files():
    old = release({f"f{i}.php": "a\n" * 50 for i in range(6)})
    new = release({f"f{i}.php": "b\n" * 50 for i in range(6)})
    d = diffing.build(old, new, chunk_chars=700)
    assert len(d.chunks) > 1
    assert all(f"b/f{i}.php" in "\n".join(d.chunks) for i in range(6))


# --- review --------------------------------------------------------------

class FakeClient:
    """Stands in for anthropic.Anthropic; returns queued JSON answers."""

    def __init__(self, answers, stop_reason="end_turn"):
        self.answers = list(answers)
        self.calls = []
        self.stop_reason = stop_reason
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            content=[SimpleNamespace(type="text", text=json.dumps(self.answers.pop(0)))],
            usage=SimpleNamespace(input_tokens=100, output_tokens=10),
            model=kwargs["model"], stop_reason=self.stop_reason, stop_details=None,
        )


def verdict(fix, cls="none", conf=0.9):
    return {"security_fix": fix, "confidence": conf, "vulnerability_class": cls,
            "attacker": "unauthenticated" if fix else "none", "location": "a.php", "summary": "s"}


def test_no_fix_means_no_disclosure_call():
    client = FakeClient([verdict(False)])
    r = review.review_diff(["diff"], "npm package", changelog="Fixed stuff", client=client)
    assert not r.security_fix and len(client.calls) == 1 and r.disclosed == "unknown"


def test_fix_in_any_chunk_wins_and_changelog_is_checked():
    client = FakeClient([verdict(False), verdict(True, "stored XSS", 0.8), {"disclosed": "no", "quote": ""}])
    r = review.review_diff(["one", "two"], "WordPress plugin", changelog="Compatibility with WP 6.8", client=client)
    assert r.security_fix and r.confidence == 0.8 and r.disclosed == "no"
    assert len(r.findings) == 1 and r.input_tokens == 300
    assert "Compatibility with WP 6.8" in client.calls[2]["messages"][0]["content"]


def test_the_verdict_request_never_contains_the_changelog():
    client = FakeClient([verdict(True, "SQL injection"), {"disclosed": "yes", "quote": "security fix"}])
    review.review_diff(["the diff"], "WordPress plugin", changelog="SECRET-CHANGELOG", client=client)
    assert "SECRET-CHANGELOG" not in client.calls[0]["messages"][0]["content"]


def test_empty_changelog_is_reported_without_a_call():
    client = FakeClient([verdict(True, "CSRF")])
    r = review.review_diff(["d"], "WordPress plugin", changelog="", client=client)
    assert r.disclosed == "no changelog" and len(client.calls) == 1


def test_refusal_is_raised():
    with pytest.raises(review.Refused):
        review.review_diff(["d"], "npm package", client=FakeClient([verdict(False)], stop_reason="refusal"))


def test_cost_is_known_only_for_priced_models():
    client = FakeClient([verdict(False)])
    assert review.review_diff(["d"], "x", client=client).cost_usd == pytest.approx(100 / 1e6 * 4 + 10 / 1e6 * 20)
    assert review.review_diff(["d"], "x", model="other-model", client=FakeClient([verdict(False)])).cost_usd is None


# --- cli -----------------------------------------------------------------

def test_dry_run_on_local_folders(tmp_path, capsys):
    (tmp_path / "old").mkdir()
    (tmp_path / "new").mkdir()
    (tmp_path / "old" / "a.php").write_text("<?php echo $_GET['x'];\n")
    (tmp_path / "new" / "a.php").write_text("<?php echo esc_html($_GET['x']);\n")
    code = cli.main(["diff", str(tmp_path / "old"), str(tmp_path / "new"), "--dry-run", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["changed_files"] == 1 and out["dry_run"] is True


def test_exit_code_flag(tmp_path, monkeypatch, capsys):
    (tmp_path / "o").mkdir()
    (tmp_path / "n").mkdir()
    (tmp_path / "o" / "a.py").write_text("x = 1\n")
    (tmp_path / "n" / "a.py").write_text("x = 2\n")
    fake = review.Review(security_fix=True, confidence=0.9, findings=[verdict(True, "RCE")], served_by={"claude-opus-5-5"})
    monkeypatch.setattr(review, "review_diff", lambda *a, **k: fake)
    assert cli.main(["diff", str(tmp_path / "o"), str(tmp_path / "n"), "--exit-code"]) == cli.EXIT_FIX_FOUND
    assert cli.main(["diff", str(tmp_path / "o"), str(tmp_path / "n")]) == 0
    assert "SECURITY FIX FOUND" in capsys.readouterr().out


# --- lockfiles -----------------------------------------------------------

import subprocess

from quietfix import lockfiles, pr


def npm_lock(versions: dict[str, str]) -> str:
    packages = {"": {"name": "app", "version": "1.0.0"}}
    packages.update({path: {"version": v} for path, v in versions.items()})
    return json.dumps({"lockfileVersion": 3, "packages": packages})


def test_lockfile_kinds():
    assert lockfiles.kind_of("package-lock.json") == "npm-lock"
    assert lockfiles.kind_of("web/package-lock.json") == "npm-lock"
    assert lockfiles.kind_of("uv.lock") == "toml-lock"
    assert lockfiles.kind_of("requirements-dev.txt") == "requirements"
    assert lockfiles.kind_of("yarn.lock") is None
    assert lockfiles.kind_of("src/lock.py") is None


def test_npm_lock_change_and_direct_first():
    old = npm_lock({"node_modules/zeta": "1.0.0", "node_modules/alpha": "2.0.0", "node_modules/same": "3.0.0"})
    new = npm_lock({"node_modules/zeta": "1.0.1", "node_modules/alpha": "2.1.0", "node_modules/same": "3.0.0"})
    found, unclear = lockfiles.changes("npm-lock", old, new, "package-lock.json", {"zeta"})
    assert [(c.name, c.old, c.new, c.direct) for c in found] == [("zeta", "1.0.0", "1.0.1", True), ("alpha", "2.0.0", "2.1.0", False)]
    assert unclear == [] and found[0].ecosystem == "npm"


def test_npm_nested_and_scoped_names():
    versions = lockfiles.parse_npm_lock(npm_lock({"node_modules/@scope/pkg": "1.0.0", "node_modules/a/node_modules/b": "2.0.0"}))
    assert versions == {"@scope/pkg": {"1.0.0"}, "b": {"2.0.0"}}


def test_npm_several_copies_changing_is_unclear():
    old = npm_lock({"node_modules/x": "1.0.0", "node_modules/a/node_modules/x": "2.0.0"})
    new = npm_lock({"node_modules/x": "1.0.1", "node_modules/a/node_modules/x": "2.0.1"})
    found, unclear = lockfiles.changes("npm-lock", old, new, "package-lock.json")
    assert found == [] and unclear == ["x"]


def test_added_and_removed_packages_are_not_changes():
    found, _ = lockfiles.changes("npm-lock", npm_lock({"node_modules/a": "1.0.0"}), npm_lock({"node_modules/b": "1.0.0"}), "package-lock.json")
    assert found == []


def test_npm_lock_v1():
    text = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert lockfiles.parse_npm_lock(text) == {"a": {"1.0.0"}, "b": {"2.0.0"}}


def test_toml_lock_skips_the_project_itself():
    text = '''version = 1

[[package]]
name = "My_Pkg"
version = "1.2.3"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "other" },
]

[package.optional-dependencies]
x = [{ name = "y", version = "9.9.9" }]

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
'''
    assert lockfiles.parse_toml_lock(text) == {"my-pkg": {"1.2.3"}}


def test_requirements_pins():
    text = "requests==2.31.0\nFlask[async] == 3.0.0  # web\n-r other.txt\nloose>=1.0\n# comment\n"
    assert lockfiles.parse_requirements(text) == {"requests": {"2.31.0"}, "flask": {"3.0.0"}}


def test_requirements_wildcard_is_not_a_pin():
    assert lockfiles.parse_requirements("a==1.2.*\nb==1.2.3 ; python_version < '3.12'\n") == {"b": {"1.2.3"}}


def test_npm_packages_from_elsewhere_are_ignored():
    text = json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
        "node_modules/b": {"version": "1.0.0", "resolved": "git+ssh://git@example.com/b.git#abc"},
        "node_modules/c": {"version": "1.0.0", "resolved": "https://npm.example.com/c/-/c-1.0.0.tgz"}}})
    assert lockfiles.parse_npm_lock(text) == {"a": {"1.0.0"}}


def test_broken_lockfile_gives_nothing():
    assert lockfiles.parse_npm_lock("{not json") == {}


# --- pr ------------------------------------------------------------------

def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=repo, check=True, capture_output=True)


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "package.json").write_text(json.dumps({"dependencies": {"left": "^1.0.0"}}))
    (repo / "package-lock.json").write_text(npm_lock({"node_modules/left": "1.0.0", "node_modules/deep": "5.0.0"}))
    (repo / "requirements.txt").write_text("requests==2.31.0\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "one")
    (repo / "package-lock.json").write_text(npm_lock({"node_modules/left": "1.0.1", "node_modules/deep": "5.0.1"}))
    (repo / "requirements.txt").write_text("requests==2.32.0\n")
    (repo / "notes.txt").write_text("unrelated\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "two")
    return str(repo)


def test_changed_packages_from_git(tmp_path):
    changes, notes = pr.changed_packages(make_repo(tmp_path), "HEAD~1", "HEAD")
    assert [(c.ecosystem, c.name, c.old, c.new, c.direct) for c in changes] == [
        ("npm", "left", "1.0.0", "1.0.1", True),
        ("npm", "deep", "5.0.0", "5.0.1", False),
        ("pypi", "requests", "2.31.0", "2.32.0", False),
    ]
    assert notes == []


def test_bad_ref_is_a_git_error(tmp_path):
    with pytest.raises(pr.GitError):
        pr.changed_packages(make_repo(tmp_path), "no-such-ref", "HEAD")


def fake_releases(monkeypatch, old_files, new_files):
    monkeypatch.setattr(pr, "_load", lambda change: (release(old_files), release(new_files), "npm package"))


def change(name="left"):
    return lockfiles.Change("npm", name, "1.0.0", "1.0.1", "package-lock.json")


def test_review_changes_statuses(monkeypatch):
    fake_releases(monkeypatch, {"index.js": "a\n"}, {"index.js": "b\n"})
    verdicts = iter([review.Review(security_fix=True, confidence=0.9, findings=[verdict(True, "RCE")], served_by={"claude-opus-5-5"}),
                     review.Review(security_fix=False, confidence=0.8, notes=[verdict(False)], served_by={"claude-opus-5-5"})])
    monkeypatch.setattr(review, "review_diff", lambda *a, **k: next(verdicts))
    outcomes = pr.review_changes([change("a"), change("b"), change("c")], max_packages=2)
    assert [o.status for o in outcomes] == ["fix", "clean", "skipped"]
    assert "package limit" in outcomes[2].detail


def test_large_or_empty_diffs_are_skipped_without_a_model_call(monkeypatch):
    monkeypatch.setattr(review, "review_diff", lambda *a, **k: pytest.fail("model must not be called"))
    fake_releases(monkeypatch, {"index.js": "a\n"}, {"index.js": "b\n" * 500})
    assert pr.review_changes([change()], max_chars=100)[0].detail.startswith("diff too large")
    fake_releases(monkeypatch, {"index.js": "a\n"}, {"index.js": "a\n"})
    assert pr.review_changes([change()])[0].detail == "no code changes"
    fake_releases(monkeypatch, {"index.js": "a\n"}, {"index.js": "b\n"})
    assert pr.review_changes([change()], dry_run=True)[0].status == "dry"


def test_download_failure_is_reported_not_raised(monkeypatch):
    def boom(change):
        raise fetch.FetchError("npm has no tarball for left@1.0.1")
    monkeypatch.setattr(pr, "_load", boom)
    assert pr.review_changes([change()])[0].status == "skipped"


def test_markdown_report_is_inert():
    hostile = {"security_fix": True, "confidence": 0.9, "vulnerability_class": "XSS | <img src=x>",
               "attacker": "@everyone", "location": "a.js", "summary": "see [here](https://evil.example/x) and http://evil.example www.evil.example `code`\nnew line"}
    r = review.Review(security_fix=True, confidence=0.9, findings=[hostile], served_by={"claude-opus-5-5"}, input_tokens=10, output_tokens=1)
    text = pr.markdown([pr.Outcome(change("pkg<script>"), "fix", review=r)], notes=["x@y"])
    assert text.startswith(pr.MARKER)
    body = text.replace("[quietfix](https://github.com/sathew1337/quietfix)", "")
    assert "<img" not in body and "<script>" not in body
    assert "](" not in body and "https://" not in body and "http://" not in body
    assert "@everyone" not in body and "@y" not in body and "www." not in body
    assert "1 update in this pull request looks like a security fix" in text
    assert "XSS \\| " in text


def test_markdown_when_nothing_found():
    r = review.Review(security_fix=False, confidence=0.9, notes=[verdict(False)], served_by={"claude-opus-5-5"})
    text = pr.markdown([pr.Outcome(change(), "clean", review=r), pr.Outcome(change("big"), "skipped", "diff too large (9 characters)")], [])
    assert "no security fixes found" in text and "not reviewed: diff too large" in text
    assert "1 of 2 changed packages reviewed" in text


def test_pr_command_dry_run(tmp_path, monkeypatch, capsys):
    fake_releases(monkeypatch, {"index.js": "a\n"}, {"index.js": "b\n"})
    report = tmp_path / "report.md"
    code = cli.main(["pr", "--repo", make_repo(tmp_path), "--base", "HEAD~1", "--dry-run", "--json", "--markdown", str(report)])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["changed_packages"] == 3 and out["reviewed"] == 0 and out["security_fixes"] == 0
    assert "quietfix dry run" in report.read_text()


def test_pr_command_without_dependency_changes(tmp_path, capsys):
    repo = make_repo(tmp_path)
    assert cli.main(["pr", "--repo", repo, "--base", "HEAD", "--head", "HEAD"]) == 0
    assert "No dependency version changes" in capsys.readouterr().out
