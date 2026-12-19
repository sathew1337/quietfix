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
