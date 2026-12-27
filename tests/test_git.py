"""ILS102: future git history, with real repositories packed into synthetic layers."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from image_leak_scan import scanner
from image_leak_scan.gitscan import REFLOG, REFS, SPECIAL, STASH, UNREACHABLE, sanitize

from helpers import GIT, Layer, commit, findings, git, make_repo, scan

pytestmark = pytest.mark.skipif(GIT is None, reason="needs git")


def repo_layer(repo: Path, prefix: str = "/testbed") -> Layer:
    return Layer("RUN /bin/sh -c git clone ... # buildkit").tree(prefix, repo)


def by_category(result) -> dict[str, object]:
    return {f.details["category"]: f for f in findings(result, "ILS102")}


def test_reset_leaves_the_fix_on_a_branch_in_the_reflog_and_orig_head(tmp_path: Path) -> None:
    repo, base, fix = make_repo(tmp_path)
    result = scan(tmp_path, [Layer().dir("/etc"), repo_layer(repo)])
    assert result.complete
    leaks = by_category(result)
    assert set(leaks) == {REFS, REFLOG, SPECIAL}
    refs = leaks[REFS]
    assert refs.path == "/testbed/.git" and refs.layer == 2
    assert refs.message == (
        f"1 commit newer than HEAD ({base[:10]}, 2024-03-01) is reachable from branch fix; "
        f'newest {fix[:10]} 2024-03-08 "Fix median() for unsorted input"'
    )
    assert refs.details["commits"][0]["sha"] == fix
    assert refs.details["head"] == base
    assert leaks[REFLOG].details["sources"] == ["HEAD", "refs/heads/fix", "refs/heads/main"]
    assert "reflog of HEAD, refs/heads/fix and refs/heads/main;" in leaks[REFLOG].message
    assert [f.details["category"] for f in findings(result, "ILS102")] == [REFS, SPECIAL, REFLOG]
    assert leaks[SPECIAL].details["sources"] == ["ORIG_HEAD"]
    assert "git branch -D" in refs.hint
    assert "reflog expire" in leaks[REFLOG].hint


def test_clean_repository_is_quiet(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    commit(repo, "a.txt", "one\n", "First", "2024-01-01T00:00:00Z")
    commit(repo, "a.txt", "two\n", "Second", "2024-01-02T00:00:00Z")
    git(repo, "branch", "older", "HEAD~1")
    git(repo, "tag", "v1", "HEAD~1")
    result = scan(tmp_path, [repo_layer(repo)])
    assert findings(result, "ILS102") == []
    assert result.complete


def test_unreachable_commits_are_found_by_fsck(tmp_path: Path) -> None:
    repo, _, fix = make_repo(tmp_path)
    git(repo, "branch", "-D", "fix")
    shutil.rmtree(repo / ".git" / "logs")
    (repo / ".git" / "ORIG_HEAD").unlink()
    result = scan(tmp_path, [repo_layer(repo)])
    leaks = by_category(result)
    assert set(leaks) == {UNREACHABLE}
    assert "unreachable objects (git fsck --unreachable)" in leaks[UNREACHABLE].message
    assert leaks[UNREACHABLE].details["commits"][0]["sha"] == fix


def test_tags_remotes_stale_packed_refs_stash_and_fetch_head(tmp_path: Path) -> None:
    repo, base, fix = make_repo(tmp_path)
    git(repo, "tag", "-a", "v2", "-m", "release", fix, date="2024-03-09T00:00:00Z")
    git(repo, "update-ref", "refs/remotes/origin/main", fix)
    git(repo, "branch", "stale", fix)
    git(repo, "pack-refs", "--all")
    git(repo, "update-ref", "refs/heads/stale", base)  # the packed entry still says fix
    git(repo, "branch", "-D", "fix")
    shutil.rmtree(repo / ".git" / "logs")
    (repo / ".git" / "ORIG_HEAD").unlink()
    (repo / ".git" / "FETCH_HEAD").write_text(f"{fix}\t\tbranch 'main' of https://example.com/x\n")
    (repo / "stats.py").write_text("work in progress\n")
    git(repo, "stash", "-q", date="2024-04-01T00:00:00Z")
    result = scan(tmp_path, [repo_layer(repo)])
    leaks = by_category(result)
    assert set(leaks) == {REFS, STASH, SPECIAL}
    assert leaks[REFS].details["sources"] == [
        "remote-tracking ref origin/main",
        "stale packed-refs entry for refs/heads/stale",
        "tag v2",
    ]
    assert "reachable from remote-tracking ref origin/main, stale packed-refs" in (
        leaks[REFS].message
    )
    assert leaks[SPECIAL].details["sources"] == ["FETCH_HEAD"]
    stash = leaks[STASH]
    assert set(stash.details["sources"]) <= {"refs/stash", "the stash list"}
    assert stash.details["commits"][0]["date"] == "2024-04-01"
    assert "git stash clear" in stash.hint


def test_older_side_branch_is_not_future_history(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    commit(repo, "a.txt", "one\n", "First", "2024-01-01T00:00:00Z")
    git(repo, "checkout", "-q", "-b", "side")
    commit(repo, "b.txt", "side\n", "Old side work", "2024-02-01T00:00:00Z")
    git(repo, "checkout", "-q", "main")
    commit(repo, "a.txt", "two\n", "Second", "2024-03-01T00:00:00Z")
    result = scan(tmp_path, [repo_layer(repo)])
    assert findings(result, "ILS102") == []


@pytest.mark.parametrize("date", ["2024-03-01T00:00:00Z", "2024-02-01T00:00:00Z"])
def test_commits_built_on_head_are_reported_whatever_their_date(tmp_path: Path, date: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "a.txt", "one\n", "Base", "2024-03-01T00:00:00Z")
    fix = commit(repo, "a.txt", "two\n", "Fix", date)
    docs = commit(repo, "b.txt", "docs\n", "Document the fix", date)
    git(repo, "branch", "fix")
    git(repo, "reset", "-q", "--hard", base)
    leaks = by_category(scan(tmp_path, [repo_layer(repo)]))
    assert set(leaks) == {REFS, REFLOG, SPECIAL}
    assert [c["sha"] for c in leaks[REFS].details["commits"]] == [docs, fix]
    assert leaks[REFS].details["sources"] == ["branch fix"]


def test_scan_works_and_runs_nothing_with_a_hostile_config(tmp_path: Path) -> None:
    repo, _, _ = make_repo(tmp_path)
    marker = tmp_path / "pwned"
    gitdir = repo / ".git"
    with open(gitdir / "config", "a") as handle:
        handle.write(
            f"[core]\n\tfsmonitor = touch {marker}\n\tpager = touch {marker}\n"
            f"[remote \"origin\"]\n\turl = ext::sh -c 'touch {marker}'\n"
            "[extensions]\n\tworktreeConfig = true\n"
            f"[include]\n\tpath = {tmp_path / 'included'}\n"
        )
    (tmp_path / "included").write_text(f"[core]\n\tfsmonitor = touch {marker}\n")
    (gitdir / "config.worktree").write_text(f"[core]\n\tfsmonitor = touch {marker}\n")
    hook = gitdir / "hooks" / "reference-transaction"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    result = scan(tmp_path, [repo_layer(repo)])
    assert by_category(result)
    assert not marker.exists()


def test_sanitize_keeps_only_the_format_and_extensions(tmp_path: Path) -> None:
    gitdir = tmp_path / ".git"
    (gitdir / "hooks").mkdir(parents=True)
    (gitdir / "hooks" / "post-checkout").write_text("#!/bin/sh\n")
    (gitdir / "objects" / "info").mkdir(parents=True)
    (gitdir / "objects" / "info" / "alternates").write_text("/elsewhere/objects\n")
    (gitdir / "config.worktree").write_text("[core]\n\tfsmonitor = x\n")
    (gitdir / "config").write_text(
        "[core]\n\trepositoryformatversion = 1\n\tfsmonitor = touch /tmp/x\n"
        "\thooksPath = /tmp/hooks\n\tsshCommand = evil\n"
        "[include]\n\tpath = /etc/gitconfig\n"
        '[remote "origin"]\n\turl = ext::sh -c evil\n\tpromisor = true\n'
        "[gpg]\n\tprogram = evil\n[log]\n\tshowSignature = true\n"
        "[extensions]\n\tobjectFormat = sha256\n\tpartialClone = origin\n"
    )
    sanitize(gitdir)
    assert (gitdir / "config").read_text() == (
        "[core]\n\trepositoryformatversion = 1\n\tbare = true\n"
        "[extensions]\n\tobjectformat = sha256\n\tpartialclone = origin\n"
    )
    assert not (gitdir / "hooks").exists()
    assert not (gitdir / "objects" / "info" / "alternates").exists()
    assert not (gitdir / "config.worktree").exists()


def test_hardlinked_objects_are_resolved(tmp_path: Path) -> None:
    repo, _, fix = make_repo(tmp_path)
    layer = repo_layer(repo, "/src").dir("/app").dir("/app/.git")
    gitdir = repo / ".git"
    for path in sorted(gitdir.rglob("*")):
        rel = path.relative_to(gitdir).as_posix()
        if path.is_dir():
            layer.dir(f"/app/.git/{rel}")
        elif rel.startswith("objects/"):
            layer.hardlink(f"/app/.git/{rel}", f"/src/.git/{rel}")
        else:
            layer.file(f"/app/.git/{rel}", path.read_bytes())
    result = scan(tmp_path, [layer])
    repos = {f.path for f in findings(result, "ILS102")}
    assert repos == {"/src/.git", "/app/.git"}
    assert all(f.details["commits"][0]["sha"] == fix for f in findings(result, "ILS102"))


def test_missing_git_makes_the_scan_incomplete(tmp_path: Path, monkeypatch) -> None:
    repo, _, _ = make_repo(tmp_path)
    monkeypatch.setattr(scanner, "find_git", lambda: None)
    result = scan(tmp_path, [repo_layer(repo)])
    assert not result.complete
    assert "git was not found" in result.notes[0].message
    assert findings(result, "ILS102") == []


def test_ignoring_ils102_skips_git(tmp_path: Path, monkeypatch) -> None:
    repo, _, _ = make_repo(tmp_path)
    monkeypatch.setattr(scanner, "find_git", lambda: None)
    result = scan(tmp_path, [repo_layer(repo)], enabled={"ILS101", "ILS103"})
    assert result.complete


def test_corrupt_repository_is_not_reported(tmp_path: Path) -> None:
    layer = Layer().dir("/app/.git").file("/app/.git/HEAD", "ref: refs/heads/main\n")
    layer.dir("/app/.git/refs").dir("/app/.git/refs/heads")
    layer.file("/app/.git/refs/heads/main", "1" * 40 + "\n")
    result = scan(tmp_path, [layer])
    assert findings(result, "ILS102") == []
