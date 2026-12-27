"""Find commits that come after HEAD in a ``.git`` directory copied out of an image.

The usual way to build an image for a repository task is to clone the project and
reset it to the base commit. Unless the history after that commit is removed in the
same step, it stays reachable: from other branches, tags and remote-tracking refs,
from stale entries in ``packed-refs``, from the reflog, from ``ORIG_HEAD`` and
``FETCH_HEAD``, from stashes, or as unreachable objects that ``git gc`` has not
pruned yet. Any of these lets ``git log --all``, ``git reflog`` or ``git fsck``
show the fix.

The repository is analyzed with the host's ``git`` on a private copy. Its config is
replaced with a minimal one (format version and extensions only), hooks, alternates
and ``config.worktree`` are removed, and git runs without system or global config,
with lazy fetching off and ``protocol.allow=never``, so the repository's own settings
do not apply and git does not fetch.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

_HEX = re.compile(r"\b[0-9a-f]{40}(?:[0-9a-f]{24})?\b")
_ZERO = re.compile(r"^0+$")
_FSCK_LINE = re.compile(r"^(?:unreachable|dangling) commit ([0-9a-f]{40,64})$", re.MULTILINE)
_SPECIAL_HEAD = re.compile(r"^(?:[A-Z_]+_HEAD|AUTO_MERGE)$")
_TIMEOUT = 600

REFS = "refs"
STASH = "stash"
SPECIAL = "special"
REFLOG = "reflog"
UNREACHABLE = "unreachable"
CATEGORIES = (REFS, STASH, SPECIAL, REFLOG, UNREACHABLE)


class GitError(Exception):
    """git failed on the copied repository."""


@dataclass(frozen=True)
class Commit:
    sha: str
    time: int
    subject: str

    @property
    def short(self) -> str:
        return self.sha[:10]

    @property
    def date(self) -> str:
        return datetime.fromtimestamp(self.time, tz=timezone.utc).strftime("%Y-%m-%d")


@dataclass(frozen=True)
class Leak:
    """Commits newer than HEAD that one kind of source keeps reachable."""

    category: str
    sources: tuple[str, ...]
    commits: tuple[Commit, ...]  # newest first


@dataclass
class RepoReport:
    path: str
    head: Commit | None = None
    leaks: list[Leak] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def find_git() -> str | None:
    return shutil.which("git")


class _Git:
    def __init__(self, git: str, gitdir: Path) -> None:
        self.git = git
        self.gitdir = gitdir
        home = gitdir.parent / "home"
        home.mkdir(exist_ok=True)
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "GIT_DIR": str(gitdir),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }

    def run(self, *args: str, stdin: str | None = None, check: bool = True) -> str:
        command = [
            self.git,
            "-c", "safe.directory=*",
            "-c", "core.fsmonitor=false",
            "-c", "protocol.allow=never",
            "-c", "log.showSignature=false",
            *args,
        ]  # fmt: skip
        try:
            proc = subprocess.run(
                command,
                input=stdin,
                capture_output=True,
                text=True,
                errors="replace",
                env=self.env,
                timeout=_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise GitError(f"git {args[0]} timed out after {_TIMEOUT}s") from None
        if check and proc.returncode != 0:
            message = proc.stderr.strip().splitlines()
            raise GitError(f"git {args[0]} failed: {message[-1] if message else proc.returncode}")
        return proc.stdout


def sanitize(gitdir: Path) -> None:
    """Strip everything from a copied ``.git`` that could make git run code or fetch."""
    config = gitdir / "config"
    version = "0"
    extensions: list[str] = []
    if config.is_file():
        section = ""
        for raw in config.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line.startswith("["):
                section = line.strip("[]").strip().lower()
                continue
            key, sep, value = line.partition("=")
            if not sep:
                continue
            key = key.strip().lower()
            if section == "core" and key == "repositoryformatversion":
                version = value.strip() or "0"
            elif section == "extensions" and re.fullmatch(r"[a-z0-9]+", key):
                extensions.append(f"\t{key} = {value.strip()}")
    lines = ["[core]", f"\trepositoryformatversion = {version}", "\tbare = true"]
    if extensions:
        lines += ["[extensions]", *extensions]
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    shutil.rmtree(gitdir / "hooks", ignore_errors=True)
    for name in (
        "config.worktree",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "commondir",
    ):
        (gitdir / name).unlink(missing_ok=True)


def _shas(text: str) -> list[str]:
    return [sha for sha in _HEX.findall(text) if not _ZERO.match(sha)]


def _ref_label(refname: str) -> str:
    for prefix, kind in (
        ("refs/heads/", "branch"),
        ("refs/tags/", "tag"),
        ("refs/remotes/", "remote-tracking ref"),
    ):
        if refname.startswith(prefix):
            return f"{kind} {refname[len(prefix) :]}"
    return f"ref {refname}"


def _collect_sources(repo: _Git) -> dict[str, list[tuple[str, str]]]:
    """Candidate tips per category, as (label, sha) pairs."""
    gitdir = repo.gitdir
    sources: dict[str, list[tuple[str, str]]] = {category: [] for category in CATEGORIES}
    current: dict[str, str] = {}
    listing = repo.run(
        "for-each-ref", "--format=%(objectname) %(*objectname) %(refname)", check=False
    )
    for line in listing.splitlines():
        parts = line.split(" ")
        if len(parts) < 3:
            continue
        objectname, peeled, refname = parts[0], parts[1], " ".join(parts[2:])
        current[refname] = objectname
        sha = peeled or objectname
        if refname == "refs/stash":
            sources[STASH].append(("refs/stash", sha))
        else:
            sources[REFS].append((_ref_label(refname), sha))
    packed = gitdir / "packed-refs"
    if packed.is_file():
        stale_ref = ""  # the ref of the last entry, when a loose ref overrides it
        for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("#") or not line.strip():
                continue
            if line.startswith("^"):  # the commit an annotated tag on the line above points to
                if stale_ref:
                    label = f"stale packed-refs entry for {stale_ref}"
                    sources[REFS].extend((label, sha) for sha in _shas(line))
                continue
            sha, _, refname = line.partition(" ")
            refname = refname.strip()
            stale_ref = refname if current.get(refname) != sha else ""
            if stale_ref:
                sources[REFS].append((f"stale packed-refs entry for {refname}", sha))
    logs = gitdir / "logs"
    if logs.is_dir():
        for log in sorted(p for p in logs.rglob("*") if p.is_file()):
            name = log.relative_to(logs).as_posix()
            category = STASH if name == "refs/stash" else REFLOG
            label = "the stash list" if category == STASH else name
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                head = line.split("\t", 1)[0]
                sources[category].extend((label, sha) for sha in _shas(head)[:2])
    for path in sorted(gitdir.iterdir()):
        if path.is_file() and _SPECIAL_HEAD.match(path.name):
            text = path.read_text(encoding="utf-8", errors="replace")
            sources[SPECIAL].extend((path.name, sha) for sha in _shas(text))
    fsck = repo.run(
        "fsck", "--connectivity-only", "--unreachable", "--no-reflogs", "--no-progress",
        check=False,
    )  # fmt: skip
    sources[UNREACHABLE].extend(("unreachable objects", sha) for sha in _FSCK_LINE.findall(fsck))
    return sources


def _existing_commits(repo: _Git, shas: set[str]) -> set[str]:
    if not shas:
        return set()
    out = repo.run("cat-file", "--batch-check", stdin="\n".join(sorted(shas)) + "\n", check=False)
    found: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "commit":
            found.add(parts[0])
    return found


def _log(repo: _Git, tips: list[str], exclude: str | None) -> list[Commit]:
    stdin = "\n".join([*tips, *([f"^{exclude}"] if exclude else [])]) + "\n"
    out = repo.run("log", "--stdin", "--no-color", "--format=%H%x1f%ct%x1f%s", stdin=stdin)
    commits: list[Commit] = []
    for line in out.splitlines():
        sha, _, rest = line.partition("\x1f")
        time, _, subject = rest.partition("\x1f")
        if sha and time.isdigit():
            commits.append(Commit(sha, int(time), subject))
    return commits


def _descendants(repo: _Git, tips: list[str], head: str) -> set[str]:
    """Commits reachable from ``tips`` that have ``head`` as an ancestor."""
    stdin = "\n".join([*tips, f"^{head}"]) + "\n"
    return set(repo.run("rev-list", "--ancestry-path", "--stdin", stdin=stdin).split())


def analyze(gitdir: Path, path: str, git: str) -> RepoReport:
    """Report commits newer than HEAD that are still reachable in ``gitdir``.

    A commit is newer if it was built on HEAD, whatever its date says, or if its
    committer date is after HEAD's.

    ``gitdir`` must be a private copy: it is modified by :func:`sanitize`.
    """
    report = RepoReport(path)
    sanitize(gitdir)
    repo = _Git(git, gitdir)
    head_sha = repo.run("rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False).strip()
    if head_sha:
        out = repo.run("log", "-1", "--no-color", "--format=%H%x1f%ct%x1f%s", head_sha)
        sha, time, subject = [*out.strip().split("\x1f", 2), "", ""][:3]
        report.head = Commit(sha, int(time or 0), subject)
    sources = _collect_sources(repo)
    commits = _existing_commits(repo, {sha for pairs in sources.values() for _, sha in pairs})
    reported: set[str] = set()
    for category in CATEGORIES:
        pairs = [(label, sha) for label, sha in sources[category] if sha in commits]
        if not pairs:
            continue
        tips = sorted({sha for _, sha in pairs})
        try:
            hidden = _log(repo, tips, report.head.sha if report.head else None)
            built_on_head = _descendants(repo, tips, report.head.sha) if report.head else set()
        except GitError as exc:
            report.notes.append(f"{path}: could not walk the {category} history: {exc}")
            continue
        newer = [
            c
            for c in hidden
            if report.head is None or c.time > report.head.time or c.sha in built_on_head
        ]
        if category == UNREACHABLE:
            newer = [c for c in newer if c.sha not in reported]
        if not newer:
            continue
        newer.sort(key=lambda c: -c.time)  # stable: git lists children before their parents
        newer_shas = {c.sha for c in newer}
        labels = sorted({label for label, sha in pairs if sha in newer_shas})
        report.leaks.append(Leak(category, tuple(labels or [category]), tuple(newer)))
        reported |= newer_shas
    return report
