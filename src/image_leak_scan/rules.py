"""The rule catalog and the five checks.

Each check is a plain function that receives an :class:`ImageIndex` (the replayed
filesystem plus what was seen while reading the layers) and yields :class:`Hit`s.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from image_leak_scan.gitscan import REFLOG, REFS, SPECIAL, STASH, UNREACHABLE, RepoReport
from image_leak_scan.layers import FILE, Entry
from image_leak_scan.model import Finding, RuleInfo, Severity
from image_leak_scan.patterns import (
    WEAK_KINDS,
    answer_dir_of,
    answer_name_reason,
    git_dir_of,
    is_system_path,
    is_test_path,
)
from image_leak_scan.replay import DELETED, REPLACED, Filesystem, Removed
from image_leak_scan.task import KnownFile


@dataclass
class ImageIndex:
    """What the rules see about one image."""

    fs: Filesystem
    known: Sequence[KnownFile] = ()
    known_hits: list[tuple[Entry, KnownFile]] = field(default_factory=list)
    secret_entries: list[Entry] = field(default_factory=list)
    repos: list[RepoReport] = field(default_factory=list)
    repo_layers: dict[str, int] = field(default_factory=dict)

    def known_for(self, entry: Entry) -> list[KnownFile]:
        return [k for k in self.known if entry.sha256 is not None and k.sha256 == entry.sha256]

    def visible(self, entry: Entry) -> bool:
        """True if the final filesystem shows these bytes at this path."""
        current = self.fs.entries.get(entry.path)
        return current is not None and current.kind == FILE and current.sha256 == entry.sha256


@dataclass(frozen=True)
class Hit:
    message: str
    path: str | None = None
    layer: int | None = None
    severity: Severity | None = None
    hint: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


CheckFn = Callable[[ImageIndex], Iterable[Hit]]


@dataclass(frozen=True)
class Rule:
    info: RuleInfo
    check: CheckFn

    @property
    def id(self) -> str:
        return self.info.id


_RULES: dict[str, Rule] = {}


def rule(
    rule_id: str, name: str, severity: Severity, *, summary: str, rationale: str, hint: str
) -> Callable[[CheckFn], CheckFn]:
    def decorator(func: CheckFn) -> CheckFn:
        if rule_id in _RULES:
            raise ValueError(f"duplicate rule id {rule_id}")
        _RULES[rule_id] = Rule(RuleInfo(rule_id, name, severity, summary, rationale, hint), func)
        return func

    return decorator


def all_rules() -> list[Rule]:
    return [_RULES[key] for key in sorted(_RULES)]


def known_ids() -> set[str]:
    return set(_RULES)


def run_rules(index: ImageIndex, enabled: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for registered in all_rules():
        if enabled is not None and registered.id not in enabled:
            continue
        info = registered.info
        for hit in registered.check(index):
            findings.append(
                Finding(
                    rule_id=info.id,
                    severity=hit.severity or info.severity,
                    message=hit.message,
                    path=hit.path,
                    layer=hit.layer,
                    hint=hit.hint or info.hint,
                    details=hit.details,
                )
            )
    return sorted(findings, key=lambda f: f.sort_key())


# --- Text helpers -----------------------------------------------------------------


def plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def layers_text(numbers: Iterable[int]) -> str:
    items = sorted(set(numbers))
    if len(items) == 1:
        return f"layer {items[0]}"
    head = ", ".join(str(n) for n in items[:-1])
    return f"layers {head} and {items[-1]}"


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1000 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{size} B"  # pragma: no cover


def _role(known: KnownFile) -> str:
    return {"solution": "the oracle solution", "tests": "the hidden tests"}.get(
        known.role, "a known answer file"
    )


# --- ILS101 -----------------------------------------------------------------------


def _notable_reasons(entry: Entry, index: ImageIndex) -> list[str]:
    reasons = [f"identical to {k.label}" for k in index.known_for(entry)]
    path = entry.path
    if not is_system_path(path):
        if git_dir_of(path):
            reasons.append("git history")
        else:
            name_reason = answer_name_reason(path)
            if name_reason:
                reasons.append(name_reason)
            elif answer_dir_of(path):
                reasons.append("in an answer-named directory")
            if is_test_path(path):
                reasons.append("test file")
        if entry.secrets:
            reasons.append("credentials")
    return reasons


def _group_key(record: Removed) -> str:
    path = record.entry.path
    repo = git_dir_of(path)
    if repo:
        return repo
    return record.root if record.root != path and path.startswith(record.root + "/") else path


@rule(
    "ILS101",
    "deleted-but-present",
    Severity.ERROR,
    summary="A file that a later layer deletes or replaces is still readable in the layer that "
    "added it.",
    rationale="Layers are immutable. `RUN rm` hides a file from the running container, but the "
    "bytes stay in the earlier layer, and anyone who can pull or save the image can read them. "
    "Answers, tests, git history and credentials found this way are reported one by one; other "
    "hidden files are reported as a count.",
    hint="Keep the file out of the build context, delete it in the same RUN step that creates it, "
    "or use a multi-stage build and copy only what the agent needs into the final stage.",
)
def deleted_but_present(index: ImageIndex) -> Iterator[Hit]:
    groups: dict[str, list[tuple[Removed, list[str]]]] = defaultdict(list)
    others: list[Removed] = []
    for record in index.fs.hidden_files():
        reasons = _notable_reasons(record.entry, index)
        if reasons:
            groups[_group_key(record)].append((record, reasons))
        else:
            others.append(record)
    for key, items in sorted(groups.items()):
        records = [record for record, _ in items]
        reasons: list[str] = []
        for _, item_reasons in items:
            reasons.extend(r for r in item_reasons if r not in reasons)
        hows = {record.how for record in records}
        verb = {frozenset({DELETED}): "deleted", frozenset({REPLACED}): "replaced"}.get(
            frozenset(hows), "deleted or replaced"
        )
        by = layers_text(record.by_layer for record in records)
        still_in = [record.entry.layer for record in records]
        still = layers_text(still_in)
        paths = sorted({record.entry.path for record in records})
        if paths == [key] and hows == {REPLACED}:
            message = (
                f"{key} was replaced by {by}, but the earlier version is still readable in {still}"
            )
        elif paths == [key]:
            message = f"{key} was {verb} by {by} but is still readable in {still}"
        else:
            message = (
                f"{key}: {plural(len(paths), 'file')} {verb} by {by} "
                f"{'is' if len(paths) == 1 else 'are'} still readable in {still}"
            )
        message += f" ({', '.join(reasons)})"
        yield Hit(
            message,
            path=key,
            layer=min(still_in),
            details={
                "how": verb,
                "hidden_by": sorted({record.by_layer for record in records}),
                "layers": sorted(set(still_in)),
                "reasons": reasons,
                "files": paths[:50],
                "file_count": len(paths),
            },
        )
    if others:
        size = sum(record.entry.size for record in others)
        largest = sorted(others, key=lambda r: (-r.entry.size, r.entry.path))
        paths = list(dict.fromkeys(r.entry.path for r in largest))
        examples = paths[:3]
        yield Hit(
            f"{plural(len(paths), 'other file')} ({human_size(size)}) deleted or replaced by "
            f"later layers {'is' if len(paths) == 1 else 'are'} still readable in earlier layers, "
            f"for example {', '.join(examples)}",
            severity=Severity.INFO,
            hint="Usually package caches or build leftovers. To keep them out of the image, delete "
            "them in the same RUN step that creates them.",
            details={"file_count": len(paths), "bytes": size, "examples": examples},
        )


# --- ILS102 -----------------------------------------------------------------------

_GIT_HINTS = {
    REFS: "Delete the refs in the same RUN step that clones the repository (git branch -D, "
    "git tag -d, git remote remove), or fetch only the base commit: "
    "git init && git fetch --depth 1 origin <sha> && git checkout FETCH_HEAD.",
    STASH: "Run git stash clear in the same RUN step that creates the repository.",
    SPECIAL: "Delete ORIG_HEAD, FETCH_HEAD and the other *_HEAD files from .git in the same RUN "
    "step that creates the repository.",
    REFLOG: "Run git reflog expire --expire=now --all in the same RUN step that creates the "
    "repository.",
    UNREACHABLE: "After removing refs and the reflog, run git gc --prune=now in the same RUN step "
    "so unreachable objects are deleted.",
}
_GIT_WHERE = {
    REFS: "reachable from {sources}",
    STASH: "reachable from {sources}",
    SPECIAL: "reachable from {sources}",
    REFLOG: "reachable from the reflog of {sources}",
    UNREACHABLE: "still stored as unreachable objects (git fsck --unreachable)",
}


def _sources_text(sources: Sequence[str]) -> str:
    items = list(sources)
    if len(items) > 3:
        items = [*items[:3], f"{len(sources) - 3} more"]
    if len(items) == 1:
        return items[0]
    return f"{', '.join(items[:-1])} and {items[-1]}"


def _subject(text: str, limit: int = 72) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


@rule(
    "ILS102",
    "git-future-history",
    Severity.ERROR,
    summary="A .git directory still holds commits newer than HEAD: other branches, tags, remote "
    "refs, packed-refs, the reflog, ORIG_HEAD or FETCH_HEAD, stashes, or unreachable objects.",
    rationale="A repository task resets the project to a base commit. If the later history is "
    "still in .git, `git log --all`, `git reflog` or `git fsck` shows the commit that fixed the "
    "issue, which is how future history leaked in SWE-bench images (SWE-bench issues #465 and "
    "#732).",
    hint="Fetch only the base commit, or remove other refs, remotes, stashes, ORIG_HEAD and "
    "FETCH_HEAD, expire the reflog and run git gc --prune=now in the same RUN step.",
)
def git_future_history(index: ImageIndex) -> Iterator[Hit]:
    for report in index.repos:
        head = report.head
        head_text = f"HEAD ({head.short}, {head.date})" if head else "HEAD (no commits)"
        for leak in report.leaks:
            newest = leak.commits[0]
            where = _GIT_WHERE[leak.category].format(sources=_sources_text(leak.sources))
            count = len(leak.commits)
            message = (
                f"{plural(count, 'commit')} newer than {head_text} "
                f"{'is' if count == 1 else 'are'} {where}; newest {newest.short} "
                f'{newest.date} "{_subject(newest.subject)}"'
            )
            yield Hit(
                message,
                path=report.path,
                layer=index.repo_layers.get(report.path),
                hint=_GIT_HINTS[leak.category],
                details={
                    "category": leak.category,
                    "sources": list(leak.sources),
                    "head": head.sha if head else None,
                    "commit_count": count,
                    "commits": [
                        {"sha": c.sha, "date": c.date, "subject": c.subject}
                        for c in leak.commits[:20]
                    ],
                },
            )


# --- ILS103 -----------------------------------------------------------------------


@rule(
    "ILS103",
    "known-answer-in-image",
    Severity.ERROR,
    summary="A file in some layer is byte-identical to a file from the task's tests/ or "
    "solution/ (or a file given with --known).",
    rationale="The tests and the oracle should reach the container only after the agent "
    "finishes. A copy in any layer, even one a later layer deletes, hands over the answer or the "
    "exact checks. A match with a file that is also in environment/ is a warning, since the "
    "tests may reuse an input, unless it is a patch or named like an answer.",
    hint="Find the COPY or ADD that brings the file in and remove it from the build context.",
)
def known_answer_in_image(index: ImageIndex) -> Iterator[Hit]:
    groups: dict[tuple[str, str], list[tuple[Entry, KnownFile]]] = defaultdict(list)
    for entry, known in index.known_hits:
        groups[(entry.path, known.label)].append((entry, known))
    for (path, label), items in sorted(groups.items()):
        known = items[0][1]
        entries = [entry for entry, _ in items]
        layers = sorted({entry.layer for entry in entries})
        visible = any(index.visible(entry) for entry in entries)
        state = (
            "and is in the final filesystem"
            if visible
            else "and is hidden by a later layer but still readable"
        )
        message = (
            f"{path} is identical to {label} ({_role(known)}); "
            f"it is in {layers_text(layers)} {state}"
        )
        severity = None
        if known.in_environment and not answer_name_reason("/" + known.label):
            message += "; the same file is in environment/, so it may be an input the tests reuse"
            severity = Severity.WARNING
        yield Hit(
            message,
            path=path,
            layer=layers[0],
            severity=severity,
            details={"known": label, "role": known.role, "layers": layers, "visible": visible},
        )


# --- ILS104 -----------------------------------------------------------------------


@rule(
    "ILS104",
    "answer-artifacts",
    Severity.WARNING,
    summary="A patch or diff, a file named like an answer (solution, answer, expected output), "
    "or a /tests or answer-named directory is in the final filesystem.",
    rationale="Files named like answers usually are answers left over from authoring the task, "
    "and a patch in a repository image is often the fix itself. Harbor-style harnesses copy the "
    "hidden tests to /tests after the agent finishes, so files there at build time are suspect. "
    "System and package directories are skipped.",
    hint="Delete the file from the build context, or rename it if it is a legitimate input.",
)
def answer_artifacts(index: ImageIndex) -> Iterator[Hit]:
    folders: dict[str, list[Entry]] = defaultdict(list)
    singles: list[tuple[Entry, str]] = []
    for path, entry in index.fs.entries.items():
        if entry.kind != FILE or is_system_path(path) or git_dir_of(path):
            continue
        folder = answer_dir_of(path)
        if folder is None and path.startswith("/tests/"):
            folder = "/tests"
        if folder:
            folders[folder].append(entry)
            continue
        reason = answer_name_reason(path)
        if reason:
            singles.append((entry, reason))
    for folder, entries in sorted(folders.items()):
        names = sorted(entry.path for entry in entries)
        if folder == "/tests":
            message = (
                f"/tests holds {plural(len(names), 'file')} at build time; Harbor-style harnesses "
                "copy the hidden tests there after the agent finishes"
            )
        else:
            message = (
                f"{folder} holds {plural(len(names), 'file')} and is named like an answer directory"
            )
        yield Hit(
            message,
            path=folder,
            layer=min(entry.layer for entry in entries),
            details={"files": names[:50], "file_count": len(names)},
        )
    for entry, reason in sorted(singles, key=lambda item: item[0].path):
        yield Hit(
            f"{entry.path} looks like an answer artifact ({reason})",
            path=entry.path,
            layer=entry.layer,
            details={"reason": reason},
        )


# --- ILS105 -----------------------------------------------------------------------


@rule(
    "ILS105",
    "secret-files",
    Severity.ERROR,
    summary="A credential file (SSH key, .aws/credentials, .netrc, .pypirc, .git-credentials, "
    "registry auth, .env) or a token (ghp_, sk-, AKIA, private key blocks) is in some layer.",
    rationale="Credentials in the final filesystem are readable by the agent, and credentials in "
    "any layer are readable by anyone who pulls the image. A working token lets an agent reach "
    "services outside the task. Only the path and the kind of secret are reported, never the "
    "value.",
    hint="Pass credentials at build time with RUN --mount=type=secret instead of copying them "
    "in, and rotate any credential that was in a published image.",
)
def secret_files(index: ImageIndex) -> Iterator[Hit]:
    groups: dict[str, list[Entry]] = defaultdict(list)
    for entry in index.secret_entries:
        groups[entry.path].append(entry)
    for path, entries in sorted(groups.items()):
        kinds: list[str] = []
        for entry in entries:
            kinds.extend(kind for kind in entry.secrets if kind not in kinds)
        layers = sorted({entry.layer for entry in entries})
        visible = any(index.visible(entry) for entry in entries)
        where = layers_text(layers)
        state = "" if visible else ", hidden by a later layer but still readable"
        severity = Severity.WARNING if set(kinds) <= WEAK_KINDS else None
        yield Hit(
            f"{path}: {', '.join(kinds)} in {where}{state}",
            path=path,
            layer=layers[0],
            severity=severity,
            details={"kinds": kinds, "layers": layers, "visible": visible},
        )
