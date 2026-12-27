"""Scan the images in a ``docker save`` archive.

For each image: read every layer once, in order, hashing files and noting known
answers and credentials; replay the layers to get the final filesystem and every
hidden file; copy out the ``.git`` directories of the final filesystem (and nothing
else) for git analysis; then run the rules.
"""

from __future__ import annotations

import shutil
import tempfile
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from image_leak_scan.archive import ArchiveError, ImageArchive, ImageSpec
from image_leak_scan.gitscan import GitError, analyze, find_git
from image_leak_scan.layers import DIR, FILE, LayerError, normalize, open_layer, read_layer
from image_leak_scan.model import LayerInfo, Note, ScanResult
from image_leak_scan.patterns import git_dir_of
from image_leak_scan.replay import Filesystem
from image_leak_scan.rules import ImageIndex, run_rules
from image_leak_scan.task import KnownFile, anchor_layers, redact_created_by


@dataclass
class ScanOptions:
    known: Sequence[KnownFile] = ()
    enabled: set[str] | None = None  # rule ids to run; None runs all
    dockerfile: Path | None = None
    name: str | None = None  # display name when the archive holds one image
    archive_label: Path | None = None  # the tar file to anchor SARIF results to


def scan_archive(path: Path, options: ScanOptions | None = None) -> list[ScanResult]:
    """Scan every image in a ``docker save`` archive."""
    options = options or ScanOptions()
    with ImageArchive(path) as archive:
        specs = archive.images()
        results = []
        for spec in specs:
            name = options.name if options.name and len(specs) == 1 else spec.name
            if spec.platform and len(specs) > 1:
                name = f"{name} ({spec.platform})"
            results.append(scan_image(archive, spec, options, name))
    return results


def _layer_infos(archive: ImageArchive, spec: ImageSpec) -> list[LayerInfo]:
    config = spec.config
    history = [
        h for h in config.get("history") or [] if isinstance(h, dict) and not h.get("empty_layer")
    ]
    rootfs = config.get("rootfs")
    diff_ids = (rootfs.get("diff_ids") or []) if isinstance(rootfs, dict) else []
    count = len(spec.layers)
    layers = []
    for number, ref in enumerate(spec.layers, start=1):
        created_by = history[number - 1].get("created_by") if len(history) == count else None
        layers.append(
            LayerInfo(
                number=number,
                member=ref.member,
                digest=ref.digest,
                diff_id=str(diff_ids[number - 1]) if len(diff_ids) == count else None,
                size=archive.size(ref.member),
                created_by=str(created_by) if created_by else None,
            )
        )
    return layers


def scan_image(
    archive: ImageArchive, spec: ImageSpec, options: ScanOptions, name: str | None = None
) -> ScanResult:
    result = ScanResult(
        name=name or spec.name,
        image_id=spec.image_id,
        tags=list(spec.tags),
        dockerfile=options.dockerfile,
        archive=options.archive_label,
    )
    result.layers = _layer_infos(archive, spec)
    known_by_sha: dict[str, list[KnownFile]] = defaultdict(list)
    for known in options.known:
        known_by_sha[known.sha256].append(known)
    index = ImageIndex(fs=Filesystem(), known=list(options.known))
    for layer in result.layers:
        try:
            with archive.open(layer.member) as handle:
                layer.compression, contents = read_layer(handle, layer.number)
        except (LayerError, ArchiveError) as exc:
            layer.error = str(exc)
            result.notes.append(
                Note(f"layer {layer.number} ({layer.short_id}) was not scanned: {exc}", "error")
            )
            continue
        layer.files = sum(1 for entry in contents.entries if entry.kind != DIR)
        for entry in contents.entries:
            if entry.sha256 is not None:
                for known in known_by_sha.get(entry.sha256, ()):
                    index.known_hits.append((entry, known))
            if entry.secrets:
                index.secret_entries.append(entry)
        index.fs.apply(layer.number, contents)
    if options.enabled is None or "ILS102" in options.enabled:
        _scan_git(archive, result, index)
    result.findings = run_rules(index, options.enabled)
    if options.dockerfile is not None:
        try:
            text = options.dockerfile.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            result.notes.append(Note(f"cannot read {options.dockerfile}: {exc.strerror}"))
        else:
            result.layer_lines = anchor_layers(result.layers, text)
    # Only now: matching layers to Dockerfile lines needs the original text.
    for layer in result.layers:
        if layer.created_by:
            layer.created_by = redact_created_by(layer.created_by)
    return result


# --- git ----------------------------------------------------------------------------


def _scan_git(archive: ImageArchive, result: ScanResult, index: ImageIndex) -> None:
    repos = sorted(
        path
        for path, entry in index.fs.entries.items()
        if entry.kind == DIR and path.endswith("/.git") and git_dir_of(path) == path
    )
    if not repos:
        return
    git = find_git()
    if git is None:
        result.notes.append(
            Note(
                f"git was not found on PATH, so {len(repos)} .git "
                f"{'directory was' if len(repos) == 1 else 'directories were'} not checked "
                "(ILS102); install git or pass --ignore ILS102",
                "error",
            )
        )
        return
    with tempfile.TemporaryDirectory(prefix="ils-git-") as tmp:
        targets = {repo: Path(tmp) / f"repo{i}" / ".git" for i, repo in enumerate(repos)}
        plan: dict[int, dict[str, list[Path]]] = defaultdict(lambda: defaultdict(list))
        for path, entry in index.fs.entries.items():
            repo = git_dir_of(path)
            if repo not in targets:
                continue
            index.repo_layers[repo] = min(index.repo_layers.get(repo, entry.layer), entry.layer)
            rel = path[len(repo) :].lstrip("/")
            target = targets[repo] / rel if rel else targets[repo]
            if entry.kind == DIR:
                target.mkdir(parents=True, exist_ok=True)
            elif entry.kind == FILE:
                plan[entry.layer][entry.hardlink or path].append(target)
        for number, wanted in sorted(plan.items()):
            layer = result.layers[number - 1]
            try:
                _extract(archive, layer, wanted)
            except (LayerError, ArchiveError, OSError) as exc:
                result.notes.append(
                    Note(f"cannot copy .git files out of layer {number}: {exc}", "error")
                )
                return
        for repo, gitdir in targets.items():
            gitdir.mkdir(parents=True, exist_ok=True)
            try:
                report = analyze(gitdir, repo, git)
            except (GitError, OSError) as exc:
                result.notes.append(Note(f"cannot analyze {repo}: {exc}", "error"))
                continue
            result.notes.extend(Note(note) for note in report.notes)
            index.repos.append(report)


def _extract(archive: ImageArchive, layer: LayerInfo, wanted: dict[str, list[Path]]) -> None:
    remaining = set(wanted)
    with archive.open(layer.member) as handle:
        _, tar = open_layer(handle)
        if tar is None:
            return
        with tar:
            for info in tar:
                path = normalize(info.name)
                if path not in remaining or not info.isreg():
                    continue
                remaining.discard(path)
                source = tar.extractfile(info)
                if source is None:
                    continue
                first, *rest = wanted[path]
                first.parent.mkdir(parents=True, exist_ok=True)
                with open(first, "wb") as out:
                    shutil.copyfileobj(source, out, 1 << 20)
                for target in rest:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(first, target)
                if not remaining:
                    break
