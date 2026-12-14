"""Build synthetic ``docker save`` archives and git repositories for the tests."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import tarfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from image_leak_scan.cli import main
from image_leak_scan.model import ScanResult
from image_leak_scan.scanner import ScanOptions, scan_archive

LAYOUTS = ("legacy", "docker", "oci")
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


@dataclass
class Layer:
    """One layer, described entry by entry, in tar order."""

    created_by: str | None = None
    compression: str = "none"  # none, gzip, bzip2, xz, zstd, zstd-garbage, unknown
    entries: list[tuple[str, str, object]] = field(default_factory=list)

    def file(self, path: str, content: bytes | str = b"x", mode: int = 0o644) -> Layer:
        data = content.encode() if isinstance(content, str) else content
        self.entries.append(("file", path, (data, mode)))
        return self

    def dir(self, path: str) -> Layer:
        self.entries.append(("dir", path, None))
        return self

    def symlink(self, path: str, target: str) -> Layer:
        self.entries.append(("symlink", path, target))
        return self

    def hardlink(self, path: str, target: str) -> Layer:
        self.entries.append(("hardlink", path, target))
        return self

    def whiteout(self, path: str) -> Layer:
        parent, _, name = path.rstrip("/").rpartition("/")
        self.entries.append(("file", f"{parent}/.wh.{name}", (b"", 0)))
        return self

    def opaque(self, directory: str) -> Layer:
        self.entries.append(("file", f"{directory.rstrip('/')}/.wh..wh..opq", (b"", 0)))
        return self

    def tree(self, prefix: str, root: Path) -> Layer:
        """Add a directory from disk (dirs, files and symlinks) under ``prefix``."""
        self.dir(prefix)
        for path in sorted(root.rglob("*")):
            target = f"{prefix.rstrip('/')}/{path.relative_to(root).as_posix()}"
            if path.is_symlink():
                self.symlink(target, str(path.readlink()))
            elif path.is_dir():
                self.dir(target)
            else:
                self.file(target, path.read_bytes(), path.stat().st_mode & 0o777)
        return self

    def tar_bytes(self) -> bytes:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for kind, path, value in self.entries:
                info = tarfile.TarInfo(path.lstrip("/"))
                info.mtime = 1_700_000_000
                if kind == "file":
                    data, mode = value  # type: ignore[misc]
                    info.size = len(data)
                    info.mode = mode
                    tar.addfile(info, io.BytesIO(data))
                    continue
                if kind == "dir":
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                elif kind == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = str(value)
                else:
                    info.type = tarfile.LNKTYPE
                    info.linkname = str(value).lstrip("/")
                tar.addfile(info)
        return buffer.getvalue()

    def blob(self) -> tuple[bytes, bytes]:
        """(stored bytes, uncompressed tar bytes)."""
        raw = self.tar_bytes()
        if self.compression == "gzip":
            return gzip.compress(raw, mtime=0), raw
        if self.compression == "bzip2":
            return bz2.compress(raw), raw
        if self.compression == "xz":
            return lzma.compress(raw), raw
        if self.compression == "zstd":
            from compression import zstd  # type: ignore[import-not-found]

            return zstd.compress(raw), raw
        if self.compression == "zstd-garbage":
            return ZSTD_MAGIC + b"\x00not really zstd\x00" * 8, raw
        if self.compression == "unknown":
            return b"PK\x03\x04 this is a zip file, not a layer" * 4, raw
        return raw, raw


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _config(layers: Sequence[Layer], diff_ids: list[str]) -> bytes:
    history = []
    for i, layer in enumerate(layers):
        history.append(
            {"created_by": layer.created_by or f"RUN /bin/sh -c step {i + 1} # buildkit"}
        )
        history.append({"created_by": f"ENV STEP={i + 1}", "empty_layer": True})
    config = {
        "architecture": "arm64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{d}" for d in diff_ids]},
        "history": history,
    }
    return json.dumps(config).encode()


class _Writer:
    def __init__(self, path: Path) -> None:
        self.tar = tarfile.open(path, "w")  # noqa: SIM115 - closed by close()

    def add(self, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mtime = 0
        self.tar.addfile(info, io.BytesIO(data))

    def add_json(self, name: str, value: object) -> None:
        self.add(name, json.dumps(value).encode())

    def close(self) -> None:
        self.tar.close()


def save_tar(
    dest: Path,
    layers: Sequence[Layer],
    *,
    layout: str = "docker",
    tag: str = "demo:latest",
    gzip_archive: bool = False,
) -> Path:
    """Write a ``docker save``-style archive holding one image."""
    blobs = [layer.blob() for layer in layers]
    diff_ids = [_sha(raw) for _, raw in blobs]
    config = _config(layers, diff_ids)
    config_sha = _sha(config)
    writer = _Writer(dest)
    if layout == "legacy":
        layer_paths = []
        for i, (stored, _) in enumerate(blobs):
            layer_id = _sha(f"{i}-{diff_ids[i]}".encode())
            writer.add(f"{layer_id}/VERSION", b"1.0")
            writer.add(f"{layer_id}/layer.tar", stored)
            writer.add_json(f"{layer_id}/json", {"id": layer_id})
            layer_paths.append(f"{layer_id}/layer.tar")
        writer.add(f"{config_sha}.json", config)
        writer.add_json(
            "manifest.json",
            [{"Config": f"{config_sha}.json", "RepoTags": [tag], "Layers": layer_paths}],
        )
        repo, _, version = tag.partition(":")
        writer.add_json("repositories", {repo: {version: layer_paths[-1].split("/")[0]}})
    else:
        layer_descriptors = []
        for (stored, _), layer in zip(blobs, layers, strict=True):
            digest = _sha(stored)
            writer.add(f"blobs/sha256/{digest}", stored)
            media = "application/vnd.oci.image.layer.v1.tar"
            if layer.compression == "gzip":
                media += "+gzip"
            layer_descriptors.append(
                {"mediaType": media, "digest": f"sha256:{digest}", "size": len(stored)}
            )
        writer.add(f"blobs/sha256/{config_sha}", config)
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": f"sha256:{config_sha}",
                    "size": len(config),
                },
                "layers": layer_descriptors,
            }
        ).encode()
        manifest_sha = _sha(manifest)
        writer.add(f"blobs/sha256/{manifest_sha}", manifest)
        manifest_descriptor = {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": f"sha256:{manifest_sha}",
            "size": len(manifest),
            "platform": {"architecture": "arm64", "os": "linux"},
        }
        writer.add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        if layout == "docker":
            writer.add_json(
                "index.json",
                {
                    "schemaVersion": 2,
                    "manifests": [
                        {
                            **manifest_descriptor,
                            "annotations": {"io.containerd.image.name": f"docker.io/library/{tag}"},
                        }
                    ],
                },
            )
            writer.add_json(
                "manifest.json",
                [
                    {
                        "Config": f"blobs/sha256/{config_sha}",
                        "RepoTags": [tag],
                        "Layers": [f"blobs/sha256/{d['digest'][7:]}" for d in layer_descriptors],
                    }
                ],
            )
        else:
            # A multi-platform index as buildx writes it: the saved platform, another
            # platform whose blobs are absent, and an attestation manifest.
            attestation = json.dumps(
                {
                    "schemaVersion": 2,
                    "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                               "digest": f"sha256:{config_sha}", "size": len(config)},
                    "layers": [{"mediaType": "application/vnd.in-toto+json",
                                "digest": f"sha256:{config_sha}", "size": len(config)}],
                }
            ).encode()  # fmt: skip
            attestation_sha = _sha(attestation)
            writer.add(f"blobs/sha256/{attestation_sha}", attestation)
            nested = json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [
                        {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": "sha256:" + "ab" * 32,
                            "size": 1,
                            "platform": {"architecture": "amd64", "os": "linux"},
                        },
                        manifest_descriptor,
                        {
                            "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": f"sha256:{attestation_sha}",
                            "size": len(attestation),
                            "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
                            "platform": {"architecture": "unknown", "os": "unknown"},
                        },
                    ],
                }
            ).encode()
            nested_sha = _sha(nested)
            writer.add(f"blobs/sha256/{nested_sha}", nested)
            writer.add_json(
                "index.json",
                {
                    "schemaVersion": 2,
                    "manifests": [
                        {
                            "mediaType": "application/vnd.oci.image.index.v1+json",
                            "digest": f"sha256:{nested_sha}",
                            "size": len(nested),
                            "annotations": {"org.opencontainers.image.ref.name": tag},
                        }
                    ],
                },
            )
    writer.close()
    if gzip_archive:
        gz = dest.with_name(dest.name + ".gz")
        gz.write_bytes(gzip.compress(dest.read_bytes()))
        dest.unlink()
        return gz
    return dest


def scan(
    tmp_path: Path, layers: Sequence[Layer], *, layout: str = "docker", **options: object
) -> ScanResult:
    """Save ``layers`` as an image and scan it. Returns the single result."""
    archive = save_tar(tmp_path / f"image-{layout}.tar", layers, layout=layout)
    (result,) = scan_archive(archive, ScanOptions(**options))  # type: ignore[arg-type]
    return result


def rules_of(result: ScanResult) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def findings(result: ScanResult, rule_id: str) -> list:
    return [finding for finding in result.findings if finding.rule_id == rule_id]


def run_cli(capsys, *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --- git ------------------------------------------------------------------------------

GIT = shutil.which("git")


def git_env(home: Path, date: str | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Upstream",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Upstream",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
        "LC_ALL": "C",
    }
    if date:
        env["GIT_AUTHOR_DATE"] = date
        env["GIT_COMMITTER_DATE"] = date
    return env


def git(repo: Path, *args: str, date: str | None = None) -> str:
    assert GIT is not None
    proc = subprocess.run(
        [GIT, "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
        cwd=repo,
        env=git_env(repo.parent, date),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def commit(repo: Path, name: str, content: str, message: str, date: str) -> str:
    (repo / name).write_text(content)
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", message, date=date)
    return git(repo, "rev-parse", "HEAD")


def make_repo(root: Path) -> tuple[Path, str, str]:
    """A repository reset to its first commit, the second kept on branch ``fix``.

    Returns (repo path, base sha, fix sha). The reset leaves the fix in the reflog
    and in ORIG_HEAD as well.
    """
    repo = root / "repo"
    repo.mkdir(parents=True)
    git(repo, "init", "-q")
    base = commit(repo, "stats.py", "def median(xs):\n    return xs[len(xs) // 2]\n",
                  "Add median()", "2024-03-01T12:00:00Z")  # fmt: skip
    fix = commit(repo, "stats.py",
                 "def median(xs):\n    xs = sorted(xs)\n    return xs[len(xs) // 2]\n",
                 "Fix median() for unsorted input", "2024-03-08T12:00:00Z")  # fmt: skip
    git(repo, "branch", "fix")
    git(repo, "reset", "-q", "--hard", base)
    return repo, base, fix
