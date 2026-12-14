"""Read ``docker save`` archives.

Two layouts exist. The legacy one has a ``manifest.json`` whose ``Layers`` point at
``<id>/layer.tar`` files. Docker 25 and later write an OCI image layout instead
(``oci-layout``, ``index.json`` and ``blobs/sha256/...``) and keep a ``manifest.json``
that points into ``blobs/``. Tools such as ``buildx --output type=oci`` write the OCI
layout without ``manifest.json``; then the images are found through ``index.json``.

The archive is opened for random access, so layers can be read in image order
whatever order they were written in. Nothing is extracted.
"""

from __future__ import annotations

import gzip
import json
import shutil
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

GZIP_MAGIC = b"\x1f\x8b"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

_INDEX_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
_MAX_INDEX_DEPTH = 4


class ArchiveError(Exception):
    """The file is not a readable ``docker save`` archive."""


@dataclass(frozen=True)
class LayerRef:
    """Where one layer lives inside the archive."""

    member: str
    digest: str | None = None
    media_type: str | None = None


@dataclass
class ImageSpec:
    """One image described by the archive."""

    tags: list[str] = field(default_factory=list)
    image_id: str | None = None
    config: dict[str, Any] = field(default_factory=dict)
    layers: list[LayerRef] = field(default_factory=list)
    platform: str | None = None

    @property
    def name(self) -> str:
        if self.tags:
            return self.tags[0]
        if self.image_id:
            return self.image_id.split(":", 1)[-1][:12]
        return "image"


def clean_member(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def _blob_member(digest: str) -> str:
    algorithm, _, encoded = digest.partition(":")
    return f"blobs/{algorithm}/{encoded}"


def _digest_of_member(member: str) -> str | None:
    parts = member.split("/")
    if len(parts) == 3 and parts[0] == "blobs":
        return f"{parts[1]}:{parts[2]}"
    return None


def _config_id(member: str) -> str | None:
    digest = _digest_of_member(member)
    if digest:
        return digest
    stem = member.rsplit("/", 1)[-1].removesuffix(".json")
    return f"sha256:{stem}" if len(stem) == 64 else None


class ImageArchive:
    """A ``docker save`` tar file, opened for random access."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        try:
            with open(path, "rb") as handle:
                magic = handle.read(4)
        except OSError as exc:
            raise ArchiveError(f"cannot read {path}: {exc.strerror or exc}") from None
        source = path
        if magic.startswith(GZIP_MAGIC):
            source = self._gunzip(path)
        elif magic == ZSTD_MAGIC:
            raise ArchiveError(
                f"{path} is zstd-compressed; decompress it first (zstd -d) and scan the tar"
            )
        try:
            self._tar = tarfile.open(source, "r:")  # noqa: SIM115 - closed by close()
            members = self._tar.getmembers()
        except (tarfile.TarError, OSError) as exc:
            self.close()
            raise ArchiveError(f"{path} is not a tar archive: {exc}") from None
        self._members = {clean_member(m.name): m for m in members}

    def _gunzip(self, path: Path) -> Path:
        self._tmp = tempfile.TemporaryDirectory(prefix="ils-archive-")
        target = Path(self._tmp.name) / "image.tar"
        try:
            with gzip.open(path, "rb") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        except (OSError, EOFError) as exc:
            self.close()
            raise ArchiveError(f"cannot decompress {path}: {exc}") from None
        return target

    def close(self) -> None:
        tar = getattr(self, "_tar", None)
        if tar is not None:
            tar.close()
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def __enter__(self) -> ImageArchive:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # Members ---------------------------------------------------------------------

    def has(self, name: str) -> bool:
        return clean_member(name) in self._members

    def size(self, name: str) -> int | None:
        member = self._members.get(clean_member(name))
        return member.size if member is not None and member.isfile() else None

    def open(self, name: str) -> IO[bytes]:
        member = self._members.get(clean_member(name))
        if member is None:
            raise ArchiveError(f"{name} is missing from the archive")
        handle = self._tar.extractfile(member)
        if handle is None:
            raise ArchiveError(f"{name} is not a file in the archive")
        return handle

    def read_json(self, name: str) -> Any:
        with self.open(name) as handle:
            try:
                return json.load(handle)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ArchiveError(f"{name} in the archive is not valid JSON: {exc}") from None

    # Images ----------------------------------------------------------------------

    def images(self) -> list[ImageSpec]:
        """Every image in the archive, preferring ``manifest.json`` when present."""
        if self.has("manifest.json"):
            images = self._from_manifest_json()
        elif self.has("index.json"):
            images = []
            self._walk_index(self.read_json("index.json"), None, 0, images)
        else:
            raise ArchiveError(
                f"{self.path} has neither manifest.json nor index.json; "
                "is it the output of `docker save`?"
            )
        if not images:
            raise ArchiveError(f"{self.path} does not contain any image")
        return images

    def _from_manifest_json(self) -> list[ImageSpec]:
        entries = self.read_json("manifest.json")
        if not isinstance(entries, list):
            raise ArchiveError("manifest.json is not a list of images")
        images: list[ImageSpec] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            config_member = clean_member(str(entry.get("Config") or ""))
            config = (
                self.read_json(config_member) if config_member and self.has(config_member) else {}
            )
            layers = [
                LayerRef(
                    member=clean_member(str(path)),
                    digest=_digest_of_member(clean_member(str(path))),
                )
                for path in entry.get("Layers") or []
            ]
            images.append(
                ImageSpec(
                    tags=[str(tag) for tag in entry.get("RepoTags") or []],
                    image_id=_config_id(config_member) if config_member else None,
                    config=config if isinstance(config, dict) else {},
                    layers=layers,
                )
            )
        return images

    def _walk_index(
        self, index: Any, name: str | None, depth: int, images: list[ImageSpec]
    ) -> None:
        if not isinstance(index, dict) or depth > _MAX_INDEX_DEPTH:
            return
        for descriptor in index.get("manifests") or []:
            if not isinstance(descriptor, dict) or "digest" not in descriptor:
                continue
            annotations = descriptor.get("annotations") or {}
            if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                continue
            member = _blob_member(str(descriptor["digest"]))
            if not self.has(member):
                continue  # another platform that was not saved
            ref = (
                annotations.get("io.containerd.image.name")
                or annotations.get("org.opencontainers.image.ref.name")
                or name
            )
            document = self.read_json(member)
            if not isinstance(document, dict):
                continue
            media_type = descriptor.get("mediaType") or document.get("mediaType")
            if media_type in _INDEX_TYPES or "manifests" in document:
                self._walk_index(document, ref, depth + 1, images)
            elif "layers" in document:
                spec = self._from_oci_manifest(document, ref, descriptor.get("platform"))
                if spec is not None:
                    images.append(spec)

    def _from_oci_manifest(
        self, manifest: dict[str, Any], ref: str | None, platform: Any
    ) -> ImageSpec | None:
        layers: list[LayerRef] = []
        for layer in manifest.get("layers") or []:
            media_type = str(layer.get("mediaType") or "")
            if media_type and "tar" not in media_type and "rootfs" not in media_type:
                return None  # an attestation or artifact manifest, not a filesystem
            layers.append(
                LayerRef(_blob_member(str(layer["digest"])), str(layer["digest"]), media_type)
            )
        config_digest = str((manifest.get("config") or {}).get("digest") or "")
        config_member = _blob_member(config_digest) if config_digest else ""
        config = self.read_json(config_member) if config_member and self.has(config_member) else {}
        platform_text = None
        if isinstance(platform, dict) and platform.get("os"):
            platform_text = "/".join(
                str(platform[key]) for key in ("os", "architecture", "variant") if platform.get(key)
            )
        return ImageSpec(
            tags=[ref] if ref else [],
            image_id=config_digest or None,
            config=config if isinstance(config, dict) else {},
            layers=layers,
            platform=platform_text,
        )
