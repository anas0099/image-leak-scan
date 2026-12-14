"""Stream the entries of one layer tarball.

A layer is a tar file, plain or compressed. It is read once, front to back. Every
regular file is hashed (SHA-256) while it streams past, and small files outside
system directories are kept in memory just long enough to look for credentials.
Whiteouts (``.wh.<name>``) and opaque-directory markers (``.wh..wh..opq``) are
collected separately so the caller can apply them before the layer's own files.
"""

from __future__ import annotations

import hashlib
import posixpath
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO

from image_leak_scan.archive import GZIP_MAGIC, ZSTD_MAGIC
from image_leak_scan.patterns import CONTENT_LIMIT, secret_kinds, wants_content

try:  # Python 3.14+
    from compression import zstd as _zstd  # type: ignore[import-not-found]  # noqa: F401
except ImportError:  # pragma: no cover - depends on the Python version
    HAVE_ZSTD = False
else:  # pragma: no cover - depends on the Python version
    HAVE_ZSTD = True

_CHUNK = 1 << 20
_WHITEOUT = ".wh."
_OPAQUE = ".wh..wh..opq"
_BZIP2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"

FILE = "file"
DIR = "dir"
SYMLINK = "symlink"
OTHER = "other"


class LayerError(Exception):
    """A layer could not be read."""


@dataclass(slots=True)
class Entry:
    """One path in one layer."""

    path: str
    layer: int
    kind: str
    size: int = 0
    sha256: str | None = None
    link: str | None = None
    hardlink: str | None = None
    secrets: tuple[str, ...] = ()


@dataclass
class LayerContents:
    """What a layer adds, and what it removes from the layers below."""

    entries: list[Entry] = field(default_factory=list)
    whiteouts: list[str] = field(default_factory=list)
    opaques: list[str] = field(default_factory=list)


def normalize(name: str) -> str | None:
    """Absolute, normalized path for a tar member name; None for the root."""
    path = posixpath.normpath("/" + name.lstrip("/"))
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    return None if path == "/" else path


def detect_compression(head: bytes) -> str:
    """``gzip``, ``zstd``, ``bzip2``, ``xz``, ``tar`` (uncompressed) or ``unknown``."""
    if head.startswith(GZIP_MAGIC):
        return "gzip"
    if head.startswith(ZSTD_MAGIC):
        return "zstd"
    if head.startswith(_BZIP2_MAGIC):
        return "bzip2"
    if head.startswith(_XZ_MAGIC):
        return "xz"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if not head or not head.strip(b"\0"):
        return "tar"  # empty layer: zero or more zero blocks
    return "unknown"


_MODES = {"gzip": "r|gz", "bzip2": "r|bz2", "xz": "r|xz", "zstd": "r|zst", "tar": "r|"}


def open_layer(handle: IO[bytes]) -> tuple[str, tarfile.TarFile | None]:
    """Detect the compression of a seekable layer blob and open it as a tar stream.

    Returns None instead of a tar file for a zero-byte layer.
    """
    head = handle.read(512)
    handle.seek(0)
    compression = detect_compression(head)
    if compression == "unknown":
        raise LayerError("unknown compression (not tar, gzip, zstd, bzip2 or xz)")
    if compression == "zstd" and not HAVE_ZSTD:
        raise LayerError("zstd compression, which needs Python 3.14 or later to read")
    if not head:
        return compression, None
    try:
        return compression, tarfile.open(fileobj=handle, mode=_MODES[compression])
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise LayerError(f"cannot open {compression} layer: {exc}") from None


Inspector = Callable[[str, bytes], tuple[str, ...]]


def read_layer(
    handle: IO[bytes],
    number: int,
    inspect: Inspector = secret_kinds,
) -> tuple[str, LayerContents]:
    """Read every entry of a layer. Returns the compression and the contents."""
    compression, tar = open_layer(handle)
    contents = LayerContents()
    if tar is None:
        return compression, contents
    seen: dict[str, Entry] = {}
    try:
        for info in tar:
            _add_member(tar, info, number, contents, seen, inspect)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise LayerError(f"{compression} layer is truncated or corrupt: {exc}") from None
    finally:
        tar.close()
    return compression, contents


def _add_member(
    tar: tarfile.TarFile,
    info: tarfile.TarInfo,
    number: int,
    contents: LayerContents,
    seen: dict[str, Entry],
    inspect: Inspector,
) -> None:
    path = normalize(info.name)
    if path is None:
        return
    parent, name = posixpath.split(path)
    if name.startswith(_WHITEOUT):
        if name == _OPAQUE:
            contents.opaques.append(parent)
        elif not name.startswith(_WHITEOUT + _WHITEOUT):  # skip aufs metadata (.wh..wh.*)
            contents.whiteouts.append(posixpath.join(parent, name[len(_WHITEOUT) :]))
        return
    if info.isreg():
        entry = _read_file(tar, info, path, number, inspect)
    elif info.islnk():
        target = normalize(info.linkname)
        source = seen.get(target or "")
        entry = Entry(path, number, FILE, hardlink=target)
        if source is not None:
            entry.size, entry.sha256, entry.secrets = source.size, source.sha256, source.secrets
            entry.hardlink = source.hardlink or target
    elif info.issym():
        entry = Entry(path, number, SYMLINK, link=info.linkname)
    elif info.isdir():
        entry = Entry(path, number, DIR)
    else:
        entry = Entry(path, number, OTHER)
    seen[path] = entry
    contents.entries.append(entry)


def _read_file(
    tar: tarfile.TarFile, info: tarfile.TarInfo, path: str, number: int, inspect: Inspector
) -> Entry:
    digest = hashlib.sha256()
    keep = wants_content(path, info.size)
    kept = bytearray()
    handle = tar.extractfile(info)
    if handle is not None:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
            if keep and len(kept) < CONTENT_LIMIT:
                kept += chunk[: CONTENT_LIMIT - len(kept)]
    secrets = inspect(path, bytes(kept)) if keep else ()
    return Entry(path, number, FILE, size=info.size, sha256=digest.hexdigest(), secrets=secrets)
