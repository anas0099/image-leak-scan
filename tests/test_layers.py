"""Layer reading and replay: compression, whiteouts, opaque directories, hardlinks."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest

from image_leak_scan.layers import (
    HAVE_ZSTD,
    LayerError,
    detect_compression,
    normalize,
    read_layer,
)
from image_leak_scan.replay import DELETED, REPLACED, Filesystem

from helpers import LAYOUTS, Layer, scan


def read(layer: Layer, number: int = 1):
    stored, _ = layer.blob()
    return read_layer(io.BytesIO(stored), number)


def replay(*layers: Layer) -> Filesystem:
    fs = Filesystem()
    for number, layer in enumerate(layers, start=1):
        _, contents = read(layer, number)
        fs.apply(number, contents)
    return fs


def hidden(fs: Filesystem) -> dict[str, tuple[int, int, str]]:
    return {r.entry.path: (r.entry.layer, r.by_layer, r.how) for r in fs.hidden_files()}


@pytest.mark.parametrize("compression", ["none", "gzip", "bzip2", "xz"])
def test_every_supported_compression_reads_the_same(compression: str) -> None:
    layer = Layer(compression=compression).dir("/app").file("/app/a.txt", "hello\n")
    name, contents = read(layer)
    assert name == ("tar" if compression == "none" else compression)
    (entry,) = [e for e in contents.entries if e.path == "/app/a.txt"]
    assert entry.sha256 == hashlib.sha256(b"hello\n").hexdigest()
    assert entry.size == 6 and entry.layer == 1


def test_detect_compression() -> None:
    assert detect_compression(b"\x1f\x8b\x08\x00") == "gzip"
    assert detect_compression(b"\x28\xb5\x2f\xfd") == "zstd"
    assert detect_compression(b"BZh9") == "bzip2"
    assert detect_compression(b"\xfd7zXZ\x00") == "xz"
    assert detect_compression(b"") == "tar"
    assert detect_compression(b"\0" * 1024) == "tar"
    assert detect_compression(b"PK\x03\x04" + b"x" * 600) == "unknown"


def test_empty_layers() -> None:
    assert read_layer(io.BytesIO(b""), 1)[1].entries == []
    assert read_layer(io.BytesIO(b"\0" * 1024), 1)[1].entries == []


def test_unknown_compression_raises() -> None:
    with pytest.raises(LayerError, match="unknown compression"):
        read_layer(io.BytesIO(b"PK\x03\x04" * 200), 1)


def test_truncated_gzip_layer_raises() -> None:
    stored, _ = Layer(compression="gzip").file("/a", "x" * 5000).blob()
    with pytest.raises(LayerError):
        read_layer(io.BytesIO(stored[: len(stored) // 2]), 1)


@pytest.mark.parametrize("compression", ["zstd-garbage", "unknown"])
def test_unreadable_layer_is_reported_and_scan_continues(tmp_path: Path, compression: str) -> None:
    layers = [
        Layer().dir("/app").file("/app/keep.txt", "keep\n"),
        Layer(compression=compression).file("/app/hidden.txt", "?"),
        Layer().file("/app/solution.patch", "--- a\n+++ b\n"),
    ]
    result = scan(tmp_path, layers)
    assert not result.complete
    (note,) = [n for n in result.notes if n.level == "error"]
    assert "layer 2" in note.message and "not scanned" in note.message
    assert result.layers[1].error
    assert result.layers[2].compression == "tar"
    assert any(f.rule_id == "ILS104" for f in result.findings), "later layers still scanned"


@pytest.mark.skipif(not HAVE_ZSTD, reason="needs Python 3.14 compression.zstd")
def test_real_zstd_layer_is_read(tmp_path: Path) -> None:  # pragma: no cover
    result = scan(tmp_path, [Layer(compression="zstd").file("/app/fix.patch", "--- a\n+++ b\n")])
    assert result.complete
    assert result.layers[0].compression == "zstd"


def test_normalize() -> None:
    assert normalize("./app/x.txt") == "/app/x.txt"
    assert normalize("app/dir/") == "/app/dir"
    assert normalize("/app/../etc/passwd") == "/etc/passwd"
    assert normalize("../../escape") == "/escape"
    assert normalize("./") is None


def test_whiteout_hides_a_file_from_a_lower_layer() -> None:
    fs = replay(
        Layer().dir("/app").file("/app/solve.sh", "echo 42\n").file("/app/keep", "k"),
        Layer().whiteout("/app/solve.sh"),
    )
    assert "/app/solve.sh" not in fs.entries and "/app/keep" in fs.entries
    assert hidden(fs) == {"/app/solve.sh": (1, 2, DELETED)}


def test_whiteout_of_a_directory_hides_the_tree() -> None:
    fs = replay(
        Layer()
        .dir("/app")
        .dir("/app/tests")
        .file("/app/tests/a.py", "a")
        .file("/app/tests/b", "b"),
        Layer().whiteout("/app/tests"),
    )
    assert not [p for p in fs.entries if p.startswith("/app/tests")]
    assert {r.root for r in fs.hidden_files()} == {"/app/tests"}
    assert set(hidden(fs)) == {"/app/tests/a.py", "/app/tests/b"}


def test_opaque_dir_hides_lower_contents_but_keeps_its_own() -> None:
    fs = replay(
        Layer().dir("/data").file("/data/old.txt", "old").dir("/data/sub").file("/data/sub/x", "x"),
        Layer().dir("/data").opaque("/data").file("/data/new.txt", "new"),
    )
    assert "/data/new.txt" in fs.entries and "/data" in fs.entries
    assert "/data/old.txt" not in fs.entries and "/data/sub/x" not in fs.entries
    assert hidden(fs) == {"/data/old.txt": (1, 2, DELETED), "/data/sub/x": (1, 2, DELETED)}


def test_opaque_marker_after_the_new_files_in_tar_order() -> None:
    fs = replay(
        Layer().dir("/data").file("/data/old.txt", "old"),
        Layer().dir("/data").file("/data/new.txt", "new").opaque("/data"),
    )
    assert "/data/new.txt" in fs.entries and "/data/old.txt" not in fs.entries


def test_replaced_file_keeps_old_bytes_hidden() -> None:
    fs = replay(
        Layer().dir("/app").file("/app/answer.txt", "42\n"),
        Layer().file("/app/answer.txt", "TODO\n"),
    )
    assert hidden(fs) == {"/app/answer.txt": (1, 2, REPLACED)}


def test_copy_up_with_same_bytes_hides_nothing() -> None:
    fs = replay(
        Layer().dir("/app").file("/app/a.txt", "same"),
        Layer().file("/app/a.txt", "same", mode=0o600),
    )
    assert hidden(fs) == {}


def test_deleted_then_restored_identically_hides_nothing() -> None:
    fs = replay(
        Layer().dir("/app").file("/app/a.txt", "same"),
        Layer().whiteout("/app/a.txt"),
        Layer().file("/app/a.txt", "same"),
    )
    assert hidden(fs) == {}


def test_directory_replaced_by_a_file_and_back() -> None:
    fs = replay(
        Layer().dir("/app").dir("/app/cfg").file("/app/cfg/secret.txt", "s"),
        Layer().file("/app/cfg", "now a file"),
        Layer().file("/app/cfg/again.txt", "dir again"),
    )
    assert fs.entries["/app/cfg"].kind == "dir"
    assert hidden(fs) == {
        "/app/cfg/secret.txt": (1, 2, REPLACED),
        "/app/cfg": (2, 3, REPLACED),
    }


def test_parents_are_created_implicitly() -> None:
    fs = replay(Layer().file("/deep/er/file.txt", "x"))
    assert fs.entries["/deep"].kind == "dir" and fs.entries["/deep/er"].kind == "dir"


def test_hardlink_takes_the_hash_of_its_target() -> None:
    _, contents = read(Layer().dir("/app").file("/app/a", "content").hardlink("/app/b", "/app/a"))
    by_path = {e.path: e for e in contents.entries}
    assert by_path["/app/b"].sha256 == by_path["/app/a"].sha256
    assert by_path["/app/b"].hardlink == "/app/a"


def test_whiteout_of_missing_path_is_ignored() -> None:
    fs = replay(Layer().dir("/app"), Layer().whiteout("/app/never-existed"))
    assert hidden(fs) == {}


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("compression", ["none", "gzip"])
def test_whiteouts_work_in_every_layout(tmp_path: Path, layout: str, compression: str) -> None:
    layers = [
        Layer(compression=compression).dir("/app").file("/app/solve.sh", "echo answer 42\n"),
        Layer(compression=compression).whiteout("/app/solve.sh"),
    ]
    result = scan(tmp_path, layers, layout=layout)
    (finding,) = [f for f in result.findings if f.rule_id == "ILS101"]
    assert finding.path == "/app/solve.sh"
    assert finding.details["hidden_by"] == [2] and finding.details["layers"] == [1]
