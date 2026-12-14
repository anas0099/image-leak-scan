"""Reading `docker save` archives: layouts, outer compression and layer metadata."""

from __future__ import annotations

import gzip
import io
import tarfile
from pathlib import Path

import pytest

from image_leak_scan.archive import ArchiveError, ImageArchive
from image_leak_scan.scanner import ScanOptions, scan_archive

from helpers import LAYOUTS, Layer, save_tar


def two_layers() -> list[Layer]:
    return [
        Layer("ADD rootfs.tar / # buildkit").dir("/etc").file("/etc/os-release", "ID=demo\n"),
        Layer("COPY app.py /app/app.py # buildkit").dir("/app").file("/app/app.py", "print(1)\n"),
    ]


@pytest.mark.parametrize("layout", LAYOUTS)
def test_every_layout_yields_one_image_with_ordered_layers(tmp_path: Path, layout: str) -> None:
    archive = save_tar(tmp_path / "image.tar", two_layers(), layout=layout, tag="demo:1")
    with ImageArchive(archive) as opened:
        (spec,) = opened.images()
    assert len(spec.layers) == 2
    assert spec.config["rootfs"]["diff_ids"][0].startswith("sha256:")
    assert spec.name.endswith("demo:1")
    (result,) = scan_archive(archive)
    assert [layer.number for layer in result.layers] == [1, 2]
    assert result.layers[1].created_by == "COPY app.py /app/app.py # buildkit"
    assert result.layers[0].diff_id and result.layers[0].diff_id.startswith("sha256:")
    assert set(result.layer(1).to_dict()) >= {"digest", "diff_id", "created_by", "compression"}
    assert result.findings == []
    assert result.complete


def test_oci_layout_skips_attestations_and_unsaved_platforms(tmp_path: Path) -> None:
    archive = save_tar(tmp_path / "image.tar", two_layers(), layout="oci", tag="demo:2")
    with ImageArchive(archive) as opened:
        specs = opened.images()
    assert len(specs) == 1
    assert specs[0].platform == "linux/arm64"
    assert specs[0].tags == ["demo:2"]


def test_gzipped_archive_is_read(tmp_path: Path) -> None:
    archive = save_tar(tmp_path / "image.tar", two_layers(), gzip_archive=True)
    assert archive.suffix == ".gz"
    (result,) = scan_archive(archive)
    assert len(result.layers) == 2 and result.complete


def test_display_name_override(tmp_path: Path) -> None:
    archive = save_tar(tmp_path / "image.tar", two_layers())
    (result,) = scan_archive(archive, ScanOptions(name="my-image:dev"))
    assert result.name == "my-image:dev"


def test_not_a_tar(tmp_path: Path) -> None:
    bogus = tmp_path / "image.tar"
    bogus.write_bytes(b"definitely not a tar file" * 40)
    with pytest.raises(ArchiveError, match="not a tar archive"):
        ImageArchive(bogus)


def test_zstd_archive_is_refused(tmp_path: Path) -> None:
    bogus = tmp_path / "image.tar.zst"
    bogus.write_bytes(b"\x28\xb5\x2f\xfd" + b"\0" * 100)
    with pytest.raises(ArchiveError, match="zstd"):
        ImageArchive(bogus)


def test_tar_without_manifest(tmp_path: Path) -> None:
    path = tmp_path / "plain.tar"
    with tarfile.open(path, "w") as tar:
        info = tarfile.TarInfo("hello.txt")
        info.size = 5
        tar.addfile(info, io.BytesIO(b"hello"))
    with ImageArchive(path) as opened, pytest.raises(ArchiveError, match="docker save"):
        opened.images()


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ArchiveError, match="cannot read"):
        ImageArchive(tmp_path / "missing.tar")


def test_corrupt_gzip_archive(tmp_path: Path) -> None:
    path = tmp_path / "image.tar.gz"
    path.write_bytes(gzip.compress(bytes(range(256)) * 64)[:200])
    with pytest.raises(ArchiveError, match="cannot decompress"):
        ImageArchive(path)


def test_missing_layer_is_reported_not_fatal(tmp_path: Path) -> None:
    archive = save_tar(tmp_path / "image.tar", two_layers(), layout="legacy")
    # Rewrite the archive without the second layer's blob.
    pruned = tmp_path / "pruned.tar"
    with tarfile.open(archive) as src, tarfile.open(pruned, "w") as dst:
        layers = [m for m in src.getmembers() if m.name.endswith("layer.tar")]
        for member in src.getmembers():
            if member.name != layers[1].name:
                dst.addfile(member, src.extractfile(member))
    (result,) = scan_archive(pruned)
    assert not result.complete
    assert result.layers[1].error and "missing" in result.layers[1].error
    assert "layer 2" in result.notes[0].message
