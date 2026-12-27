"""Text, JSON and SARIF output."""

from __future__ import annotations

import json
import re
from pathlib import Path

from image_leak_scan import __version__
from image_leak_scan.model import Note
from image_leak_scan.report import render_json, render_sarif, render_text
from image_leak_scan.rules import all_rules
from image_leak_scan.scanner import ScanOptions, scan_archive

from helpers import Layer, save_tar

LINE = re.compile(r"^(?P<loc>\S+): (error|warning|info)\s+ILS\d{3} .+$")
DOCKERFILE = "# leaky\nFROM alpine:3.21\nCOPY fix.patch /app/\nRUN rm /app/fix.patch\n"


def leaky_layers() -> list[Layer]:
    return [
        Layer("ADD rootfs.tar / # buildkit").dir("/app").dir("/tmp").file("/tmp/x.log", "log"),
        Layer("COPY fix.patch /app/ # buildkit").file("/app/fix.patch", "--- a\n+++ b\n"),
        Layer("RUN /bin/sh -c rm /app/fix.patch # buildkit")
        .whiteout("/app/fix.patch")
        .whiteout("/tmp/x.log")
        .dir("/solution")
        .file("/solution/notes.md", "the answer is 42"),
    ]


def results(tmp_path: Path, layers: list[Layer] | None = None, **options):
    archive = save_tar(tmp_path / "image.tar", leaky_layers() if layers is None else layers)
    return scan_archive(archive, ScanOptions(**options))


def test_text_output(tmp_path: Path) -> None:
    text = render_text(results(tmp_path))
    lines = text.splitlines()
    assert lines[0] == "demo:latest (3 layers)"
    finding_lines = [line for line in lines[1:-1] if not line.startswith("  ")]
    assert finding_lines and all(LINE.match(line) for line in finding_lines), finding_lines
    assert "/app/fix.patch: error   ILS101 /app/fix.patch was deleted by layer 3" in text
    assert "demo:latest: info    ILS101 1 other file (3 B)" in text
    assert any(line.startswith("    hint: ") for line in lines)
    assert "  layer 2   " in text and "COPY fix.patch /app/" in text, "legend of cited layers"
    assert "RUN rm /app/fix.patch" in text
    assert lines[-1] == "Found 3 problems (1 error, 1 warning, 1 info) in 1 of 1 image."
    assert "\033[" not in text


def test_text_output_options(tmp_path: Path) -> None:
    scanned = results(tmp_path)
    text = render_text(scanned, color=True, show_hints=False, verbose=True)
    assert "\033[31m" in text and "hint:" not in text
    assert "layer 1" in text, "verbose lists every layer"


def test_text_output_clean_and_incomplete(tmp_path: Path) -> None:
    scanned = results(tmp_path, [Layer().dir("/app").file("/app/main.py", "print()")])
    assert render_text(scanned).splitlines()[-1] == "No leaks found (1 image)."
    scanned[0].notes.append(Note("layer 9 was not scanned: zstd", "error"))
    text = render_text(scanned)
    assert "  note: layer 9 was not scanned: zstd" in text
    assert text.rstrip().endswith("Scan incomplete: see the notes above.")


def test_json_output(tmp_path: Path) -> None:
    data = json.loads(render_json(results(tmp_path)))
    assert data["tool"] == "image-leak-scan" and data["version"] == __version__
    assert data["summary"] == {
        "images": 1,
        "errors": 1,
        "warnings": 1,
        "info": 1,
        "complete": True,
    }
    (image,) = data["images"]
    assert image["name"] == "demo:latest" and image["complete"] is True
    assert [layer["number"] for layer in image["layers"]] == [1, 2, 3]
    assert image["layers"][1]["created_by"] == "COPY fix.patch /app/ # buildkit"
    for finding in image["findings"]:
        assert set(finding) == {"rule", "severity", "message", "path", "layer", "hint", "details"}
    patch = next(f for f in image["findings"] if f["rule"] == "ILS101" and f["path"])
    assert patch["layer"] == 2 and patch["details"]["hidden_by"] == [3]


def test_sarif_shape(tmp_path: Path) -> None:
    sarif = json.loads(render_sarif(results(tmp_path)))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    (run,) = sarif["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "image-leak-scan" and driver["version"] == __version__
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == [r.id for r in all_rules()]
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]
        assert rule["help"]["markdown"].count("**Fix:**") == 1
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
    assert run["invocations"] == [{"executionSuccessful": True}]
    assert {r["level"] for r in run["results"]} == {"error", "warning", "note"}
    for result in run["results"]:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]
        (location,) = result["locations"]
        assert "physicalLocation" not in location
        (logical,) = location["logicalLocations"]
        assert logical["fullyQualifiedName"].startswith("demo:latest:/")
        assert len(result["partialFingerprints"]["ilsFindingHash/v1"]) == 32
        assert result["properties"]["image"] == "demo:latest"


def test_sarif_points_at_the_dockerfile_line(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(DOCKERFILE)
    scanned = results(tmp_path, dockerfile=dockerfile)
    sarif = json.loads(render_sarif(scanned, base=tmp_path))
    by_rule = {(r["ruleId"], r["properties"]["path"]): r for r in sarif["runs"][0]["results"]}
    physical = by_rule[("ILS101", "/app/fix.patch")]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {"uri": "Dockerfile", "uriBaseId": "%SRCROOT%"}
    assert physical["region"] == {"startLine": 3}, "the COPY that added the file"
    solution = by_rule[("ILS104", "/solution")]["locations"][0]["physicalLocation"]
    assert solution["region"] == {"startLine": 4}
    count = by_rule[("ILS101", None)]["locations"][0]["physicalLocation"]
    assert count["region"] == {"startLine": 2}, "image-wide findings point at FROM"


def test_sarif_points_at_the_tar_and_reports_notes(tmp_path: Path) -> None:
    scanned = results(tmp_path, archive_label=tmp_path / "image.tar")
    scanned[0].notes.append(Note("layer 2 was not scanned: zstd", "error"))
    sarif = json.loads(render_sarif(scanned, base=tmp_path))
    run = sarif["runs"][0]
    physical = run["results"][0]["locations"][0]["physicalLocation"]
    assert physical == {"artifactLocation": {"uri": "image.tar", "uriBaseId": "%SRCROOT%"}}
    (invocation,) = run["invocations"]
    assert invocation["executionSuccessful"] is False
    assert invocation["toolExecutionNotifications"][0]["level"] == "error"


def test_sarif_fingerprints_ignore_the_tag(tmp_path: Path) -> None:
    first = results(tmp_path, name="ils-task:aaaaaaaaaaaa")
    second = results(tmp_path, name="ils-task:bbbbbbbbbbbb")
    prints = [
        [r["partialFingerprints"] for r in json.loads(render_sarif(s))["runs"][0]["results"]]
        for s in (first, second)
    ]
    assert prints[0] == prints[1]


def test_no_report_prints_build_argument_values(tmp_path: Path) -> None:
    token = "ghp_" + "a1B2" * 9
    history = f"RUN |2 TOKEN={token} PIN=open sesame /bin/bash -c make # buildkit"
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text('FROM alpine:3.21\nSHELL ["/bin/bash", "-c"]\nRUN make\n')
    scanned = results(
        tmp_path, [Layer(history).file("/app/solution.txt", "42")], dockerfile=dockerfile
    )
    reports = [render_json(scanned), render_sarif(scanned), render_text(scanned, verbose=True)]
    for report in [*reports, repr(scanned)]:
        assert token not in report and "sesame" not in report
    assert "TOKEN=*** PIN=*** /bin/bash -c make" in reports[0]
    assert scanned[0].layer_lines == {1: 3}, "matched before the values were removed"
