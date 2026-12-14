"""End to end with a real Docker daemon: build, save and scan. Skipped without Docker."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from image_leak_scan.docker import remove_image

from helpers import run_cli

pytestmark = pytest.mark.docker

ROOT = Path(__file__).resolve().parent.parent
SOLVE = (
    "#!/bin/sh\nset -eu\n"
    "sed -i 's/return xs\\[0\\]/return sorted(xs)[len(xs) \\/\\/ 2]/' /app/stats.py\n"
)


def make_task(root: Path) -> Path:
    files = {
        "task.toml": '[task]\nname = "ils-e2e/copy-then-delete"\n',
        "instruction.md": "Fix median() in /app/stats.py.\n",
        "environment/Dockerfile": (
            "FROM busybox:1.36\nCOPY solve.sh /opt/solve.sh\nRUN rm /opt/solve.sh\n"
        ),
        "environment/solve.sh": SOLVE,
        "solution/solve.sh": SOLVE,
        "tests/test.sh": "#!/bin/sh\npython3 -m pytest /tests -rA\n",
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def test_copied_then_deleted_solution_is_found(tmp_path: Path, capsys) -> None:
    task = make_task(tmp_path / "task")
    sarif = tmp_path / "ils.sarif"
    code, _, err = run_cli(
        capsys, "scan", "-q", "--task", str(task), "--format", "sarif", "-o", str(sarif)
    )
    assert code == 1, err
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    tag = results[0]["properties"]["image"]
    try:
        by_rule = {r["ruleId"]: r for r in results if r["properties"]["path"] == "/opt/solve.sh"}
        assert {"ILS101", "ILS103"} <= set(by_rule)
        assert by_rule["ILS101"]["level"] == "error"
        assert "deleted by layer" in by_rule["ILS101"]["message"]["text"]
        assert "identical to solution/solve.sh" in by_rule["ILS103"]["message"]["text"]
        region = by_rule["ILS103"]["locations"][0]["physicalLocation"]["region"]
        assert region == {"startLine": 2}, "anchored to the COPY line"

        # The same image, scanned by reference without the task: no known answers, but
        # the deleted answer-named file is still reported.
        code, out, _ = run_cli(capsys, "scan", "--format", "json", tag)
        assert code == 1
        findings = json.loads(out)["images"][0]["findings"]
        rules = {(f["rule"], f["path"]) for f in findings}
        assert ("ILS101", "/opt/solve.sh") in rules
        assert not any(rule == "ILS103" for rule, _ in rules)
    finally:
        remove_image(tag)


def test_example_task(capsys) -> None:
    code, out, err = run_cli(
        capsys, "scan", "-q", "--task", str(ROOT / "examples" / "leaky-task"), "--format", "json"
    )
    assert code == 1, err
    (image,) = json.loads(out)["images"]
    try:
        found = {(f["rule"], f["path"]) for f in image["findings"]}
        assert ("ILS101", "/app/fix.patch") in found
        assert ("ILS103", "/app/fix.patch") in found
        categories = {f["details"]["category"] for f in image["findings"] if f["rule"] == "ILS102"}
        assert categories == {"refs", "special", "reflog"}
    finally:
        remove_image(image["name"])
