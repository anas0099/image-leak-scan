"""The `ils` command line: inputs, exit codes, formats and rule selection."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from image_leak_scan import __version__
from image_leak_scan.rules import all_rules

from helpers import Layer, run_cli, save_tar

ROOT = Path(__file__).resolve().parent.parent
SOLVE = "#!/bin/bash\nset -euo pipefail\nsed -i 's/return xs\\[0\\]/return sorted(xs)/' stats.py\n"


def leaky_tar(tmp_path: Path) -> Path:
    return save_tar(
        tmp_path / "leaky.tar",
        [
            Layer("ADD rootfs.tar / # buildkit").dir("/app").file("/app/stats.py", "x"),
            Layer("COPY solve.sh /opt/solve.sh # buildkit")
            .dir("/opt")
            .file("/opt/solve.sh", SOLVE),
            Layer("RUN /bin/sh -c rm /opt/solve.sh # buildkit").whiteout("/opt/solve.sh"),
        ],
    )


def warning_tar(tmp_path: Path) -> Path:
    return save_tar(tmp_path / "warn.tar", [Layer().dir("/app").file("/app/notes.diff", "d")])


def clean_tar(tmp_path: Path) -> Path:
    return save_tar(tmp_path / "clean.tar", [Layer().dir("/app").file("/app/main.py", "print()")])


def make_task(tmp_path: Path) -> Path:
    root = tmp_path / "task"
    files = {
        "task.toml": '[task]\nname = "demo/leaky"\n',
        "instruction.md": "Fix it.\n",
        "environment/Dockerfile": (
            "FROM alpine:3.21\nCOPY solve.sh /opt/solve.sh\nRUN rm /opt/solve.sh\n"
        ),
        "environment/solve.sh": "different content from the oracle, so not shared\n",
        "solution/solve.sh": SOLVE,
        "tests/test.sh": "#!/bin/bash\npytest /tests/test_outputs.py -rA\n",
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def test_exit_codes_follow_fail_on(tmp_path: Path, capsys) -> None:
    leaky, warn, clean = leaky_tar(tmp_path), warning_tar(tmp_path), clean_tar(tmp_path)
    code, out, _ = run_cli(capsys, "scan", "--tar", str(leaky))
    assert code == 1 and "ILS101" in out
    assert run_cli(capsys, "scan", "--tar", str(leaky), "--fail-on", "never")[0] == 0
    assert run_cli(capsys, "scan", "--tar", str(warn))[0] == 0
    assert run_cli(capsys, "scan", "--tar", str(warn), "--fail-on", "warning")[0] == 1
    code, out, _ = run_cli(capsys, "scan", "--tar", str(clean))
    assert code == 0 and "No leaks found (1 image)." in out


def test_task_with_tar_uses_known_answers_and_anchors_sarif(tmp_path: Path, capsys) -> None:
    task = make_task(tmp_path)
    out_file = tmp_path / "reports" / "ils.sarif"
    code, out, _ = run_cli(
        capsys,
        "scan",
        "--tar",
        str(leaky_tar(tmp_path)),
        "--task",
        str(task),
        "--format",
        "sarif",
        "-o",
        str(out_file),
    )
    assert code == 1 and out == ""
    results = json.loads(out_file.read_text())["runs"][0]["results"]
    known = [r for r in results if r["ruleId"] == "ILS103"]
    assert len(known) == 1
    assert "identical to solution/solve.sh" in known[0]["message"]["text"]
    physical = known[0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"].endswith("task/environment/Dockerfile")
    assert physical["region"]["startLine"] == 2


def test_known_option(tmp_path: Path, capsys) -> None:
    answer = tmp_path / "answers" / "solve.sh"
    answer.parent.mkdir()
    answer.write_text(SOLVE)
    code, out, _ = run_cli(
        capsys, "scan", "--tar", str(leaky_tar(tmp_path)), "--known", str(answer.parent),
        "--format", "json",
    )  # fmt: skip
    findings = json.loads(out)["images"][0]["findings"]
    assert code == 1
    assert [f["details"]["role"] for f in findings if f["rule"] == "ILS103"] == ["known"]


def test_select_and_ignore(tmp_path: Path, capsys) -> None:
    tar = str(leaky_tar(tmp_path))
    code, out, _ = run_cli(capsys, "scan", "--tar", tar, "--format", "json", "--select", "ILS104")
    assert code == 0 and json.loads(out)["images"][0]["findings"] == []
    code, out, _ = run_cli(capsys, "scan", "--tar", tar, "--format", "json", "--ignore", "ils101")
    assert code == 0
    code, _, err = run_cli(capsys, "scan", "--tar", tar, "--select", "ILS999")
    assert code == 2 and "ILS999 does not match any rule" in err


def test_usage_errors(tmp_path: Path, capsys) -> None:
    tar = str(clean_tar(tmp_path))
    cases = [
        (["scan"], "give an image reference, --tar FILE or --task DIR"),
        (["scan", "alpine:3.21", "--tar", tar], "not both"),
        (["scan", "--tar", str(tmp_path / "missing.tar")], "no such file"),
        (["scan", "--tar", tar, "--known", str(tmp_path / "nope")], "no such file or directory"),
        (["scan", "--tar", tar, "--dockerfile", str(tmp_path / "nope")], "no such file"),
        (["scan", "--task", str(tmp_path / "nope")], "no such task directory"),
    ]
    for args, message in cases:
        code, _, err = run_cli(capsys, *args)
        assert code == 2, args
        assert message in err, (args, err)
    bogus = tmp_path / "bogus.tar"
    bogus.write_bytes(b"not a tar" * 100)
    code, _, err = run_cli(capsys, "scan", "--tar", str(bogus))
    assert code == 2 and "not a tar archive" in err


def test_incomplete_scan_exits_two(tmp_path: Path, capsys) -> None:
    tar = save_tar(
        tmp_path / "zstd.tar",
        [Layer().dir("/app"), Layer(compression="unknown").file("/app/x", "x")],
    )
    code, out, err = run_cli(capsys, "scan", "--tar", str(tar))
    assert code == 2
    assert "not scanned" in out and "scan is incomplete" in err


# --- docker, with a fake CLI ------------------------------------------------------------


@pytest.fixture
def fake_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A `docker` on PATH that logs its arguments and saves a prepared tar."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "docker.log"
    script = bin_dir / "docker"
    script.write_text(
        f"#!{sys.executable}\n"
        "import os, shutil, sys\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['FAKE_DOCKER_LOG'], 'a') as log:\n"
        "    log.write(' '.join(args) + '\\n')\n"
        "if args[0] == 'build':\n"
        "    print('#1 building')\n"
        "    sys.exit(int(os.environ.get('FAKE_DOCKER_BUILD_EXIT', '0')))\n"
        "if args[:2] == ['image', 'save']:\n"
        "    if args[-1] == 'missing:1':\n"
        "        print('Error response from daemon: No such image: missing:1', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    shutil.copy(os.environ['FAKE_DOCKER_TAR'], args[args.index('--output') + 1])\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(log))
    monkeypatch.setenv("FAKE_DOCKER_TAR", str(leaky_tar(tmp_path)))
    return log


def test_task_is_built_labeled_and_saved(tmp_path: Path, capsys, fake_docker: Path) -> None:
    task = make_task(tmp_path)
    code, out, err = run_cli(capsys, "scan", "--task", str(task), "--format", "json")
    assert code == 1
    build, save = fake_docker.read_text().splitlines()
    assert build.startswith("build --label image-leak-scan=1 --tag ils-demo-leaky:")
    assert build.endswith(f"--file {task / 'environment' / 'Dockerfile'} {task / 'environment'}")
    tag = build.split("--tag ")[1].split()[0]
    assert save == f"image save --output {save.split('--output ')[1].split()[0]} {tag}"
    assert "#1 building" in err, "build output goes to stderr"
    data = json.loads(out)
    assert data["images"][0]["name"] == tag
    assert "ILS103" in {f["rule"] for f in data["images"][0]["findings"]}


def test_quiet_hides_build_output(tmp_path: Path, capsys, fake_docker: Path) -> None:
    code, _, err = run_cli(capsys, "scan", "-q", "--task", str(make_task(tmp_path)))
    assert code == 1 and "#1 building" not in err


def test_image_reference_is_saved(tmp_path: Path, capsys, fake_docker: Path) -> None:
    code, out, _ = run_cli(capsys, "scan", "leaky:1")
    assert code == 1 and out.startswith("leaky:1 (3 layers)")
    code, _, err = run_cli(capsys, "scan", "missing:1")
    assert code == 2 and "No such image: missing:1" in err


def test_build_failure(tmp_path: Path, capsys, fake_docker: Path, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_DOCKER_BUILD_EXIT", "1")
    code, _, err = run_cli(capsys, "scan", "--task", str(make_task(tmp_path)))
    assert code == 2 and "docker build" in err and "failed" in err


def test_docker_not_installed(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    code, _, err = run_cli(capsys, "scan", "alpine:3.21")
    assert code == 2 and "docker CLI was not found" in err


# --- rules, version, module ---------------------------------------------------------------


def test_rules_listing(capsys) -> None:
    code, out, _ = run_cli(capsys, "rules")
    assert code == 0
    for registered in all_rules():
        assert registered.id in out and registered.info.name in out
    payload = json.loads(run_cli(capsys, "rules", "--format", "json")[1])
    assert [r["id"] for r in payload] == ["ILS101", "ILS102", "ILS103", "ILS104", "ILS105"]
    assert set(payload[0]) == {"id", "name", "severity", "summary", "rationale", "hint"}


def test_readme_rule_table_is_current(capsys) -> None:
    table = run_cli(capsys, "rules", "--format", "markdown")[1]
    readme = (ROOT / "README.md").read_text()
    start, end = "<!-- rules:start -->\n", "<!-- rules:end -->"
    assert start in readme and end in readme
    current = readme.split(start, 1)[1].split(end, 1)[0]
    assert current == table, "regenerate with `ils rules --format markdown`"


def test_version(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        run_cli(capsys, "--version")
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"image-leak-scan {__version__}"


def test_python_dash_m(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "image_leak_scan", "scan", "--tar", str(clean_tar(tmp_path))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "No leaks found" in proc.stdout
