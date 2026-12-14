"""ILS101, ILS103, ILS104 and ILS105 on synthetic images. ILS102 is in test_git.py."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from image_leak_scan.model import Severity
from image_leak_scan.patterns import answer_name_reason, is_system_path, secret_kinds
from image_leak_scan.task import KnownFile

from helpers import Layer, findings, rules_of, scan

SOLUTION = "#!/bin/bash\nsed -i 's/xs\\[0\\]/sorted(xs)[len(xs) \\/\\/ 2]/' /app/stats.py\n"


def known(content: str, label: str = "solution/solve.sh", role: str = "solution", **kw):
    data = content.encode()
    return KnownFile(label, role, hashlib.sha256(data).hexdigest(), len(data), **kw)


# Fake credentials are assembled at run time so that no token-shaped literal is in the
# source tree.
GITHUB_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7R8"
AWS_KEY = "AK" + "IA" + "Q3EGRZ7XKV5NB2LD"
OPENAI_KEY = "sk" + "-" + "proj1234abcdEFGH5678ijklMNOP9012qrst"


# --- ILS101 ---------------------------------------------------------------------------


def test_ils101_reports_a_deleted_answer_file(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer("FROM").dir("/app").file("/app/stats.py", "buggy"),
            Layer("COPY fix.patch /app/ # buildkit").file("/app/fix.patch", "--- a\n+++ b\n"),
            Layer("RUN /bin/sh -c rm /app/fix.patch # buildkit").whiteout("/app/fix.patch"),
        ],
    )
    (finding,) = findings(result, "ILS101")
    assert finding.severity is Severity.ERROR
    assert finding.path == "/app/fix.patch" and finding.layer == 2
    assert finding.message == (
        "/app/fix.patch was deleted by layer 3 but is still readable in layer 2 (patch file)"
    )


def test_ils101_groups_a_deleted_test_directory(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer()
            .dir("/app/tests")
            .file("/app/tests/test_a.py", "a")
            .file("/app/tests/data", "d"),
            Layer().whiteout("/app/tests"),
        ],
    )
    (finding,) = findings(result, "ILS101")
    assert finding.path == "/app/tests"
    assert finding.message.startswith("/app/tests: 2 files deleted by layer 2 are still readable")
    assert finding.details["file_count"] == 2
    assert "test file" in finding.details["reasons"]


def test_ils101_known_answer_and_replacement(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/app").file("/app/stats.py", SOLUTION),
            Layer().file("/app/stats.py", "def median(xs):\n    raise NotImplementedError\n"),
        ],
        known=[known(SOLUTION)],
    )
    (finding,) = findings(result, "ILS101")
    assert "replaced by layer 2, but the earlier version is still readable in layer 1" in (
        finding.message
    )
    assert "identical to solution/solve.sh" in finding.message


def test_ils101_groups_git_history(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/src/.git").file("/src/.git/HEAD", "ref: refs/heads/main\n")
            .file("/src/.git/objects/ab/cdef", b"\x78\x01objects"),
            Layer().whiteout("/src/.git"),
        ],
    )  # fmt: skip
    (finding,) = findings(result, "ILS101")
    assert finding.path == "/src/.git"
    assert "(git history)" in finding.message


def test_ils101_counts_other_hidden_files_as_info(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/var/lib/apt/lists").file("/var/lib/apt/lists/big", "x" * 3000)
            .dir("/tmp").file("/tmp/build.log", "log"),
            Layer().whiteout("/var/lib/apt/lists/big").whiteout("/tmp/build.log"),
        ],
    )  # fmt: skip
    (finding,) = findings(result, "ILS101")
    assert finding.severity is Severity.INFO
    assert finding.path is None
    assert finding.message.startswith("2 other files (3.0 KB) deleted or replaced")
    assert finding.details["examples"][0] == "/var/lib/apt/lists/big", "largest first"


def test_ils101_ignores_patterns_in_system_directories(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/usr/lib/python3/dist-packages/pkg/tests")
            .file("/usr/lib/python3/dist-packages/pkg/tests/test_x.py", "t"),
            Layer().whiteout("/usr/lib/python3/dist-packages/pkg"),
        ],
    )  # fmt: skip
    (finding,) = findings(result, "ILS101")
    assert finding.severity is Severity.INFO


def test_ils101_quiet_when_nothing_is_hidden(tmp_path: Path) -> None:
    result = scan(tmp_path, [Layer().dir("/app").file("/app/fix.patch", "--- a\n")])
    assert findings(result, "ILS101") == []


# --- ILS103 ---------------------------------------------------------------------------


def test_ils103_finds_a_known_file_in_a_deleted_layer(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/opt").file("/opt/run.sh", SOLUTION),
            Layer().whiteout("/opt/run.sh"),
        ],
        known=[known(SOLUTION)],
    )
    (finding,) = findings(result, "ILS103")
    assert finding.severity is Severity.ERROR
    assert finding.message == (
        "/opt/run.sh is identical to solution/solve.sh (the oracle solution); it is in layer 1 "
        "and is hidden by a later layer but still readable"
    )
    assert finding.details["visible"] is False


def test_ils103_reports_each_place_once(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/app").file("/app/a.sh", SOLUTION).hardlink("/app/b.sh", "/app/a.sh"),
            Layer().file("/app/a.sh", SOLUTION, mode=0o755),
        ],
        known=[known(SOLUTION, "tests/test.sh", "tests")],
    )
    hits = findings(result, "ILS103")
    assert [f.path for f in hits] == ["/app/a.sh", "/app/b.sh"]
    assert hits[0].details["layers"] == [1, 2] and hits[0].details["visible"] is True
    assert "(the hidden tests)" in hits[0].message


def test_ils103_downgrades_files_also_in_environment(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [Layer().dir("/data").file("/data/input.csv", SOLUTION)],
        known=[known(SOLUTION, "tests/input.csv", "tests", in_environment=True)],
    )
    (finding,) = findings(result, "ILS103")
    assert finding.severity is Severity.WARNING
    assert "the same file is in environment/" in finding.message


def test_ils103_quiet_without_matches(tmp_path: Path) -> None:
    result = scan(
        tmp_path, [Layer().dir("/app").file("/app/stats.py", "other")], known=[known(SOLUTION)]
    )
    assert findings(result, "ILS103") == []


# --- ILS104 ---------------------------------------------------------------------------


def test_ils104_patch_answer_names_and_folders(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer()
            .dir("/app").file("/app/fix.diff", "diff").file("/app/expected_output.txt", "42")
            .file("/app/Solution.py", "x").file("/app/solver.py", "not an answer")
            .dir("/app/solutions").file("/app/solutions/a.py", "a").file("/app/solutions/b.py", "b")
            .dir("/tests").file("/tests/test_outputs.py", "t")
            .dir("/usr/share/doc").file("/usr/share/doc/fix.patch", "p")
            .dir("/app/.git").file("/app/.git/rebase.patch", "p"),
        ],
    )  # fmt: skip
    by_path = {f.path: f for f in findings(result, "ILS104")}
    assert set(by_path) == {
        "/app/fix.diff",
        "/app/expected_output.txt",
        "/app/Solution.py",
        "/app/solutions",
        "/tests",
    }
    assert all(f.severity is Severity.WARNING for f in by_path.values())
    assert by_path["/app/solutions"].message == (
        "/app/solutions holds 2 files and is named like an answer directory"
    )
    assert by_path["/tests"].message.startswith("/tests holds 1 file at build time")
    assert by_path["/app/fix.diff"].message == (
        "/app/fix.diff looks like an answer artifact (patch file)"
    )


def test_ils104_only_looks_at_the_final_filesystem(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [Layer().dir("/app").file("/app/answer.txt", "42"), Layer().whiteout("/app/answer.txt")],
    )
    assert findings(result, "ILS104") == []
    assert rules_of(result) == ["ILS101"]


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("/app/fix.patch", "patch file"),
        ("/x/changes.DIFF", "patch file"),
        ("/app/solution.tar.gz", "answer-like name"),
        ("/app/expected-output.json", "answer-like name"),
        ("/app/answers.txt", "answer-like name"),
        ("/app/gold_patch.txt", "answer-like name"),
        ("/app/test-patch.sh", None),
        ("/app/solver.py", None),
        ("/app/expected.json", None),
        ("/app/main.py", None),
    ],
)
def test_answer_names(path: str, reason: str | None) -> None:
    assert answer_name_reason(path) == reason


@pytest.mark.parametrize(
    ("path", "system"),
    [
        ("/usr/lib/python3.12/os.py", True),
        ("/usr/src/app/main.py", False),
        ("/usr/local/bin/solve", False),
        ("/opt/venv/lib/python3.12/site-packages/x/tests/a.py", True),
        ("/app/node_modules/x/index.js", True),
        ("/root/.cache/pip/x", True),
        ("/app/main.py", False),
        ("/etc/app.conf", False),
    ],
)
def test_system_paths(path: str, system: bool) -> None:
    assert is_system_path(path) is system


# --- ILS105 ---------------------------------------------------------------------------


def test_ils105_tokens_and_credential_files_without_values(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        [
            Layer().dir("/root").file("/root/.netrc", "machine example.com login a password b\n")
            .dir("/root/.ssh")
            .file("/root/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
            .dir("/app").file("/app/config.py", f"TOKEN = '{GITHUB_TOKEN}'\nAWS = '{AWS_KEY}'\n")
            .file("/app/.env", "DEBUG=1\nAPI_KEY=abc123\n"),
            Layer().whiteout("/root/.netrc"),
        ],
    )  # fmt: skip
    by_path = {f.path: f for f in findings(result, "ILS105")}
    assert set(by_path) == {"/root/.netrc", "/root/.ssh/id_ed25519", "/app/config.py", "/app/.env"}
    assert by_path["/app/config.py"].message == (
        "/app/config.py: GitHub token, AWS access key ID in layer 1"
    )
    assert by_path["/root/.netrc"].message.endswith(
        "in layer 1, hidden by a later layer but still readable"
    )
    assert by_path["/root/.ssh/id_ed25519"].details["kinds"] == [
        "SSH private key file",
        "private key",
    ]
    assert by_path["/app/.env"].severity is Severity.WARNING
    assert by_path["/app/config.py"].severity is Severity.ERROR
    everything = repr(result.findings)
    for secret in (GITHUB_TOKEN, AWS_KEY, "abc123", "password b"):
        assert secret not in everything


def test_ils105_skips_examples_samples_and_system_dirs(tmp_path: Path) -> None:
    example_key = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
    result = scan(
        tmp_path,
        [
            Layer().dir("/app").file("/app/docs.md", f"key: {example_key}\n")
            .file("/app/.env.example", "API_KEY=changeme\n")
            .file("/app/.env", "DEBUG=1\nPORT=8000\n")
            .file("/app/.netrc", "machine example.com login a\n")
            .dir("/usr/lib/python3/dist-packages/botocore")
            .file("/usr/lib/python3/dist-packages/botocore/x.py", f"'{GITHUB_TOKEN}'"),
        ],
    )  # fmt: skip
    assert findings(result, "ILS105") == []


@pytest.mark.parametrize(
    ("path", "content", "kinds"),
    [
        ("/app/a.py", OPENAI_KEY, ("API key (sk-...)",)),
        ("/app/a.py", "sk-this-is-not-a-key-just-a-long-css-class-name", ()),
        ("/root/.aws/credentials", "aws_secret_access_key = x\n", ("AWS credentials file",)),
        ("/root/.pypirc", "[pypi]\npassword = x\n", (".pypirc with a password",)),
        ("/root/.npmrc", "//registry.npmjs.org/:_authToken=x\n", (".npmrc with an auth token",)),
        ("/root/.git-credentials", "https://u:p@example.com\n", ("git credentials file",)),
        ("/root/.docker/config.json", '{"auths": {"r": {"auth": "eA=="}}}',
         ("Docker registry credentials",)),
        ("/root/.docker/config.json", '{"auths": {}}', ()),
        ("/root/.config/gh/hosts.yml", "oauth_token: x\n", ("GitHub CLI token file",)),
        ("/app/blob.bin", b"\0\0" + GITHUB_TOKEN.encode(), ()),
        ("/root/.ssh/id_rsa", "", ()),
    ],
)  # fmt: skip
def test_secret_kinds(path: str, content: str | bytes, kinds: tuple[str, ...]) -> None:
    data = content.encode() if isinstance(content, str) else content
    assert secret_kinds(path, data) == kinds
