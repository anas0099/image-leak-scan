"""Harbor task loading, known answer files, image tags and Dockerfile anchoring."""

from __future__ import annotations

from pathlib import Path

import pytest

from image_leak_scan.docker import image_tag
from image_leak_scan.model import LayerInfo
from image_leak_scan.task import (
    TaskError,
    anchor_layers,
    load_task,
    normalize_created_by,
    parse_dockerfile,
    redact_created_by,
    task_name,
)

SOLVE = "#!/bin/bash\nset -euo pipefail\npython3 /solution/fix.py /app/stats.py\n"


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def make_task(tmp_path: Path, **extra: str) -> Path:
    return write(
        tmp_path / "task",
        {
            "task.toml": '[task]\nname = "demo/Median Fix"\n',
            "instruction.md": "Fix median().\n",
            "environment/Dockerfile": "FROM alpine:3.21\nCOPY stats.py /app/\n",
            "environment/stats.py": "def median(xs):\n    return xs[0]\n",
            "environment/data/input.csv": "a,b,c\n1,2,3\n4,5,6\n7,8,9\n",
            "tests/test.sh": "#!/bin/bash\npytest /tests/test_outputs.py\n",
            "tests/test_outputs.py": "def test_median():\n    assert median([3, 1, 2]) == 2\n",
            "tests/input.csv": "a,b,c\n1,2,3\n4,5,6\n7,8,9\n",
            "tests/__init__.py": "",
            "solution/solve.sh": SOLVE,
            "solution/ok.txt": "ok\n",
            **extra,
        },
    )


def test_load_task_hashes_tests_and_solution(tmp_path: Path) -> None:
    task = load_task(make_task(tmp_path))
    assert task.name == "demo/Median Fix"
    assert task.dockerfile.name == "Dockerfile"
    labels = {k.label: k for k in task.known}
    assert set(labels) == {
        "solution/solve.sh",
        "tests/test.sh",
        "tests/test_outputs.py",
        "tests/input.csv",
    }, "empty and tiny files are skipped"
    assert labels["tests/input.csv"].in_environment
    assert not labels["solution/solve.sh"].in_environment
    assert labels["solution/solve.sh"].role == "solution"
    assert labels["tests/test.sh"].role == "tests"


def test_task_name_fallbacks(tmp_path: Path) -> None:
    root = write(tmp_path / "plain-task", {"task.toml": 'id = "abc"\n'})
    assert task_name(root) == "abc"
    (root / "task.toml").write_text("[metadata]\n")
    assert task_name(root) == "plain-task"
    (root / "task.toml").write_text("not = [valid\n")
    with pytest.raises(TaskError, match="not valid TOML"):
        task_name(root)


def test_load_task_errors(tmp_path: Path) -> None:
    with pytest.raises(TaskError, match="no such task directory"):
        load_task(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(TaskError, match="environment/Dockerfile not found"):
        load_task(tmp_path / "empty")


def test_image_tag_is_valid_and_tracks_the_environment(tmp_path: Path) -> None:
    root = make_task(tmp_path)
    tag = image_tag(load_task(root))
    repository, _, version = tag.partition(":")
    assert repository == "ils-demo-median-fix"
    assert len(version) == 12
    assert image_tag(load_task(root)) == tag
    (root / "environment" / "stats.py").write_text("changed\n")
    assert image_tag(load_task(root)) != tag


DOCKERFILE = """\
# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
RUN pip wheel -w /wheels requests

FROM alpine:3.21
WORKDIR /app
COPY stats.py fix.patch ./
RUN git init -q && \\
    git add . && \\
    # a comment inside a continuation
    git commit -qm base
RUN <<EOF
echo heredoc > /app/h.txt
EOF
ENV DEBUG=1
RUN rm fix.patch
"""


def test_parse_dockerfile() -> None:
    instructions = parse_dockerfile(DOCKERFILE)
    assert [(i.line, i.keyword) for i in instructions] == [
        (2, "FROM"),
        (3, "RUN"),
        (5, "FROM"),
        (6, "WORKDIR"),
        (7, "COPY"),
        (8, "RUN"),
        (12, "RUN"),
        (15, "ENV"),
        (16, "RUN"),
    ]
    assert instructions[5].text == "RUN git init -q && git add . && git commit -qm base"
    assert instructions[6].text == "RUN echo heredoc > /app/h.txt"


@pytest.mark.parametrize(
    ("created_by", "expected"),
    [
        ("COPY stats.py fix.patch ./ # buildkit", "COPY stats.py fix.patch ./"),
        ("RUN /bin/sh -c rm fix.patch # buildkit", "RUN rm fix.patch"),
        ("RUN |2 A=1 B=2 /bin/sh -c make # buildkit", "RUN make"),
        ("RUN /bin/sh -c echo heredoc > /app/h.txt\n # buildkit", "RUN echo heredoc > /app/h.txt"),
        ('/bin/sh -c #(nop)  CMD ["sh"]', 'CMD ["sh"]'),
        ("/bin/sh -c apk add git", "RUN apk add git"),
        ("WORKDIR /app", "WORKDIR /app"),
        ("RUN /bin/bash -o pipefail -c make # buildkit", "RUN make"),
        ("RUN /bin/bash -euxo pipefail -c make # buildkit", "RUN make"),
        ("RUN bash -lc make # buildkit", "RUN make"),
        ("RUN |1 MSG=hello big world /bin/sh -c make # buildkit", "RUN make"),
        ("|1 A=1 /bin/sh -c make", "RUN make"),
        ('RUN /bin/sh -c bash -c "make" # buildkit', 'RUN bash -c "make"'),
    ],
)
def test_normalize_created_by(created_by: str, expected: str) -> None:
    assert normalize_created_by(created_by) == expected


def test_anchor_layers_maps_history_to_lines() -> None:
    history = [
        "ADD alpine-minirootfs.tar.gz / # buildkit",
        "WORKDIR /app",
        "COPY stats.py fix.patch ./ # buildkit",
        "RUN /bin/sh -c git init -q &&     git add . &&     git commit -qm base # buildkit",
        "RUN /bin/sh -c echo heredoc > /app/h.txt\n # buildkit",
        "RUN /bin/sh -c rm fix.patch # buildkit",
        None,
    ]
    layers = [
        LayerInfo(number=i, member=f"l{i}", created_by=text)
        for i, text in enumerate(history, start=1)
    ]
    assert anchor_layers(layers, DOCKERFILE) == {1: 5, 2: 6, 3: 7, 4: 8, 5: 12, 6: 16, 7: 5}
    assert anchor_layers(layers, "# no instructions\n") == {}


def test_anchor_layers_matches_what_buildkit_records() -> None:
    """The history strings are what Docker 29 wrote for this Dockerfile."""
    dockerfile = """\
FROM alpine:3.20 AS build
RUN echo w > /w.txt

FROM alpine:3.20
ARG MSG="hello big world"
ARG DEST=/data
RUN --mount=type=cache,target=/c echo mounted > /m
COPY --from=build /w.txt /w.txt
COPY --chown=1000:1000 a.txt /own.txt
COPY --chmod=755 a.txt ${DEST}/b.txt
RUN ["/bin/echo", "exec form"]
RUN bash -c "echo inner > /inner"
SHELL ["/bin/bash", "-euxo", "pipefail", "-c"]
RUN echo strict > /strict
SHELL ["bash", "-lc"]
RUN\techo tab > /tab
"""
    args = "|2 MSG=hello big world DEST=/data"
    history = [
        "ADD alpine-minirootfs-3.20.10-aarch64.tar.gz / # buildkit",
        f"RUN {args} /bin/sh -c echo mounted > /m # buildkit",
        "COPY /w.txt /w.txt # buildkit",
        "COPY --chown=1000:1000 a.txt /own.txt # buildkit",
        "COPY --chmod=755 a.txt /data/b.txt # buildkit",
        f"RUN {args} /bin/echo exec form # buildkit",
        f'RUN {args} /bin/sh -c bash -c "echo inner > /inner" # buildkit',
        f"RUN {args} /bin/bash -euxo pipefail -c echo strict > /strict # buildkit",
        f"RUN {args} bash -lc echo tab > /tab # buildkit",
    ]
    layers = [
        LayerInfo(number=i, member=f"l{i}", created_by=text)
        for i, text in enumerate(history, start=1)
    ]
    lines = anchor_layers(layers, dockerfile)
    assert list(lines.values()) == [4, 7, 8, 9, 10, 11, 12, 14, 16]


def test_anchor_layers_leaves_other_instructions_on_the_from_line() -> None:
    dockerfile = 'FROM alpine\nCOPY a.txt $DEST/\nRUN ["not json\nRUN make\n'
    history = ["COPY b.txt /data/", "RUN /bin/sh -c make test", 'RUN /bin/sh -c echo "make"']
    layers = [LayerInfo(number=i, member="l", created_by=h) for i, h in enumerate(history, 1)]
    assert anchor_layers(layers, dockerfile) == {1: 1, 2: 1, 3: 1}


FAKE_TOKEN = "ghp_" + "a1B2" * 9


@pytest.mark.parametrize(
    ("created_by", "expected"),
    [
        (f"RUN |2 T={FAKE_TOKEN} D=/x /bin/bash -o pipefail -c make # buildkit",
         "RUN |2 T=*** D=*** /bin/bash -o pipefail -c make # buildkit"),
        ("RUN |2 MSG=open sesame please D=/x /bin/sh -c make A=1 # buildkit",
         "RUN |2 MSG=*** D=*** /bin/sh -c make A=1 # buildkit"),
        ("|1 PIN=1234 /bin/sh -c make", "|1 PIN=*** /bin/sh -c make"),
        ("RUN |1 MSG=open sesame /bin/echo hi # buildkit", "RUN |1 MSG=***"),
        (f"RUN /bin/sh -c curl -H 'Authorization: Bearer {FAKE_TOKEN}' x",
         "RUN /bin/sh -c curl -H 'Authorization: Bearer ***' x"),
        ("RUN /bin/sh -c API_KEY='a b' DB_PASSWORD=hunter2; make",
         "RUN /bin/sh -c API_KEY=*** DB_PASSWORD=***; make"),
        ("RUN /bin/sh -c git clone https://me:hunter2@example.com/r && x",
         "RUN /bin/sh -c git clone https://me:***@example.com/r && x"),
        ("RUN /bin/sh -c git clone https://hunter2@example.com/r",
         "RUN /bin/sh -c git clone https://***@example.com/r"),
        ("RUN /bin/sh -c pip install a==1 https://example.com/b@v1",
         "RUN /bin/sh -c pip install a==1 https://example.com/b@v1"),
        ("COPY a.txt /app/ # buildkit", "COPY a.txt /app/ # buildkit"),
    ],
)  # fmt: skip
def test_redact_created_by(created_by: str, expected: str) -> None:
    assert redact_created_by(created_by) == expected
