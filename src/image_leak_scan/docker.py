"""The few ``docker`` CLI calls the scanner needs: build a task image and save an image."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TextIO

from image_leak_scan.task import Task

LABEL = "image-leak-scan=1"


class DockerError(Exception):
    """The docker CLI is missing or a docker command failed."""


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        raise DockerError("the docker CLI was not found on PATH (use --tar to scan a saved image)")
    return docker


def _hash_tree(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(b"x" if path.stat().st_mode & 0o111 else b"-")
        with open(path, "rb") as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
        digest.update(b"\0")
    return digest.hexdigest()


def image_tag(task: Task) -> str:
    """``ils-<name>:<hash of environment/>``, a valid docker reference for the task."""
    name = re.sub(r"[^a-z0-9._-]+", "-", task.name.lower())
    name = re.sub(r"[._-]{2,}", "-", name).strip("._-") or "task"
    return f"ils-{name[:100]}:{_hash_tree(task.environment)[:12]}"


def build_task_image(task: Task, *, log: TextIO | None = None) -> str:
    """Build ``environment/`` and return the tag. Build output goes to ``log``."""
    tag = image_tag(task)
    command = [
        _docker(), "build",
        "--label", LABEL,
        "--tag", tag,
        "--file", str(task.dockerfile),
        str(task.environment),
    ]  # fmt: skip
    output = sys.stderr if log is None else log
    try:
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
        )
    except OSError as exc:
        raise DockerError(f"cannot run docker: {exc}") from None
    for line in proc.stdout or ():
        output.write(line)
    if proc.wait() != 0:
        raise DockerError(
            f"docker build of {task.environment} failed with exit code {proc.returncode}"
        )
    return tag


def save_image(reference: str, target: Path) -> None:
    """``docker image save`` a local image to ``target``."""
    command = [_docker(), "image", "save", "--output", str(target), reference]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise DockerError(f"cannot run docker: {exc}") from None
    if proc.returncode != 0:
        message = proc.stderr.strip().splitlines()
        detail = message[-1] if message else f"exit code {proc.returncode}"
        raise DockerError(f"docker image save {reference} failed: {detail}")


def remove_image(reference: str) -> None:
    subprocess.run(
        [_docker(), "image", "rm", "--force", reference], capture_output=True, check=False
    )
