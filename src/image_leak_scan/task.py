"""Harbor-format tasks, known answer files, and mapping layers to Dockerfile lines.

A Harbor task is a directory with ``task.toml``, ``instruction.md``,
``environment/Dockerfile`` (the agent's image), ``tests/`` (the hidden grader) and
``solution/`` (the oracle). The files in ``tests/`` and ``solution/`` are the known
answers: none of them should be anywhere in the image.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from image_leak_scan.model import LayerInfo
from image_leak_scan.patterns import REDACTED, redact

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

# Files with less than this many non-whitespace bytes are too common to mean anything
# (empty __init__.py files, a lone shebang, "ok").
MIN_ANSWER_BYTES = 16
_SKIP_DIRS = frozenset({"__pycache__", ".pytest_cache", ".git", ".venv", "node_modules"})


class TaskError(Exception):
    """The task directory is missing something the scan needs."""


@dataclass(frozen=True)
class KnownFile:
    """A file whose content must not be in the image."""

    label: str
    role: str  # "solution", "tests" or "known"
    sha256: str
    size: int
    in_environment: bool = False


@dataclass
class Task:
    root: Path
    name: str
    environment: Path
    dockerfile: Path
    known: list[KnownFile] = field(default_factory=list)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if path.is_file() and not _SKIP_DIRS.intersection(path.relative_to(root).parts):
            yield path


def _is_trivial(path: Path) -> bool:
    with open(path, "rb") as handle:
        head = handle.read(4096)
    return len(b"".join(head.split())) < MIN_ANSWER_BYTES


def known_files(
    root: Path, role: str, label_base: Path, environment_hashes: set[str] | None = None
) -> list[KnownFile]:
    """Hash every non-trivial file under ``root`` (or ``root`` itself if it is a file)."""
    known: list[KnownFile] = []
    for path in _files(root):
        if _is_trivial(path):
            continue
        try:
            label = path.relative_to(label_base).as_posix()
        except ValueError:
            label = path.as_posix()
        sha = _sha256(path)
        known.append(
            KnownFile(
                label=label,
                role=role,
                sha256=sha,
                size=path.stat().st_size,
                in_environment=sha in (environment_hashes or set()),
            )
        )
    return known


def task_name(root: Path) -> str:
    config = root / "task.toml"
    if config.is_file():
        try:
            data = tomllib.loads(config.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise TaskError(f"{config} is not valid TOML: {exc}") from None
        task = data.get("task")
        if isinstance(task, dict) and isinstance(task.get("name"), str) and task["name"]:
            return task["name"]
        if isinstance(data.get("id"), str) and data["id"]:
            return data["id"]
    return root.resolve().name


def load_task(root: Path) -> Task:
    if not root.is_dir():
        raise TaskError(f"{root}: no such task directory")
    environment = root / "environment"
    dockerfile = environment / "Dockerfile"
    if not dockerfile.is_file():
        raise TaskError(f"{root}: environment/Dockerfile not found")
    environment_hashes = {_sha256(path) for path in _files(environment)}
    known: list[KnownFile] = []
    for role in ("solution", "tests"):
        directory = root / role
        if directory.is_dir():
            known += known_files(directory, role, root, environment_hashes)
    return Task(root, task_name(root), environment, dockerfile, known)


# --- Dockerfile anchoring ----------------------------------------------------------

_HEREDOC = re.compile(r"<<-?\s*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")
# What the history of a shell-form RUN has before the command: the build arguments in
# scope (``|2 A=1 B=x y``, values unquoted) and the shell, which SHELL can change.
_SHELL = (
    r"(?:/\S*/)?(?:ba|da|a|k|z)?sh"
    r"(?: -\S+| pipefail| errexit| nounset| xtrace)*? -[a-z]*c "
)
_RUN_PREFIX = re.compile(rf"^RUN (?:\|\d+ (?:.*? )?)?{_SHELL}", re.DOTALL)
_BUILD_ARGS = re.compile(rf"^((?:RUN )?\|\d+ )(.*?)(?= {_SHELL}|$)", re.DOTALL)
_BUILD_ARG = re.compile(
    r"(?:^|(?<=\s))([A-Za-z_][A-Za-z0-9_]*)=.*?(?=\s[A-Za-z_][A-Za-z0-9_]*=|$)", re.DOTALL
)
_FLAGS = re.compile(r"^(?:--[a-z][a-z-]*(?:=(?:\"[^\"]*\"|\S)+)?\s+)+")
_VARIABLE = re.compile(r"\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True)
class Instruction:
    line: int
    keyword: str
    text: str  # normalized: keyword plus whitespace-collapsed arguments


def _collapse(text: str) -> str:
    return " ".join(text.split())


def parse_dockerfile(source: str) -> list[Instruction]:
    """Instructions with their first line number. Comments and blank lines are skipped."""
    lines = source.splitlines()
    instructions: list[Instruction] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start = i + 1
        parts: list[str] = []
        while True:
            current = lines[i].rstrip()
            if current.endswith("\\"):
                parts.append(current[:-1])
                i += 1
                while i < len(lines) and (
                    not lines[i].strip() or lines[i].lstrip().startswith("#")
                ):
                    i += 1
                if i >= len(lines):
                    break
                continue
            parts.append(current)
            i += 1
            break
        text = "".join(parts)
        keyword, *rest = text.split(None, 1)
        keyword, args = keyword.upper(), "".join(rest)
        match = _HEREDOC.search(args)
        if match and keyword in ("RUN", "COPY", "ADD"):
            body: list[str] = []
            while i < len(lines) and lines[i].strip() != match.group(2):
                body.append(lines[i])
                i += 1
            i += 1
            if keyword == "RUN" and args.strip() == match.group(0):
                args = "\n".join(body)
        instructions.append(Instruction(start, keyword, _collapse(f"{keyword} {args}")))
    return instructions


def normalize_created_by(created_by: str) -> str:
    """Turn a history ``created_by`` into the form of a Dockerfile instruction."""
    text = created_by.strip()
    text = text.removesuffix("# buildkit").strip()
    if text.startswith("/bin/sh -c #(nop)"):
        text = text[len("/bin/sh -c #(nop)") :].strip()
    elif text.startswith(("/bin/sh -c ", "|")):
        text = "RUN " + text
    match = _RUN_PREFIX.match(text)
    if match:
        text = "RUN " + text[match.end() :]
    return _collapse(text)


def redact_created_by(created_by: str) -> str:
    """History text that is safe to report: no build argument values and no credentials.

    Docker writes the value of every build argument in scope into the history of each RUN.
    Values are unquoted, so nothing marks where one ends and an exec-form command begins;
    such a command is dropped together with the last value.
    """
    text = _BUILD_ARGS.sub(lambda m: m[1] + _BUILD_ARG.sub(rf"\1={REDACTED}", m[2]), created_by)
    return redact(text)


def _exec_form(args: str) -> str | None:
    """The words of a JSON-form instruction joined as history shows them, or None."""
    if not args.startswith("["):
        return None
    try:
        words = json.loads(args)
    except ValueError:
        return None
    if not isinstance(words, list) or not all(isinstance(word, str) for word in words):
        return None
    return _collapse(" ".join(words))


def _created(inst: Instruction, history: str) -> bool:
    """Whether ``history``, a normalized ``created_by``, is what ``inst`` leaves behind.

    History drops the flags of RUN and some of those of COPY and ADD, writes the JSON
    form as plain words, and has variables in COPY, ADD and WORKDIR expanded.
    """
    if inst.text == history:
        return True
    keyword, _, args = inst.text.partition(" ")
    past_keyword, _, past = history.partition(" ")
    if keyword != past_keyword or keyword not in ("RUN", "COPY", "ADD", "WORKDIR"):
        return False
    args = _FLAGS.sub("", args)
    words = _exec_form(args)
    if keyword == "RUN":
        if words is None:
            return args == past
        # No shell separates the build arguments from the command here.
        return words == past or (past.startswith("|") and past.endswith(f" {words}"))
    pattern = r"\S*".join(re.escape(part) for part in _VARIABLE.split(words or args))
    return re.fullmatch(pattern, _FLAGS.sub("", past)) is not None


def anchor_layers(layers: Sequence[LayerInfo], dockerfile_text: str) -> dict[int, int]:
    """Map layer numbers to the Dockerfile line that most likely created them.

    Layers whose history matches an instruction of the final stage map to that
    instruction. The others (base image layers, or history this cannot match) map
    to the final stage's FROM line.
    """
    instructions = parse_dockerfile(dockerfile_text)
    froms = [i for i, inst in enumerate(instructions) if inst.keyword == "FROM"]
    if not froms:
        return {}
    stage_from = instructions[froms[-1]]
    stage = instructions[froms[-1] + 1 :]
    used: set[int] = set()
    mapping: dict[int, int] = {}
    for layer in layers:
        line = stage_from.line
        if layer.created_by:
            wanted = normalize_created_by(layer.created_by)
            for index, inst in enumerate(stage):
                if index not in used and _created(inst, wanted):
                    used.add(index)
                    line = inst.line
                    break
        mapping[layer.number] = line
    return mapping
