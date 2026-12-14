"""Command line interface: ``ils scan`` and ``ils rules``.

Exit codes: 0 when nothing reaches the ``--fail-on`` threshold, 1 when something
does, 2 for usage errors, docker or archive failures, and incomplete scans (a layer
or a repository that could not be read).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from image_leak_scan import __version__
from image_leak_scan.archive import ArchiveError
from image_leak_scan.docker import DockerError, build_task_image, save_image
from image_leak_scan.model import ScanResult, Severity
from image_leak_scan.report import FORMATS, render_json, render_sarif, render_text
from image_leak_scan.rules import all_rules, known_ids
from image_leak_scan.scanner import ScanOptions, scan_archive
from image_leak_scan.task import KnownFile, Task, TaskError, known_files, load_task

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

FAIL_ON = {"error": Severity.ERROR, "warning": Severity.WARNING, "never": None}


class UsageError(Exception):
    """Bad command line arguments."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ils",
        description="Scan the Docker image of an agent benchmark task for leaked answers.",
    )
    parser.add_argument("--version", action="version", version=f"image-leak-scan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scan = sub.add_parser(
        "scan",
        help="scan a local image, a `docker save` tar, or a Harbor task",
        description="Scan one image. Give a local image reference, --tar FILE, or --task DIR "
        "(which builds environment/ first). --task can be combined with an image or --tar to "
        "use the task's tests/ and solution/ as known answers without building.",
    )
    scan.add_argument("image", nargs="?", metavar="IMAGE", help="local image reference")
    scan.add_argument("--tar", type=Path, metavar="FILE", help="output of `docker save`")
    scan.add_argument("--task", type=Path, metavar="DIR", help="Harbor task directory")
    scan.add_argument(
        "--known",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="a file or directory whose files must not be in the image (repeatable)",
    )
    scan.add_argument(
        "--dockerfile",
        type=Path,
        metavar="FILE",
        help="Dockerfile the image was built from, to anchor SARIF results (default with "
        "--task: environment/Dockerfile)",
    )
    scan.add_argument("--format", choices=FORMATS, default="text", help="output format")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.add_argument(
        "--fail-on",
        choices=tuple(FAIL_ON),
        default="error",
        help="lowest severity that makes the exit code 1 (default: error)",
    )
    scan.add_argument("--select", help="only run these rules (comma separated ids or prefixes)")
    scan.add_argument("--ignore", help="skip these rules (comma separated ids or prefixes)")
    scan.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="colorize text output (auto: only on a TTY, honoring NO_COLOR)",
    )
    scan.add_argument("--no-hints", action="store_true", help="hide fix hints in text output")
    scan.add_argument(
        "-v", "--verbose", action="store_true", help="list every layer in text output"
    )
    scan.add_argument("-q", "--quiet", action="store_true", help="do not show docker build output")

    rules = sub.add_parser("rules", help="list the rules")
    rules.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    return parser


def _rule_set(text: str | None) -> set[str]:
    ids = known_ids()
    selected: set[str] = set()
    for code in (part.strip().upper() for part in (text or "").split(",")):
        if not code:
            continue
        matches = {rule_id for rule_id in ids if rule_id.startswith(code)}
        if not matches:
            raise UsageError(f"{code} does not match any rule")
        selected |= matches
    return selected


def _enabled(args: argparse.Namespace) -> set[str] | None:
    if not args.select and not args.ignore:
        return None
    enabled = _rule_set(args.select) if args.select else known_ids()
    return enabled - _rule_set(args.ignore)


def _use_color(choice: str, stream: TextIO) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _emit(args: argparse.Namespace, results: list[ScanResult]) -> None:
    if args.format == "json":
        text = render_json(results)
    elif args.format == "sarif":
        text = render_sarif(results)
    else:
        color = args.output is None and _use_color(args.color, sys.stdout)
        text = render_text(results, color=color, show_hints=not args.no_hints, verbose=args.verbose)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _known(args: argparse.Namespace, task: Task | None) -> list[KnownFile]:
    known = list(task.known) if task else []
    for path in args.known:
        if not path.exists():
            raise UsageError(f"--known {path}: no such file or directory")
        known += known_files(path, "known", Path.cwd())
    return known


def cmd_scan(args: argparse.Namespace) -> int:
    if args.image and args.tar:
        raise UsageError("give an image reference or --tar, not both")
    if not (args.image or args.tar or args.task):
        raise UsageError("give an image reference, --tar FILE or --task DIR")
    if args.tar and not args.tar.is_file():
        raise UsageError(f"--tar {args.tar}: no such file")
    if args.dockerfile and not args.dockerfile.is_file():
        raise UsageError(f"--dockerfile {args.dockerfile}: no such file")
    enabled = _enabled(args)
    task = load_task(args.task) if args.task else None
    options = ScanOptions(
        known=_known(args, task),
        enabled=enabled,
        dockerfile=args.dockerfile or (task.dockerfile if task else None),
    )
    if args.tar:
        options.archive_label = args.tar
        results = scan_archive(args.tar, options)
    else:
        reference = args.image
        if reference is None and task is not None:
            log = open(os.devnull, "w") if args.quiet else sys.stderr  # noqa: SIM115
            try:
                reference = build_task_image(task, log=log)
            finally:
                if args.quiet:
                    log.close()
        options.name = reference
        with tempfile.TemporaryDirectory(prefix="ils-save-") as tmp:
            archive = Path(tmp) / "image.tar"
            save_image(reference, archive)
            results = scan_archive(archive, options)
    _emit(args, results)
    if not all(result.complete for result in results):
        sys.stderr.write("ils: error: the scan is incomplete; see the notes in the report\n")
        return EXIT_USAGE
    threshold = FAIL_ON[args.fail_on]
    if threshold is None:
        return EXIT_OK
    failing = any(f.severity.rank >= threshold.rank for r in results for f in r.findings)
    return EXIT_FINDINGS if failing else EXIT_OK


def _rules_markdown() -> str:
    lines = ["| ID | Severity | What it catches | Why it matters |", "| --- | --- | --- | --- |"]
    for registered in all_rules():
        info = registered.info
        summary, rationale = (text.replace("|", "\\|") for text in (info.summary, info.rationale))
        lines.append(
            f"| `{info.id}` | {info.severity.value} | **{info.name}**: {summary} | {rationale} |"
        )
    return "\n".join(lines) + "\n"


def cmd_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.format == "json":
        payload = [
            {
                "id": r.info.id,
                "name": r.info.name,
                "severity": r.info.severity.value,
                "summary": r.info.summary,
                "rationale": r.info.rationale,
                "hint": r.info.hint,
            }
            for r in rules
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(_rules_markdown())
    else:
        for registered in rules:
            info = registered.info
            sys.stdout.write(f"{info.id}  {info.severity.value:<7}  {info.name}\n")
            sys.stdout.write(f"        {info.summary}\n")
    return EXIT_OK


COMMANDS = {"scan": cmd_scan, "rules": cmd_rules}


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except (UsageError, TaskError, DockerError, ArchiveError) as exc:
        sys.stderr.write(f"ils: error: {exc}\n")
        return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
