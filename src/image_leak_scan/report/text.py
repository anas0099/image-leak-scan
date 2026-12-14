"""Human-readable output: ``path: severity RULE message``, grouped by image."""

from __future__ import annotations

from collections.abc import Sequence

from image_leak_scan.model import Finding, ScanResult, Severity
from image_leak_scan.rules import plural
from image_leak_scan.task import normalize_created_by

_RESET = "\033[0m"
_COLORS = {
    Severity.ERROR: "\033[31m",
    Severity.WARNING: "\033[33m",
    Severity.INFO: "\033[36m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[32m"
_CREATED_BY_WIDTH = 72


class _Style:
    def __init__(self, color: bool) -> None:
        self.color = color

    def __call__(self, text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if self.color else text


def describe_layer(created_by: str | None) -> str:
    if not created_by:
        return ""
    text = normalize_created_by(created_by)
    if len(text) > _CREATED_BY_WIDTH:
        text = text[: _CREATED_BY_WIDTH - 3] + "..."
    return text


def _finding_lines(
    result: ScanResult, finding: Finding, style: _Style, show_hints: bool
) -> list[str]:
    location = finding.path or result.name
    severity = style(f"{finding.severity.value:<7}", _COLORS[finding.severity])
    lines = [f"{location}: {severity} {style(finding.rule_id, _BOLD)} {finding.message}"]
    if show_hints and finding.hint:
        lines.append(style(f"    hint: {finding.hint}", _DIM))
    return lines


def _layer_lines(result: ScanResult, style: _Style, verbose: bool) -> list[str]:
    if verbose:
        numbers = [layer.number for layer in result.layers]
    else:
        numbers = sorted({n for f in result.findings for n in _layers_of(f)})
    lines = []
    for number in numbers:
        layer = result.layer(number)
        if layer is None:
            continue
        text = f"  layer {number:<3} {layer.short_id}  {describe_layer(layer.created_by)}"
        lines.append(style(text.rstrip(), _DIM))
    return lines


def _layers_of(finding: Finding) -> set[int]:
    numbers = set()
    if finding.layer:
        numbers.add(finding.layer)
    for key in ("layers", "hidden_by"):
        value = finding.details.get(key)
        if isinstance(value, list):
            numbers.update(n for n in value if isinstance(n, int))
    return numbers


def render_text(
    results: Sequence[ScanResult],
    *,
    color: bool = False,
    show_hints: bool = True,
    verbose: bool = False,
) -> str:
    style = _Style(color)
    lines: list[str] = []
    for result in results:
        lines.append(style(f"{result.name} ({plural(len(result.layers), 'layer')})", _BOLD))
        for finding in result.findings:
            lines.extend(_finding_lines(result, finding, style, show_hints))
        lines.extend(_layer_lines(result, style, verbose))
        for note in result.notes:
            code = _COLORS[Severity.ERROR] if note.level == "error" else _DIM
            lines.append(style(f"  note: {note.message}", code))
    lines.append(_summary(results, style))
    return "\n".join(lines) + "\n"


def _summary(results: Sequence[ScanResult], style: _Style) -> str:
    errors = sum(r.count(Severity.ERROR) for r in results)
    warnings = sum(r.count(Severity.WARNING) for r in results)
    infos = sum(r.count(Severity.INFO) for r in results)
    total = errors + warnings + infos
    images = len(results)
    if total == 0:
        text = style(f"No leaks found ({plural(images, 'image')}).", _GREEN)
    else:
        affected = sum(1 for r in results if r.findings)
        counts = ", ".join(
            part
            for part in (
                plural(errors, "error") if errors else "",
                plural(warnings, "warning") if warnings else "",
                f"{infos} info" if infos else "",
            )
            if part
        )
        text = (
            f"Found {plural(total, 'problem')} ({counts}) "
            f"in {affected} of {plural(images, 'image')}."
        )
    if not all(r.complete for r in results):
        text += "\n" + style("Scan incomplete: see the notes above.", _COLORS[Severity.ERROR])
    return text
