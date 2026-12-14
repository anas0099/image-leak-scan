"""Machine-readable JSON output."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from image_leak_scan import __version__
from image_leak_scan.model import Finding, ScanResult, Severity


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule": finding.rule_id,
        "severity": finding.severity.value,
        "message": finding.message,
        "path": finding.path,
        "layer": finding.layer,
        "hint": finding.hint,
        "details": finding.details,
    }


def results_to_dict(results: Sequence[ScanResult]) -> dict[str, Any]:
    images = [
        {
            "name": result.name,
            "image_id": result.image_id,
            "tags": result.tags,
            "complete": result.complete,
            "layers": [layer.to_dict() for layer in result.layers],
            "findings": [finding_to_dict(f) for f in result.findings],
            "notes": [{"level": note.level, "message": note.message} for note in result.notes],
        }
        for result in results
    ]
    return {
        "tool": "image-leak-scan",
        "version": __version__,
        "summary": {
            "images": len(results),
            "errors": sum(r.count(Severity.ERROR) for r in results),
            "warnings": sum(r.count(Severity.WARNING) for r in results),
            "info": sum(r.count(Severity.INFO) for r in results),
            "complete": all(r.complete for r in results),
        },
        "images": images,
    }


def render_json(results: Sequence[ScanResult]) -> str:
    return json.dumps(results_to_dict(results), indent=2) + "\n"
