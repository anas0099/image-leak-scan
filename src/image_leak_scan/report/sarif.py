"""SARIF 2.1.0 output, suitable for GitHub code scanning (upload-sarif).

Findings are about files inside an image, which are not files in the repository.
When a Dockerfile is known (``--task`` or ``--dockerfile``), each result points at
the Dockerfile line that created the layer holding the problem. Otherwise it points
at the scanned tar file (``--tar``), or carries only a logical location.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from image_leak_scan import __version__
from image_leak_scan.model import Finding, RuleInfo, ScanResult, Severity
from image_leak_scan.report.paths import display_path
from image_leak_scan.rules import all_rules

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/anas0099/image-leak-scan"
LEVELS = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "note"}


def _pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("-"))


def rule_descriptor(info: RuleInfo) -> dict[str, Any]:
    return {
        "id": info.id,
        "name": _pascal(info.name),
        "shortDescription": {"text": info.summary},
        "fullDescription": {"text": info.rationale},
        "help": {
            "text": f"{info.rationale} Fix: {info.hint}",
            "markdown": f"{info.rationale}\n\n**Fix:** {info.hint}",
        },
        "helpUri": f"{INFORMATION_URI}#rules",
        "defaultConfiguration": {"level": LEVELS[info.severity]},
        "properties": {
            "tags": ["agent-evaluation", "container-image", "leakage"],
            "problem.severity": "recommendation"
            if info.severity is Severity.INFO
            else info.severity.value,
        },
    }


def _location(result: ScanResult, finding: Finding, base: Path | None) -> dict[str, Any]:
    in_image = finding.path or "/"
    location: dict[str, Any] = {
        "logicalLocations": [
            {"fullyQualifiedName": f"{result.name}:{in_image}", "kind": "resource"}
        ]
    }
    if result.dockerfile is not None:
        # Image-wide findings point at the earliest mapped line, the FROM of the final stage.
        line = result.layer_lines.get(finding.layer or 0) or min(
            result.layer_lines.values(), default=1
        )
        location["physicalLocation"] = {
            "artifactLocation": {
                "uri": display_path(result.dockerfile, base),
                "uriBaseId": "%SRCROOT%",
            },
            "region": {"startLine": line},
        }
    elif result.archive is not None:
        location["physicalLocation"] = {
            "artifactLocation": {
                "uri": display_path(result.archive, base),
                "uriBaseId": "%SRCROOT%",
            }
        }
    return location


def _fingerprint(result: ScanResult, finding: Finding) -> str:
    raw = f"{finding.rule_id}|{result.name.split(':', 1)[0]}|{finding.path}|{finding.message}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def results_to_sarif(results: Sequence[ScanResult], base: Path | None = None) -> dict[str, Any]:
    rules = [r.info for r in all_rules()]
    index = {info.id: i for i, info in enumerate(rules)}
    sarif_results: list[dict[str, Any]] = []
    notifications: list[dict[str, Any]] = []
    for result in results:
        for finding in result.findings:
            properties: dict[str, Any] = {"image": result.name, "path": finding.path}
            if finding.layer is not None:
                properties["layer"] = finding.layer
            sarif_results.append(
                {
                    "ruleId": finding.rule_id,
                    "ruleIndex": index[finding.rule_id],
                    "level": LEVELS[finding.severity],
                    "message": {"text": finding.message},
                    "locations": [_location(result, finding, base)],
                    "partialFingerprints": {"ilsFindingHash/v1": _fingerprint(result, finding)},
                    "properties": properties,
                }
            )
        notifications.extend(
            {
                "level": "error" if note.level == "error" else "note",
                "message": {"text": f"{result.name}: {note.message}"},
            }
            for note in result.notes
        )
    invocation: dict[str, Any] = {
        "executionSuccessful": all(r.complete for r in results),
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "image-leak-scan",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [rule_descriptor(info) for info in rules],
                    }
                },
                "invocations": [invocation],
                "results": sarif_results,
            }
        ],
    }


def render_sarif(results: Sequence[ScanResult], base: Path | None = None) -> str:
    return json.dumps(results_to_sarif(results, base), indent=2) + "\n"
