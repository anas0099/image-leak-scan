"""Core data types shared by the scanner, the rules and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """How serious a finding is. Ordered: info < warning < error."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return _RANKS[self]


_RANKS = {Severity.INFO: 1, Severity.WARNING: 2, Severity.ERROR: 3}


@dataclass(frozen=True)
class RuleInfo:
    """Static description of a rule, used by the catalog, the reporters and SARIF."""

    id: str
    name: str
    severity: Severity
    summary: str
    rationale: str
    hint: str


@dataclass(frozen=True)
class Finding:
    """A reported problem.

    ``path`` is a path inside the image. ``layer`` is the 1-based number of the layer
    that holds the problem (the one that added the file), when there is one.
    """

    rule_id: str
    severity: Severity
    message: str
    path: str | None = None
    layer: int | None = None
    hint: str | None = None
    details: dict[str, Any] = field(default_factory=dict, compare=False)

    def sort_key(self) -> tuple[str, str]:
        # Findings of one rule on one path keep the order the rule reported them in.
        return (self.path or "", self.rule_id)


@dataclass
class LayerInfo:
    """One layer of an image, in order from the base (number 1) up."""

    number: int
    member: str
    digest: str | None = None
    diff_id: str | None = None
    size: int | None = None
    created_by: str | None = None
    compression: str | None = None
    files: int = 0
    error: str | None = None

    @property
    def short_id(self) -> str:
        ref = self.diff_id or self.digest or self.member
        return ref.split(":", 1)[-1][:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "digest": self.digest,
            "diff_id": self.diff_id,
            "size": self.size,
            "created_by": self.created_by,
            "compression": self.compression,
            "files": self.files,
            "error": self.error,
        }


@dataclass(frozen=True)
class Note:
    """Something the reader should know about the scan itself.

    An ``error`` note means part of the image could not be scanned, so the result
    is incomplete. ``info`` notes are context only.
    """

    message: str
    level: str = "info"


@dataclass
class ScanResult:
    """Everything found in one image."""

    name: str
    image_id: str | None = None
    tags: list[str] = field(default_factory=list)
    layers: list[LayerInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    dockerfile: Path | None = None
    layer_lines: dict[int, int] = field(default_factory=dict)
    archive: Path | None = None

    @property
    def complete(self) -> bool:
        return not any(note.level == "error" for note in self.notes)

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)

    def layer(self, number: int | None) -> LayerInfo | None:
        if number is None or not 1 <= number <= len(self.layers):
            return None
        return self.layers[number - 1]
