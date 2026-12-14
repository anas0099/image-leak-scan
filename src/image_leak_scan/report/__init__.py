"""Output formats: human text, JSON and SARIF 2.1.0."""

from image_leak_scan.report.json_report import render_json
from image_leak_scan.report.paths import display_path
from image_leak_scan.report.sarif import render_sarif
from image_leak_scan.report.text import render_text

__all__ = ["FORMATS", "display_path", "render_json", "render_sarif", "render_text"]

FORMATS = ("text", "json", "sarif")
