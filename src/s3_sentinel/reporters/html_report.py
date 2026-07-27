"""HTML report generator using Jinja2 templates."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from jinja2 import Environment, FileSystemLoader, select_autoescape

from s3_sentinel.reporters.base import BaseReporter

if TYPE_CHECKING:
    from s3_sentinel.models.report import ScanResult

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class HTMLReporter(BaseReporter):
    """Generates rich HTML reports via Jinja2 templates."""

    @property
    def format_name(self) -> str:
        return "html"

    def generate(self, result: ScanResult) -> str:
        """Render the scan result into an HTML report."""
        env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")

        return template.render(
            result=result,
            severity_color=_severity_color,
        )


def _severity_color(severity: str) -> str:
    """Map severity to a CSS color."""
    colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#ca8a04",
        "low": "#2563eb",
        "info": "#6b7280",
    }
    return colors.get(severity, "#6b7280")
