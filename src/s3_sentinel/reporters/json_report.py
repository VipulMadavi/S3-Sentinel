"""JSON report generator."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from s3_sentinel.reporters.base import BaseReporter

if TYPE_CHECKING:
    from s3_sentinel.models.report import ScanResult


class JSONReporter(BaseReporter):
    """Generates machine-readable JSON reports."""

    @property
    def format_name(self) -> str:
        return "json"

    def generate(self, result: ScanResult) -> str:
        """Serialize the scan result to indented JSON.

        Uses Pydantic's model_dump with ISO format datetimes.
        """
        data = result.model_dump(mode="json")
        return json.dumps(data, indent=2, default=str)
