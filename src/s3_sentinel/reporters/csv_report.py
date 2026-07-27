"""CSV report generator."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

from s3_sentinel.reporters.base import BaseReporter

if TYPE_CHECKING:
    from s3_sentinel.models.report import ScanResult

# CSV columns for the findings table
_COLUMNS = [
    "bucket_name",
    "region",
    "category",
    "severity",
    "title",
    "description",
    "remediation",
    "raw_score",
    "risk_score",
    "timestamp",
]


class CSVReporter(BaseReporter):
    """Generates spreadsheet-friendly CSV reports.

    Flattens all findings across all buckets into a single table.
    """

    @property
    def format_name(self) -> str:
        return "csv"

    def generate(self, result: ScanResult) -> str:
        """Flatten findings into a CSV string."""
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_COLUMNS)
        writer.writeheader()

        for report in result.bucket_reports:
            for finding in report.findings:
                writer.writerow(
                    {
                        "bucket_name": report.bucket_name,
                        "region": report.region,
                        "category": finding.category.value,
                        "severity": finding.severity.value,
                        "title": finding.title,
                        "description": finding.description,
                        "remediation": finding.remediation,
                        "raw_score": finding.raw_score,
                        "risk_score": report.risk_score,
                        "timestamp": finding.timestamp.isoformat(),
                    }
                )

        return output.getvalue()
