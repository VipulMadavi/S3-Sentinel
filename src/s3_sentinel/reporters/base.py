"""Base reporter interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from s3_sentinel.models.report import ScanResult


class BaseReporter(ABC):
    """Abstract base for all report formatters.

    All reporters accept a ScanResult and write output to a file or return
    formatted content as a string.
    """

    @property
    @abstractmethod
    def format_name(self) -> str:
        """Short name of the output format (e.g., 'json', 'csv', 'html')."""

    @property
    def file_extension(self) -> str:
        """Default file extension for this format."""
        return f".{self.format_name}"

    @abstractmethod
    def generate(self, result: ScanResult) -> str:
        """Generate report content as a string.

        Args:
            result: The complete scan result to format.

        Returns:
            Formatted report content.
        """

    def write(self, result: ScanResult, output_path: Path) -> Path:
        """Generate and write report to a file.

        Args:
            result: The complete scan result to format.
            output_path: Path to write the report file.

        Returns:
            Path where the report was written.
        """
        content = self.generate(result)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
        return output_path
