"""S3 Sentinel CLI — entry point."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

if TYPE_CHECKING:
    from s3_sentinel.reporters.base import BaseReporter

from s3_sentinel import __version__
from s3_sentinel.utils.exceptions import (
    AWSSessionError,
    ConfigError,
    S3SentinelError,
)

app = typer.Typer(
    name="s3-sentinel",
    help="AWS S3 Bucket Exposure Scanner — detect misconfigurations, score risk, export reports.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()

# Exit codes
EXIT_SUCCESS = 0
EXIT_FINDINGS = 1
EXIT_CONFIG_ERROR = 2
EXIT_AWS_ERROR = 3
EXIT_RUNTIME_ERROR = 4


def _banner() -> None:
    """Display the S3 Sentinel banner."""
    title = Text("S3 Sentinel", style="bold cyan")
    subtitle = Text(f"v{__version__} — AWS S3 Bucket Exposure Scanner", style="dim")
    content = Text.assemble(title, "\n", subtitle)
    console.print(Panel(content, border_style="cyan", padding=(1, 2)))


def _get_reporters(formats: str) -> list[BaseReporter]:
    """Instantiate reporter objects for the requested formats."""
    from s3_sentinel.reporters import CSVReporter, HTMLReporter, JSONReporter

    format_map: dict[str, type[BaseReporter]] = {
        "json": JSONReporter,
        "csv": CSVReporter,
        "html": HTMLReporter,
    }
    reporters: list[BaseReporter] = []
    for fmt in formats.split(","):
        fmt = fmt.strip().lower()
        if fmt in format_map:
            reporters.append(format_map[fmt]())
        else:
            console.print(f"[yellow]⚠ Unknown format '{fmt}', skipping[/]")
    return reporters


def _write_reports(
    result: object,
    reporters: list[BaseReporter],
    output_dir: str,
) -> list[Path]:
    """Write reports and return list of written paths."""
    from s3_sentinel.models.report import ScanResult

    assert isinstance(result, ScanResult)
    out_path = Path(output_dir)
    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    written: list[Path] = []

    for reporter in reporters:
        filename = f"scan_{timestamp}{reporter.file_extension}"
        file_path = out_path / filename
        reporter.write(result, file_path)
        written.append(file_path)

    return written


def _print_summary(result: object) -> None:
    """Print a Rich table summary of scan results."""
    from s3_sentinel.models.report import ScanResult

    assert isinstance(result, ScanResult)

    severity_styles = {
        "critical": "bold red",
        "high": "bold yellow",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }

    table = Table(title="Scan Results", show_header=True, header_style="bold")
    table.add_column("Bucket", style="cyan")
    table.add_column("Region")
    table.add_column("Findings", justify="right")
    table.add_column("Score", justify="right")
    table.add_column("Severity")

    for report in result.bucket_reports:
        style = severity_styles.get(report.severity, "")
        table.add_row(
            report.bucket_name,
            report.region,
            str(report.total_findings),
            f"{report.risk_score:.1f}",
            Text(report.severity.upper(), style=style),
        )

    console.print()
    console.print(table)
    console.print(
        f"\n[bold]Total:[/] {result.buckets_scanned} buckets, "
        f"{result.total_findings} findings, "
        f"highest severity: [bold]{result.highest_severity.upper()}[/]"
    )


@app.command()
def scan(
    profile: str = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    region: str = typer.Option(None, "--region", "-r", help="AWS region"),
    bucket: str = typer.Option(None, "--bucket", "-b", help="Scan a specific bucket"),
    output: str = typer.Option(
        "./reports", "--output", "-o", help="Output directory for reports"
    ),
    format: str = typer.Option(  # noqa: A002
        "json", "--format", "-f", help="Report formats (comma-separated: json,csv,html)"
    ),
    min_severity: str = typer.Option(
        "low", "--min-severity", help="Minimum severity to report"
    ),
) -> None:
    """Scan S3 buckets for security misconfigurations."""
    _banner()

    try:
        from s3_sentinel.scanners.orchestrator import ScanOrchestrator
        from s3_sentinel.scoring import ScoringEngine
        from s3_sentinel.utils.aws_session import (
            create_session,
            get_s3_client,
            validate_credentials,
        )
        from s3_sentinel.utils.config_loader import load_config

        # Load config
        config = load_config()

        # AWS session
        console.print("\n[bold green]▶[/] Connecting to AWS...", highlight=False)
        session = create_session(profile=profile, region=region)
        account_id = validate_credentials(session)
        client = get_s3_client(session)
        console.print(f"  Account: {account_id}")

        # Run scan
        console.print("[bold green]▶[/] Scanning...", highlight=False)
        orchestrator = ScanOrchestrator(client, config)
        result = orchestrator.run(bucket=bucket, account_id=account_id)

        # Score
        console.print("[bold green]▶[/] Scoring...", highlight=False)
        engine = ScoringEngine(config.scoring)
        engine.score_scan_result(result)

        # Print summary
        _print_summary(result)

        # Generate reports
        reporters = _get_reporters(format)
        if reporters:
            console.print(f"\n[bold green]▶[/] Writing reports to {output}/")
            paths = _write_reports(result, reporters, output)
            for p in paths:
                console.print(f"  [dim]→ {p}[/]")

        # Exit code based on findings
        if result.errors:
            console.print(f"\n[yellow]⚠ {len(result.errors)} error(s) during scan[/]")

        _exit_with_severity(result.highest_severity, min_severity)

    except ConfigError as e:
        console.print(f"\n[red]✗ Configuration error:[/] {e}")
        raise SystemExit(EXIT_CONFIG_ERROR) from e
    except AWSSessionError as e:
        console.print(f"\n[red]✗ AWS error:[/] {e}")
        raise SystemExit(EXIT_AWS_ERROR) from e
    except S3SentinelError as e:
        console.print(f"\n[red]✗ Error:[/] {e}")
        raise SystemExit(EXIT_RUNTIME_ERROR) from e


@app.command()
def check(
    bucket: str = typer.Option(..., "--bucket", "-b", help="Bucket name to check"),
    profile: str = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    region: str = typer.Option(None, "--region", "-r", help="AWS region"),
) -> None:
    """Quick security check on a single bucket."""
    _banner()

    try:
        from s3_sentinel.scanners.orchestrator import ScanOrchestrator
        from s3_sentinel.scoring import ScoringEngine
        from s3_sentinel.utils.aws_session import (
            create_session,
            get_s3_client,
            validate_credentials,
        )
        from s3_sentinel.utils.config_loader import load_config

        config = load_config()

        console.print(f"\n[bold green]▶[/] Checking bucket: {bucket}", highlight=False)
        session = create_session(profile=profile, region=region)
        account_id = validate_credentials(session)
        client = get_s3_client(session)

        orchestrator = ScanOrchestrator(client, config)
        result = orchestrator.run(bucket=bucket, account_id=account_id)

        engine = ScoringEngine(config.scoring)
        engine.score_scan_result(result)

        _print_summary(result)

        _exit_with_severity(result.highest_severity, "low")

    except ConfigError as e:
        console.print(f"\n[red]✗ Configuration error:[/] {e}")
        raise SystemExit(EXIT_CONFIG_ERROR) from e
    except AWSSessionError as e:
        console.print(f"\n[red]✗ AWS error:[/] {e}")
        raise SystemExit(EXIT_AWS_ERROR) from e
    except S3SentinelError as e:
        console.print(f"\n[red]✗ Error:[/] {e}")
        raise SystemExit(EXIT_RUNTIME_ERROR) from e


@app.command()
def report(
    input_file: str = typer.Option(
        ..., "--input", "-i", help="Path to scan results JSON"
    ),
    output: str = typer.Option(
        "./reports", "--output", "-o", help="Output directory"
    ),
    format: str = typer.Option(  # noqa: A002
        "html", "--format", "-f", help="Report formats (comma-separated: json,csv,html)"
    ),
) -> None:
    """Generate reports from a previously saved scan JSON."""
    _banner()

    try:
        from s3_sentinel.models.report import ScanResult

        input_path = Path(input_file)
        if not input_path.exists():
            console.print(f"[red]✗ File not found:[/] {input_file}")
            raise SystemExit(EXIT_CONFIG_ERROR)

        console.print(f"\n[bold green]▶[/] Loading scan data from {input_file}")
        raw = json.loads(input_path.read_text(encoding="utf-8"))
        result = ScanResult.model_validate(raw)

        reporters = _get_reporters(format)
        if reporters:
            console.print(f"[bold green]▶[/] Writing reports to {output}/")
            paths = _write_reports(result, reporters, output)
            for p in paths:
                console.print(f"  [dim]→ {p}[/]")

        console.print("\n[green]✓ Done[/]")

    except json.JSONDecodeError as e:
        console.print(f"[red]✗ Invalid JSON:[/] {e}")
        raise SystemExit(EXIT_CONFIG_ERROR) from e
    except Exception as e:
        console.print(f"[red]✗ Error:[/] {e}")
        raise SystemExit(EXIT_RUNTIME_ERROR) from e


@app.command()
def version() -> None:
    """Show the current version."""
    _banner()


def _exit_with_severity(highest: str, threshold: str) -> None:
    """Exit with code 1 if highest severity meets or exceeds threshold."""
    severity_order = ["info", "low", "medium", "high", "critical"]
    highest_idx = severity_order.index(str(highest).lower())
    threshold_idx = severity_order.index(threshold.lower())

    if highest_idx >= threshold_idx and highest_idx > 0:
        sys.exit(EXIT_FINDINGS)


if __name__ == "__main__":
    app()
