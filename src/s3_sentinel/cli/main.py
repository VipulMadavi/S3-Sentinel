"""S3 Sentinel CLI — entry point."""

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from s3_sentinel import __version__

app = typer.Typer(
    name="s3-sentinel",
    help="AWS S3 Bucket Exposure Scanner — detect misconfigurations, score risk, export reports.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()


def _banner() -> None:
    """Display the S3 Sentinel banner."""
    title = Text("S3 Sentinel", style="bold cyan")
    subtitle = Text(f"v{__version__} — AWS S3 Bucket Exposure Scanner", style="dim")
    content = Text.assemble(title, "\n", subtitle)
    console.print(Panel(content, border_style="cyan", padding=(1, 2)))


@app.command()
def scan(
    profile: str = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    region: str = typer.Option(None, "--region", "-r", help="AWS region"),
    bucket: str = typer.Option(None, "--bucket", "-b", help="Scan a specific bucket"),
    output: str = typer.Option("./reports", "--output", "-o", help="Output directory for reports"),
    format: str = typer.Option(  # noqa: A002
        "json", "--format", "-f", help="Report format: json, csv, html"
    ),
) -> None:
    """Scan S3 buckets for security misconfigurations."""
    _banner()
    console.print(f"\n[bold green]▶[/] Starting scan...", highlight=False)
    console.print(f"  Profile: {profile or 'default'}")
    console.print(f"  Region:  {region or 'all regions'}")
    console.print(f"  Bucket:  {bucket or 'all buckets'}")
    console.print(f"  Output:  {output}")
    console.print(f"  Format:  {format}")
    console.print("\n[dim]Scanner implementation coming in Milestone 2+[/dim]")


@app.command()
def version() -> None:
    """Show the current version."""
    _banner()


if __name__ == "__main__":
    app()
