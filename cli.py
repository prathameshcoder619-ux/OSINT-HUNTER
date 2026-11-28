from pathlib import Path
import json
import typer
from rich import print
from rich.table import Table
from . import __version__
from .core import collect_domain, save_case, add_public_reference
from .images import analyze_image
from .reports import write_report

app = typer.Typer(help="OSINT HUNTER: privacy-conscious OSINT for organizations and professional public assets.")
@app.callback()
def main():
    """Collect and organize public, authorized information."""

@app.command()
def version():
    """Show version."""
    print(f"OSINT HUNTER [bold cyan]v{__version__}[/bold cyan]")

@app.command()
def init(case: str = typer.Option("case", "--case", help="Local case directory")):
    """Create a local investigation case."""
    Path(case).mkdir(parents=True, exist_ok=True)
    (Path(case) / "README.txt").write_text(
        "OSINT HUNTER case. Store only information you are authorized to process.\\n", encoding="utf-8")
    print(f"[green]Case initialized:[/green] {case}")

@app.command()
def domain(target: str, case: str = typer.Option("case", "--case"),
           timeout: float = typer.Option(8.0, min=1.0, max=30.0)):
    """Audit public DNS, TLS certificate metadata and HTTPS security headers."""
    try:
        record = collect_domain(target, timeout)
        path = save_case(case, record)
        table = Table(title=f"Public domain audit: {record['target']}")
        table.add_column("Check"); table.add_column("Result")
        table.add_row("DNS addresses", str(len(record.get("dns", []))))
        table.add_row("TLS", "Observed" if "tls" in record else "Unavailable")
        table.add_row("HTTPS", str(record.get("http", {}).get("status_code", "Unavailable")))
        table.add_row("Errors", str(len(record.get("errors", []))))
        print(table); print(f"[green]Saved:[/green] {path}")
    except Exception as e:
        raise typer.BadParameter(str(e))

@app.command()
def image(file: Path, case: str = typer.Option("case", "--case"),
          model: str = typer.Option(None, "--model", help="Path to a local YOLO model (.pt); no model is downloaded."),
          confidence: float = typer.Option(0.35, min=0.05, max=0.99)):
    """Analyze image metadata and optionally detect non-identifying objects."""
    try:
        record = analyze_image(str(file), model, confidence)
        path = save_case(case, record)
        print_json = json.dumps(record, indent=2, ensure_ascii=False)
        print(print_json[:12000])
        print(f"[green]Saved:[/green] {path}")
    except Exception as e:
        raise typer.BadParameter(str(e))

@app.command("add-reference")
def add_reference(url: str, label: str = typer.Option("", "--label"),
                  case: str = typer.Option("case", "--case")):
    """Save a user-supplied public professional/organization URL as evidence (no scraping)."""
    try:
        record = add_public_reference(url, label)
        path = save_case(case, record)
        print(f"[green]Reference saved:[/green] {path}")
    except Exception as e:
        raise typer.BadParameter(str(e))

@app.command()
def report(case: str = typer.Option("case", "--case"),
           output: str = typer.Option(None, "--output")):
    """Generate an HTML report from local case records."""
    try:
        path = write_report(case, output)
        print(f"[green]Report created:[/green] {path}")
    except Exception as e:
        raise typer.BadParameter(str(e))

if __name__ == "__main__":
    app()
