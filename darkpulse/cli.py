"""DarkPulse CLI -- Breach and stealer-log intelligence aggregator."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, Optional

import click
from rich.console import Console
from rich.table import Table

from darkpulse import __version__
from darkpulse.config import (
    AuditLogger,
    DarkPulseConfig,
    KeyManager,
    SUPPORTED_SOURCES,
)
from darkpulse.core.aggregator import SourceAggregator
from darkpulse.core.correlator import IdentityCorrelator
from darkpulse.core.scope import ScopeValidator
from darkpulse.core.scorer import FreshnessScorer
from darkpulse.output.terminal import TerminalRenderer, mask_credential
from darkpulse.output.export import Exporter
from darkpulse.output.report import ReportGenerator
from darkpulse.output.spray import SprayListGenerator

console = Console(stderr=True)

VALID_FORMATS = ["table", "json", "jsonl", "csv", "markdown", "hashcat", "john"]


# ---------------------------------------------------------------------------
# Shared context
# ---------------------------------------------------------------------------


class DarkPulseContext:
    """Shared context passed through Click commands."""

    def __init__(
        self,
        output_format: str,
        output_file: Optional[str],
        unmask: bool,
        sources: Optional[list[str]],
        no_cache: bool,
        scope_check: bool,
        verbose: bool,
        roe: Optional[str],
    ) -> None:
        self.output_format = output_format
        self.output_file = output_file
        self.unmask = unmask
        self.sources = sources
        self.no_cache = no_cache
        self.scope_check = scope_check
        self.verbose = verbose
        self.roe = roe
        self.config = DarkPulseConfig()
        self.key_manager = KeyManager()
        self.audit = AuditLogger()
        self.renderer = TerminalRenderer(unmask=unmask)
        self.console = Console()
        self.err_console = Console(stderr=True)

    def get_aggregator(self) -> SourceAggregator:
        return SourceAggregator(
            config=self.config,
            key_manager=self.key_manager,
            audit=self.audit,
            source_filter=self.sources,
        )

    def get_scope_validator(self) -> ScopeValidator:
        return ScopeValidator()

    def validate_scope(self, target: str, target_type: str) -> bool:
        if not self.scope_check:
            return True
        validator = self.get_scope_validator()
        warning = validator.warn_out_of_scope(target, target_type)
        if warning:
            self.err_console.print(f"[bold red]{warning}[/bold red]")
            return False
        return True

    def output_results(
        self,
        result: Any,
        title: str = "Results",
        records: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        """Route results to the correct output handler."""
        from darkpulse.core.aggregator import AggregatedResult

        if isinstance(result, AggregatedResult):
            records = [r.to_dict() for r in result.all_records]
        elif records is None and isinstance(result, dict):
            records = result.get("records", [])
        elif records is None and isinstance(result, list):
            records = result

        if self.output_format == "table":
            self.renderer.render_breach_results(records or [], title=title)
        elif self.output_format == "json":
            content = Exporter.to_json(records or [])
            self._write_or_print(content)
        elif self.output_format == "jsonl":
            content = Exporter.to_jsonl(records or [])
            self._write_or_print(content)
        elif self.output_format == "csv":
            content = Exporter.to_csv(records or [])
            self._write_or_print(content)
        elif self.output_format == "markdown":
            gen = ReportGenerator(unmask=self.unmask)
            content = gen.generate(
                target=title,
                query_type="query",
                results=records or [],
                roe_reference=self.roe,
            )
            self._write_or_print(content)
        elif self.output_format == "hashcat":
            content = Exporter.to_hashcat(records or [])
            self._write_or_print(content)
        elif self.output_format == "john":
            content = Exporter.to_john(records or [])
            self._write_or_print(content)

    def _write_or_print(self, content: str) -> None:
        if self.output_file:
            path = Path(self.output_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            self.err_console.print(f"[green]Output written to {path}[/green]")
        else:
            click.echo(content)


pass_ctx = click.make_pass_decorator(DarkPulseContext)


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group(invoke_without_command=True)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(VALID_FORMATS, case_sensitive=False),
    default="table",
    help="Output format.",
)
@click.option("--output", "-o", "output_file", type=str, default=None, help="Output file path.")
@click.option("--unmask", is_flag=True, default=False, help="Show full credentials (no masking).")
@click.option(
    "--sources",
    "-s",
    type=str,
    default=None,
    help="Comma-separated list of sources to query.",
)
@click.option("--no-cache", is_flag=True, default=False, help="Skip result cache.")
@click.option(
    "--scope-check/--no-scope-check",
    default=True,
    help="Enable/disable scope validation.",
)
@click.option("--verbose", "-v", is_flag=True, default=False, help="Verbose output.")
@click.option("--roe", type=str, default=None, help="Path to Rules of Engagement file.")
@click.version_option(version=__version__, prog_name="DarkPulse")
@click.pass_context
def cli(
    ctx: click.Context,
    output_format: str,
    output_file: Optional[str],
    unmask: bool,
    sources: Optional[str],
    no_cache: bool,
    scope_check: bool,
    verbose: bool,
    roe: Optional[str],
) -> None:
    """DarkPulse -- Breach & stealer-log intelligence aggregator.

    Query multiple breach/credential data sources from one CLI,
    correlate identities, and output actionable intelligence
    for red team credential operations.
    """
    source_list = None
    if sources:
        source_list = [s.strip().lower() for s in sources.split(",")]
        invalid = [s for s in source_list if s not in SUPPORTED_SOURCES]
        if invalid:
            console.print(f"[bold red]Unknown sources: {', '.join(invalid)}[/bold red]")
            console.print(f"Valid sources: {', '.join(SUPPORTED_SOURCES)}")
            raise SystemExit(1)

    ctx.obj = DarkPulseContext(
        output_format=output_format,
        output_file=output_file,
        unmask=unmask,
        sources=source_list,
        no_cache=no_cache,
        scope_check=scope_check,
        verbose=verbose,
        roe=roe,
    )

    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


# ---------------------------------------------------------------------------
# Query commands
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("target")
@pass_ctx
def domain(ctx: DarkPulseContext, target: str) -> None:
    """Query all exposed credentials for a DOMAIN."""
    if not ctx.validate_scope(target, "domain"):
        raise SystemExit(1)

    async def _run() -> Any:
        async with ctx.get_aggregator() as agg:
            return await agg.query_domain(target)

    result = asyncio.run(_run())
    ctx.output_results(result, title=f"Domain Exposure: {target}")


@cli.command()
@click.argument("target")
@pass_ctx
def email(ctx: DarkPulseContext, target: str) -> None:
    """Full identity exposure report for an EMAIL."""
    if not ctx.validate_scope(target, "email"):
        raise SystemExit(1)

    async def _run() -> Any:
        async with ctx.get_aggregator() as agg:
            return await agg.query_email(target)

    result = asyncio.run(_run())
    ctx.output_results(result, title=f"Email Exposure: {target}")


@cli.command()
@click.argument("target")
@pass_ctx
def username(ctx: DarkPulseContext, target: str) -> None:
    """Query breach sources for a USERNAME."""

    async def _run() -> Any:
        async with ctx.get_aggregator() as agg:
            return await agg.query_username(target)

    result = asyncio.run(_run())
    ctx.output_results(result, title=f"Username Exposure: {target}")


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@pass_ctx
def bulk(ctx: DarkPulseContext, file: str) -> None:
    """Batch query from FILE (one target per line).

    Lines prefixed with 'email:', 'domain:', or 'username:' set the type.
    Bare lines are auto-detected.
    """
    from darkpulse.sources.base import QueryType

    targets = _parse_bulk_file(file)
    if not targets:
        console.print("[yellow]No valid targets found in file.[/yellow]")
        raise SystemExit(1)

    console.print(f"[cyan]Loaded {len(targets)} targets from {file}[/cyan]")

    type_map = {"email": QueryType.EMAIL, "domain": QueryType.DOMAIN, "username": QueryType.USERNAME}

    async def _run() -> list:
        async with ctx.get_aggregator() as agg:
            qt_targets = [(type_map.get(t, QueryType.EMAIL), v) for t, v in targets]
            return await agg.query_bulk(qt_targets)

    results = asyncio.run(_run())
    all_records: list[dict[str, Any]] = []
    for r in results:
        all_records.extend([rec.to_dict() for rec in r.all_records])
    ctx.output_results(None, title=f"Bulk Query: {file}", records=all_records)


@cli.command("spray-list")
@click.argument("target")
@click.option("--min-freshness", type=float, default=0.0, help="Minimum freshness score (0-100).")
@pass_ctx
def spray_list(ctx: DarkPulseContext, target: str, min_freshness: float) -> None:
    """Generate a username:password spray list for a DOMAIN."""
    if not ctx.validate_scope(target, "domain"):
        raise SystemExit(1)

    async def _run() -> Any:
        async with ctx.get_aggregator() as agg:
            return await agg.query_domain(target)

    result = asyncio.run(_run())
    records = [r.to_dict() for r in result.all_records]

    gen = SprayListGenerator()
    pairs = gen.generate(records, min_freshness=min_freshness, domain_filter=target)

    output_text = "\n".join(pairs) + "\n" if pairs else ""
    if ctx.output_file:
        path = Path(ctx.output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output_text, encoding="utf-8")
        console.print(f"[green]Spray list ({len(pairs)} entries) written to {path}[/green]")
    else:
        click.echo(output_text)


@cli.command()
@click.argument("target")
@pass_ctx
def identity(ctx: DarkPulseContext, target: str) -> None:
    """Full identity correlation graph for an EMAIL."""
    if not ctx.validate_scope(target, "email"):
        raise SystemExit(1)

    async def _run() -> Any:
        async with ctx.get_aggregator() as agg:
            return await agg.query_email(target)

    result = asyncio.run(_run())
    correlator = IdentityCorrelator()
    graph = correlator.correlate(result)

    if ctx.output_format == "table":
        for ident in graph.get("identities", []):
            ctx.renderer.render_identity_graph(ident)
        ctx.renderer.render_timeline(graph.get("timeline", []))
    else:
        import json

        content = json.dumps(graph, indent=2, default=str)
        ctx._write_or_print(content)


@cli.command()
@pass_ctx
def stats(ctx: DarkPulseContext) -> None:
    """Show API usage and remaining credits for configured sources."""

    async def _run() -> dict:
        async with ctx.get_aggregator() as agg:
            return await agg.get_stats()

    usage = asyncio.run(_run())
    ctx.renderer.render_stats(usage)


# ---------------------------------------------------------------------------
# Config subgroup
# ---------------------------------------------------------------------------


@cli.group()
def config() -> None:
    """Manage DarkPulse configuration and API keys."""


@config.command("set-key")
@click.argument("source", type=click.Choice(SUPPORTED_SOURCES, case_sensitive=False))
@click.argument("key")
def config_set_key(source: str, key: str) -> None:
    """Set an API key for a SOURCE."""
    km = KeyManager()
    km.set_key(source.lower(), key)
    console.print(f"[green]API key for '{source}' saved successfully.[/green]")


@config.command("show")
def config_show() -> None:
    """Show current configuration and key status."""
    km = KeyManager()
    cfg = DarkPulseConfig()

    table = Table(title="DarkPulse Configuration", show_header=True)
    table.add_column("Setting", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Config directory", str(Path.home() / ".darkpulse"))
    table.add_row("Default output", str(cfg.get("general.default_output", "terminal")))
    table.add_row("Mask credentials", str(cfg.get("general.mask_credentials", True)))
    table.add_row("Cache TTL (hours)", str(cfg.get("general.cache_ttl_hours", 24)))
    Console().print(table)

    key_table = Table(title="API Key Status", show_header=True)
    key_table.add_column("Source", style="cyan")
    key_table.add_column("Status", style="white")
    configured = km.list_configured_sources()
    for source in SUPPORTED_SOURCES:
        status = "[green]Configured[/green]" if source in configured else "[red]Not set[/red]"
        key_table.add_row(source, status)
    Console().print(key_table)


@config.command("clear-cache")
def config_clear_cache() -> None:
    """Clear the result cache."""
    from darkpulse.db.cache import CacheDB

    async def _run() -> None:
        async with CacheDB() as db:
            count = await db.clear_cache()
            console.print(f"[green]Cache cleared ({count} entries removed).[/green]")

    asyncio.run(_run())


@config.command("init-scope")
def config_init_scope() -> None:
    """Create a template scope file."""
    path = ScopeValidator.create_default_scope_file()
    console.print(f"[green]Scope template created at {path}[/green]")
    console.print("[dim]Edit it to define your authorized engagement scope.[/dim]")


@config.command("audit-log")
@click.option("--limit", "-n", type=int, default=20, help="Number of entries to show.")
def config_audit_log(limit: int) -> None:
    """Show recent audit log entries."""
    audit = AuditLogger()
    entries = audit.read(last_n=limit)

    if not entries:
        console.print("[dim]No audit log entries found.[/dim]")
        return

    table = Table(title="Audit Log", show_header=True)
    table.add_column("Timestamp", width=22)
    table.add_column("Action", width=16)
    table.add_column("Target", width=30)
    table.add_column("Sources", width=30)
    table.add_column("Results", justify="right", width=8)

    for entry in entries:
        table.add_row(
            entry.get("timestamp", ""),
            entry.get("action", ""),
            entry.get("target", ""),
            ", ".join(entry.get("sources", [])),
            str(entry.get("result_count", 0)),
        )

    Console().print(table)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_bulk_file(filepath: str) -> list[tuple[str, str]]:
    """Parse a bulk target file. Returns list of (type, value) tuples."""
    targets: list[tuple[str, str]] = []
    path = Path(filepath)

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if ":" in line and line.split(":", 1)[0].lower() in ("email", "domain", "username"):
            ttype, value = line.split(":", 1)
            targets.append((ttype.strip().lower(), value.strip()))
        elif "@" in line:
            targets.append(("email", line))
        elif "." in line and not any(c.isspace() for c in line):
            targets.append(("domain", line))
        else:
            targets.append(("username", line))

    return targets


def main() -> None:
    """Entry point for direct execution."""
    cli()


if __name__ == "__main__":
    main()
