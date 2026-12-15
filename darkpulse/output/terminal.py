"""Rich terminal output renderer for DarkPulse."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree


console = Console()

# ---------------------------------------------------------------------------
# Severity / freshness colour mapping
# ---------------------------------------------------------------------------

_FRESHNESS_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "dim",
}

_SOURCE_COLORS = {
    "dehashed": "cyan",
    "hudsonrock": "magenta",
    "leakcheck": "blue",
    "hibp": "yellow",
    "intelx": "green",
    "snusbase": "red",
}


def _freshness_style(score: float | None) -> str:
    """Return a Rich style string based on freshness score (0-100)."""
    if score is None:
        return "dim"
    if score >= 80:
        return _FRESHNESS_COLORS["critical"]
    if score >= 60:
        return _FRESHNESS_COLORS["high"]
    if score >= 40:
        return _FRESHNESS_COLORS["medium"]
    if score >= 20:
        return _FRESHNESS_COLORS["low"]
    return _FRESHNESS_COLORS["info"]


# ---------------------------------------------------------------------------
# Credential masking
# ---------------------------------------------------------------------------


def mask_credential(value: str | None, unmask: bool = False) -> str:
    """Mask a credential value for safe display.

    Shows first and last character with asterisks in between,
    e.g. ``p*****d``.  Returns the full value when *unmask* is True.
    """
    if value is None:
        return "[dim]N/A[/dim]"
    if unmask:
        return escape(value)
    if len(value) <= 2:
        return "*" * len(value)
    return f"{value[0]}{'*' * (len(value) - 2)}{value[-1]}"


def mask_hash(value: str | None, unmask: bool = False) -> str:
    """Mask a hash, showing only first 8 and last 4 characters."""
    if value is None:
        return "[dim]N/A[/dim]"
    if unmask:
        return escape(value)
    if len(value) <= 12:
        return value[:4] + "..." + value[-4:]
    return value[:8] + "..." + value[-4:]


# ---------------------------------------------------------------------------
# Terminal Renderer
# ---------------------------------------------------------------------------


class TerminalRenderer:
    """Renders DarkPulse results to the terminal using Rich."""

    def __init__(self, unmask: bool = False) -> None:
        self.unmask = unmask
        self.console = console

    # -- Breach results table ------------------------------------------------

    def render_breach_results(
        self,
        results: list[dict[str, Any]],
        title: str = "Breach Results",
    ) -> None:
        """Display breach/credential results in a coloured table."""
        if not results:
            self.console.print("[dim]No results found.[/dim]")
            return

        table = Table(
            title=title,
            show_header=True,
            header_style="bold white",
            border_style="bright_black",
            title_style="bold cyan",
            expand=True,
        )

        table.add_column("Source", style="bold", width=12)
        table.add_column("Email", width=28)
        table.add_column("Username", width=16)
        table.add_column("Password", width=20)
        table.add_column("Hash", width=18)
        table.add_column("Breach / Database", width=22)
        table.add_column("Date", width=12)
        table.add_column("Score", justify="right", width=6)

        for rec in results:
            source = rec.get("source", "unknown")
            source_style = _SOURCE_COLORS.get(source, "white")
            score = rec.get("freshness_score")
            score_style = _freshness_style(score)

            table.add_row(
                f"[{source_style}]{escape(source)}[/{source_style}]",
                escape(rec.get("email", "")) or "[dim]--[/dim]",
                escape(rec.get("username", "")) or "[dim]--[/dim]",
                mask_credential(rec.get("password"), self.unmask),
                mask_hash(rec.get("hash"), self.unmask),
                escape(rec.get("breach_name", rec.get("database_name", ""))) or "[dim]--[/dim]",
                escape(rec.get("breach_date", rec.get("date", ""))) or "[dim]--[/dim]",
                Text(
                    str(int(score)) if score is not None else "--",
                    style=score_style,
                ),
            )

        self.console.print()
        self.console.print(table)
        self.console.print(
            f"\n[dim]Total records: {len(results)}  |  "
            f"Credentials masked: {'No' if self.unmask else 'Yes'}[/dim]"
        )

    # -- Stealer log results -------------------------------------------------

    def render_stealer_results(
        self,
        results: list[dict[str, Any]],
        title: str = "Stealer Log Exposure",
    ) -> None:
        """Display stealer-log / infostealer results."""
        if not results:
            self.console.print("[dim]No stealer log results found.[/dim]")
            return

        table = Table(
            title=title,
            show_header=True,
            header_style="bold white",
            border_style="bright_black",
            title_style="bold magenta",
            expand=True,
        )

        table.add_column("Source", style="bold", width=12)
        table.add_column("Computer Name", width=20)
        table.add_column("OS", width=14)
        table.add_column("Malware", width=16)
        table.add_column("Date Compromised", width=18)
        table.add_column("Credentials", justify="right", width=12)
        table.add_column("Score", justify="right", width=6)

        for rec in results:
            source = rec.get("source", "unknown")
            source_style = _SOURCE_COLORS.get(source, "white")
            score = rec.get("freshness_score")
            score_style = _freshness_style(score)

            table.add_row(
                f"[{source_style}]{escape(source)}[/{source_style}]",
                escape(rec.get("computer_name", "")) or "[dim]--[/dim]",
                escape(rec.get("operating_system", "")) or "[dim]--[/dim]",
                escape(rec.get("malware_path", "")) or "[dim]--[/dim]",
                escape(rec.get("date_compromised", "")) or "[dim]--[/dim]",
                str(rec.get("credential_count", "--")),
                Text(
                    str(int(score)) if score is not None else "--",
                    style=score_style,
                ),
            )

        self.console.print()
        self.console.print(table)

    # -- Identity graph ------------------------------------------------------

    def render_identity_graph(
        self,
        identity: dict[str, Any],
    ) -> None:
        """Display an identity correlation graph as a tree."""
        primary = identity.get("primary_email", identity.get("primary_identifier", "Unknown"))
        risk = identity.get("risk_score", 0)
        risk_style = _freshness_style(risk)

        tree = Tree(
            f"[bold cyan]Identity: {escape(str(primary))}[/bold cyan]  "
            f"[{risk_style}](risk: {risk})[/{risk_style}]",
        )

        # Emails
        emails = identity.get("emails", [])
        if emails:
            email_branch = tree.add("[bold]Emails[/bold]")
            for email in emails:
                email_branch.add(escape(str(email)))

        # Usernames
        usernames = identity.get("usernames", [])
        if usernames:
            user_branch = tree.add("[bold]Usernames[/bold]")
            for uname in usernames:
                user_branch.add(escape(str(uname)))

        # Passwords (masked)
        passwords = identity.get("passwords", [])
        if passwords:
            pw_branch = tree.add("[bold]Passwords[/bold]")
            for pw in passwords:
                pw_branch.add(mask_credential(pw, self.unmask))

        # Breaches
        breaches = identity.get("breaches", [])
        if breaches:
            breach_branch = tree.add("[bold]Breaches[/bold]")
            for b in breaches:
                if isinstance(b, dict):
                    name = b.get("name", "Unknown")
                    date = b.get("date", "")
                    breach_branch.add(f"{escape(name)} [dim]({escape(date)})[/dim]")
                else:
                    breach_branch.add(escape(str(b)))

        # IP addresses
        ips = identity.get("ip_addresses", [])
        if ips:
            ip_branch = tree.add("[bold]IP Addresses[/bold]")
            for ip in ips:
                ip_branch.add(escape(str(ip)))

        # Associated domains
        domains = identity.get("domains", [])
        if domains:
            dom_branch = tree.add("[bold]Domains[/bold]")
            for d in domains:
                dom_branch.add(escape(str(d)))

        self.console.print()
        self.console.print(Panel(tree, title="Identity Correlation Graph", border_style="cyan"))

    # -- Timeline view -------------------------------------------------------

    def render_timeline(
        self,
        events: list[dict[str, Any]],
        title: str = "Exposure Timeline",
    ) -> None:
        """Render a chronological timeline of credential exposures."""
        if not events:
            self.console.print("[dim]No timeline events available.[/dim]")
            return

        # Sort by date
        def _sort_key(e: dict) -> str:
            return e.get("date", e.get("breach_date", "0000-00-00"))

        sorted_events = sorted(events, key=_sort_key)

        table = Table(
            title=title,
            show_header=True,
            header_style="bold white",
            border_style="bright_black",
            title_style="bold yellow",
            expand=True,
        )
        table.add_column("Date", width=12, style="bold")
        table.add_column("Event", width=30)
        table.add_column("Source", width=12)
        table.add_column("Details", ratio=1)
        table.add_column("Score", justify="right", width=6)

        for event in sorted_events:
            source = event.get("source", "unknown")
            source_style = _SOURCE_COLORS.get(source, "white")
            score = event.get("freshness_score")
            score_style = _freshness_style(score)
            date = event.get("date", event.get("breach_date", "Unknown"))

            details_parts: list[str] = []
            if event.get("email"):
                details_parts.append(f"email: {escape(event['email'])}")
            if event.get("username"):
                details_parts.append(f"user: {escape(event['username'])}")
            if event.get("password"):
                details_parts.append(f"pass: {mask_credential(event['password'], self.unmask)}")
            details = ", ".join(details_parts) if details_parts else "[dim]--[/dim]"

            table.add_row(
                escape(str(date)),
                escape(event.get("event_name", event.get("breach_name", "Unknown"))),
                f"[{source_style}]{escape(source)}[/{source_style}]",
                details,
                Text(
                    str(int(score)) if score is not None else "--",
                    style=score_style,
                ),
            )

        self.console.print()
        self.console.print(table)

    # -- API stats -----------------------------------------------------------

    def render_stats(self, stats: dict[str, Any]) -> None:
        """Display API usage statistics."""
        table = Table(
            title="API Usage Statistics",
            show_header=True,
            header_style="bold white",
            border_style="bright_black",
            title_style="bold green",
        )

        table.add_column("Source", style="bold", width=16)
        table.add_column("Status", width=12)
        table.add_column("Queries Today", justify="right", width=14)
        table.add_column("Remaining", justify="right", width=12)
        table.add_column("Rate Limit", justify="right", width=12)
        table.add_column("Last Query", width=20)

        for source_name, info in stats.items():
            status = info.get("status", "unknown")
            if status == "active":
                status_display = "[green]Active[/green]"
            elif status == "no_key":
                status_display = "[dim]No Key[/dim]"
            elif status == "rate_limited":
                status_display = "[red]Rate Limited[/red]"
            elif status == "error":
                status_display = "[red]Error[/red]"
            else:
                status_display = f"[yellow]{escape(status)}[/yellow]"

            source_style = _SOURCE_COLORS.get(source_name, "white")
            remaining = info.get("remaining")
            remaining_str = str(remaining) if remaining is not None else "[dim]N/A[/dim]"
            rate_limit = info.get("rate_limit")
            rate_str = str(rate_limit) if rate_limit is not None else "[dim]N/A[/dim]"
            last_query = info.get("last_query", "")

            table.add_row(
                f"[{source_style}]{escape(source_name)}[/{source_style}]",
                status_display,
                str(info.get("queries_today", 0)),
                remaining_str,
                rate_str,
                escape(str(last_query)) if last_query else "[dim]Never[/dim]",
            )

        self.console.print()
        self.console.print(table)

    # -- Summary panel -------------------------------------------------------

    def render_summary(
        self,
        target: str,
        query_type: str,
        total_results: int,
        sources_queried: list[str],
        risk_score: float | None = None,
        elapsed: float | None = None,
    ) -> None:
        """Display a summary panel after a query."""
        lines: list[str] = [
            f"[bold]Target:[/bold] {escape(target)}",
            f"[bold]Query Type:[/bold] {escape(query_type)}",
            f"[bold]Sources:[/bold] {', '.join(escape(s) for s in sources_queried)}",
            f"[bold]Total Results:[/bold] {total_results}",
        ]
        if risk_score is not None:
            style = _freshness_style(risk_score)
            lines.append(f"[bold]Risk Score:[/bold] [{style}]{int(risk_score)}/100[/{style}]")
        if elapsed is not None:
            lines.append(f"[bold]Elapsed:[/bold] {elapsed:.2f}s")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines.append(f"[bold]Timestamp:[/bold] {now}")

        self.console.print()
        self.console.print(
            Panel(
                "\n".join(lines),
                title="[bold]DarkPulse Query Summary[/bold]",
                border_style="cyan",
            )
        )

    # -- Scope warning -------------------------------------------------------

    def render_scope_warning(self, target: str, scope_domains: list[str]) -> None:
        """Display an OPSEC warning when querying out-of-scope targets."""
        self.console.print()
        self.console.print(
            Panel(
                f"[bold red]WARNING:[/bold red] Target [bold]{escape(target)}[/bold] "
                f"is not in the defined scope.\n\n"
                f"Authorized scope: {', '.join(escape(d) for d in scope_domains)}\n\n"
                f"Proceeding may violate your Rules of Engagement (ROE).\n"
                f"Use [bold]--force[/bold] to override.",
                title="[bold red]Scope Violation[/bold red]",
                border_style="red",
            )
        )

    # -- Error display -------------------------------------------------------

    def render_error(self, message: str, source: str | None = None) -> None:
        """Display an error message."""
        prefix = f"[{_SOURCE_COLORS.get(source, 'red')}]{escape(source)}[/]: " if source else ""
        self.console.print(f"\n[red]ERROR:[/red] {prefix}{escape(message)}")

    # -- ROE notice ----------------------------------------------------------

    def render_roe_notice(self, roe_ref: str | None = None) -> None:
        """Display Rules of Engagement reference."""
        ref = roe_ref or "No ROE reference configured. Set via 'darkpulse config set roe_reference <value>'"
        self.console.print(
            Panel(
                f"[bold]Rules of Engagement Reference:[/bold]\n{escape(ref)}\n\n"
                "[dim]All queries are logged to the local audit log.\n"
                "Ensure authorization before querying any target.[/dim]",
                title="[bold]OPSEC Notice[/bold]",
                border_style="yellow",
            )
        )
