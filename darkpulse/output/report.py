"""Markdown report generator for DarkPulse."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from darkpulse.output.terminal import mask_credential, mask_hash


class ReportGenerator:
    """Generates structured Markdown intelligence reports."""

    def __init__(self, unmask: bool = False) -> None:
        self.unmask = unmask

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate(
        self,
        target: str,
        query_type: str,
        results: list[dict[str, Any]],
        identity: dict[str, Any] | None = None,
        timeline: list[dict[str, Any]] | None = None,
        risk_score: float | None = None,
        sources_queried: list[str] | None = None,
        roe_reference: str | None = None,
        output_path: str | Path | None = None,
    ) -> str:
        """Build a full Markdown report and optionally write it to *output_path*.

        Returns the Markdown string.
        """
        sections: list[str] = []

        sections.append(self._header(target, query_type))
        sections.append(self._executive_summary(
            target, query_type, results, risk_score, sources_queried,
        ))
        sections.append(self._findings_by_source(results))

        if identity:
            sections.append(self._identity_correlation(identity))

        if timeline:
            sections.append(self._timeline_section(timeline))

        sections.append(self._credential_table(results))

        if risk_score is not None:
            sections.append(self._risk_section(risk_score, results))

        sections.append(self._roe_section(roe_reference))
        sections.append(self._footer())

        report = "\n\n".join(sections)

        if output_path:
            Path(output_path).write_text(report, encoding="utf-8")

        return report

    # ------------------------------------------------------------------
    # Section builders
    # ------------------------------------------------------------------

    def _header(self, target: str, query_type: str) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return (
            f"# DarkPulse Intelligence Report\n\n"
            f"| Field | Value |\n"
            f"|-------|-------|\n"
            f"| **Target** | `{target}` |\n"
            f"| **Query Type** | {query_type} |\n"
            f"| **Generated** | {now} |\n"
            f"| **Classification** | CONFIDENTIAL - Authorized Use Only |"
        )

    def _executive_summary(
        self,
        target: str,
        query_type: str,
        results: list[dict[str, Any]],
        risk_score: float | None,
        sources_queried: list[str] | None,
    ) -> str:
        total = len(results)
        sources = set(r.get("source", "unknown") for r in results)
        with_passwords = sum(1 for r in results if r.get("password"))
        with_hashes = sum(1 for r in results if r.get("hash"))
        unique_emails = len({r.get("email") for r in results if r.get("email")})
        unique_usernames = len({r.get("username") for r in results if r.get("username")})

        risk_label = self._risk_label(risk_score) if risk_score is not None else "N/A"

        lines = [
            "## Executive Summary\n",
            f"Query against `{target}` ({query_type}) returned **{total}** records "
            f"across **{len(sources)}** source(s).\n",
            f"- **Risk Score:** {int(risk_score) if risk_score is not None else 'N/A'}/100 ({risk_label})",
            f"- **Sources queried:** {', '.join(sources_queried or sorted(sources))}",
            f"- **Unique emails:** {unique_emails}",
            f"- **Unique usernames:** {unique_usernames}",
            f"- **Plaintext passwords:** {with_passwords}",
            f"- **Password hashes:** {with_hashes}",
        ]
        return "\n".join(lines)

    def _findings_by_source(self, results: list[dict[str, Any]]) -> str:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in results:
            grouped.setdefault(r.get("source", "unknown"), []).append(r)

        lines = ["## Findings by Source\n"]
        for source, records in sorted(grouped.items()):
            pw_count = sum(1 for r in records if r.get("password"))
            hash_count = sum(1 for r in records if r.get("hash"))
            breaches = {r.get("breach_name", r.get("database_name", "")) for r in records} - {""}
            lines.append(f"### {source.title()} ({len(records)} records)\n")
            lines.append(f"- Plaintext passwords: {pw_count}")
            lines.append(f"- Password hashes: {hash_count}")
            if breaches:
                lines.append(f"- Breaches/databases: {', '.join(sorted(breaches))}")
            lines.append("")

        return "\n".join(lines)

    def _identity_correlation(self, identity: dict[str, Any]) -> str:
        lines = ["## Identity Correlation\n"]

        primary = identity.get("primary_email", identity.get("primary_identifier", "Unknown"))
        lines.append(f"**Primary identifier:** `{primary}`\n")

        if identity.get("emails"):
            lines.append("**Associated emails:**")
            for e in identity["emails"]:
                lines.append(f"- `{e}`")
            lines.append("")

        if identity.get("usernames"):
            lines.append("**Associated usernames:**")
            for u in identity["usernames"]:
                lines.append(f"- `{u}`")
            lines.append("")

        if identity.get("breaches"):
            lines.append("**Breach exposure:**")
            for b in identity["breaches"]:
                if isinstance(b, dict):
                    lines.append(f"- {b.get('name', 'Unknown')} ({b.get('date', 'N/A')})")
                else:
                    lines.append(f"- {b}")
            lines.append("")

        if identity.get("ip_addresses"):
            lines.append("**IP addresses:**")
            for ip in identity["ip_addresses"]:
                lines.append(f"- `{ip}`")
            lines.append("")

        if identity.get("domains"):
            lines.append("**Associated domains:**")
            for d in identity["domains"]:
                lines.append(f"- `{d}`")
            lines.append("")

        return "\n".join(lines)

    def _timeline_section(self, timeline: list[dict[str, Any]]) -> str:
        def _sort_key(e: dict) -> str:
            return e.get("date", e.get("breach_date", "0000-00-00"))

        sorted_events = sorted(timeline, key=_sort_key)

        lines = [
            "## Exposure Timeline\n",
            "| Date | Event | Source | Details |",
            "|------|-------|--------|---------|",
        ]

        for event in sorted_events:
            date = event.get("date", event.get("breach_date", "Unknown"))
            name = event.get("event_name", event.get("breach_name", "Unknown"))
            source = event.get("source", "unknown")
            details_parts: list[str] = []
            if event.get("email"):
                details_parts.append(f"email: {event['email']}")
            if event.get("username"):
                details_parts.append(f"user: {event['username']}")
            if event.get("password"):
                details_parts.append(
                    f"pass: {mask_credential(event['password'], self.unmask)}"
                )
            details = ", ".join(details_parts) if details_parts else "--"
            lines.append(f"| {date} | {name} | {source} | {details} |")

        return "\n".join(lines)

    def _credential_table(self, results: list[dict[str, Any]]) -> str:
        lines = [
            "## Credential Details\n",
            "| Source | Email | Username | Password | Hash | Breach | Date |",
            "|--------|-------|----------|----------|------|--------|------|",
        ]

        for rec in results:
            source = rec.get("source", "unknown")
            email = rec.get("email", "--")
            username = rec.get("username", "--")
            password = mask_credential(rec.get("password"), self.unmask)
            hash_val = mask_hash(rec.get("hash"), self.unmask)
            breach = rec.get("breach_name", rec.get("database_name", "--"))
            date = rec.get("breach_date", rec.get("date", "--"))
            lines.append(
                f"| {source} | {email} | {username} | {password} | {hash_val} | {breach} | {date} |"
            )

        if not self.unmask:
            lines.append(
                "\n> **Note:** Credentials are masked. Re-run with `--unmask` to reveal full values."
            )

        return "\n".join(lines)

    def _risk_section(self, risk_score: float, results: list[dict[str, Any]]) -> str:
        label = self._risk_label(risk_score)
        pw_count = sum(1 for r in results if r.get("password"))

        lines = [
            "## Risk Assessment\n",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Overall Risk Score | **{int(risk_score)}/100** ({label}) |",
            f"| Plaintext Passwords | {pw_count} |",
            f"| Total Exposures | {len(results)} |",
        ]

        # Risk factors
        factors: list[str] = []
        if pw_count > 0:
            factors.append("Plaintext passwords available in breach data")
        high_freshness = [r for r in results if (r.get("freshness_score") or 0) >= 70]
        if high_freshness:
            factors.append(f"{len(high_freshness)} record(s) with high freshness score (stealer logs / recent breaches)")
        stealer = [r for r in results if r.get("source") == "hudsonrock"]
        if stealer:
            factors.append("Infostealer/stealer-log exposure detected")

        if factors:
            lines.append("\n**Key risk factors:**\n")
            for f in factors:
                lines.append(f"- {f}")

        return "\n".join(lines)

    def _roe_section(self, roe_reference: str | None) -> str:
        ref = roe_reference or "No ROE reference configured."
        return (
            "## Rules of Engagement\n\n"
            f"{ref}\n\n"
            "> This report was generated as part of an authorized security assessment.\n"
            "> All queries are logged in the local audit trail.\n"
            "> Distribution of this report should be limited to authorized personnel only."
        )

    def _footer(self) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return (
            "---\n\n"
            f"*Report generated by DarkPulse at {now}*\n"
            "*Breach intelligence aggregator for authorized red team operations*"
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _risk_label(score: float | None) -> str:
        if score is None:
            return "N/A"
        if score >= 80:
            return "CRITICAL"
        if score >= 60:
            return "HIGH"
        if score >= 40:
            return "MEDIUM"
        if score >= 20:
            return "LOW"
        return "INFO"
