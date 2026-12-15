"""Export utilities for DarkPulse results (JSON, JSONL, CSV, hashcat, John)."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path
from typing import Any, TextIO


class Exporter:
    """Exports DarkPulse query results to various file formats."""

    # Default CSV column order
    DEFAULT_CSV_COLUMNS = [
        "source",
        "email",
        "username",
        "password",
        "hash",
        "hash_type",
        "breach_name",
        "breach_date",
        "freshness_score",
    ]

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    @staticmethod
    def to_json(
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        indent: int = 2,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Export results as pretty-printed JSON.

        Parameters
        ----------
        results:
            List of result dicts.
        output:
            File path, open file object, or ``None`` to return string only.
        indent:
            JSON indentation depth.
        metadata:
            Optional top-level metadata (target, timestamp, etc.).

        Returns
        -------
        The JSON string.
        """
        payload: dict[str, Any] = {}
        if metadata:
            payload["metadata"] = metadata
        payload["results"] = results
        payload["total"] = len(results)

        text = json.dumps(payload, indent=indent, default=str, ensure_ascii=False)

        _write(text, output)
        return text

    # ------------------------------------------------------------------
    # JSONL
    # ------------------------------------------------------------------

    @staticmethod
    def to_jsonl(
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
    ) -> str:
        """Export results as JSONL (one JSON object per line).

        Returns the JSONL string.
        """
        lines = [json.dumps(r, default=str, ensure_ascii=False) for r in results]
        text = "\n".join(lines)
        if lines:
            text += "\n"

        _write(text, output)
        return text

    # ------------------------------------------------------------------
    # CSV
    # ------------------------------------------------------------------

    @classmethod
    def to_csv(
        cls,
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        columns: list[str] | None = None,
    ) -> str:
        """Export results as CSV.

        Parameters
        ----------
        columns:
            Column names to include. ``None`` uses the default set.

        Returns the CSV string.
        """
        cols = columns or cls.DEFAULT_CSV_COLUMNS

        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for rec in results:
            writer.writerow({c: rec.get(c, "") for c in cols})

        text = buf.getvalue()
        _write(text, output)
        return text

    # ------------------------------------------------------------------
    # Hashcat format
    # ------------------------------------------------------------------

    @staticmethod
    def to_hashcat(
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        include_username: bool = False,
    ) -> str:
        """Export hashes in hashcat format.

        Format:
        - ``hash`` (default)
        - ``hash:salt`` when a salt is present
        - ``username:hash`` when *include_username* is True

        Only records that contain a ``hash`` value are exported.

        Returns the output string.
        """
        lines: list[str] = []
        seen: set[str] = set()

        for rec in results:
            h = rec.get("hash")
            if not h:
                continue

            salt = rec.get("salt", "")
            user = rec.get("username") or rec.get("email") or ""

            if salt:
                entry = f"{h}:{salt}"
            else:
                entry = h

            if include_username and user:
                entry = f"{user}:{entry}"

            if entry not in seen:
                seen.add(entry)
                lines.append(entry)

        text = "\n".join(lines)
        if lines:
            text += "\n"

        _write(text, output)
        return text

    # ------------------------------------------------------------------
    # John the Ripper format
    # ------------------------------------------------------------------

    @staticmethod
    def to_john(
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
    ) -> str:
        """Export hashes in John the Ripper format.

        Format: ``username:hash`` or ``email:hash`` when no username is present.
        Only records with a ``hash`` value are exported.

        Returns the output string.
        """
        lines: list[str] = []
        seen: set[str] = set()

        for rec in results:
            h = rec.get("hash")
            if not h:
                continue

            user = rec.get("username") or rec.get("email") or "unknown"
            salt = rec.get("salt", "")

            if salt:
                entry = f"{user}:${h}${salt}"
            else:
                entry = f"{user}:{h}"

            if entry not in seen:
                seen.add(entry)
                lines.append(entry)

        text = "\n".join(lines)
        if lines:
            text += "\n"

        _write(text, output)
        return text


# ------------------------------------------------------------------
# Internal helper
# ------------------------------------------------------------------


def _write(text: str, output: str | Path | TextIO | None) -> None:
    """Write *text* to *output* (path, file object, or stdout)."""
    if output is None:
        return
    if isinstance(output, (str, Path)):
        Path(output).write_text(text, encoding="utf-8")
    else:
        output.write(text)
