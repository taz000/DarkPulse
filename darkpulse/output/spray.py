"""Spray-list generator for DarkPulse."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, TextIO


class SprayListGenerator:
    """Generates credential spray lists from breach query results.

    Spray lists contain ``identifier:password`` pairs suitable for
    password-spraying tools.
    """

    def generate(
        self,
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        *,
        use_email: bool = True,
        use_username: bool = False,
        min_freshness: float = 0.0,
        plaintext_only: bool = True,
        deduplicate: bool = True,
        domain_filter: str | None = None,
    ) -> list[str]:
        """Build a spray list from query results.

        Parameters
        ----------
        results:
            List of result dicts (from aggregator).
        output:
            Destination: file path, open file object, or ``None`` (return only).
        use_email:
            Include ``email:password`` entries.
        use_username:
            Include ``username:password`` entries.
        min_freshness:
            Minimum freshness score to include a record (0-100).
        plaintext_only:
            If True, skip records that only have a hash and no plaintext password.
        deduplicate:
            Remove duplicate entries.
        domain_filter:
            If set, only include emails matching this domain.

        Returns
        -------
        List of ``identifier:password`` strings.
        """
        entries: list[str] = []
        seen: set[str] = set()

        for rec in results:
            password = rec.get("password")

            # Skip records without a plaintext password when plaintext_only is set
            if plaintext_only and not password:
                continue

            # If not plaintext-only, fall back to hash as the "password" value
            if not password:
                password = rec.get("hash")
            if not password:
                continue

            # Freshness filter
            freshness = rec.get("freshness_score")
            if freshness is not None and freshness < min_freshness:
                continue

            identifiers: list[str] = []

            if use_email:
                email = rec.get("email")
                if email:
                    if domain_filter:
                        if email.lower().endswith(f"@{domain_filter.lower()}"):
                            identifiers.append(email)
                    else:
                        identifiers.append(email)

            if use_username:
                username = rec.get("username")
                if username:
                    identifiers.append(username)

            # If neither flag matched, try email then username as fallback
            if not identifiers:
                email = rec.get("email")
                username = rec.get("username")
                if email:
                    if not domain_filter or email.lower().endswith(f"@{domain_filter.lower()}"):
                        identifiers.append(email)
                elif username:
                    identifiers.append(username)

            for ident in identifiers:
                entry = f"{ident}:{password}"
                if deduplicate:
                    if entry in seen:
                        continue
                    seen.add(entry)
                entries.append(entry)

        # Write output
        if output is not None:
            text = "\n".join(entries)
            if entries:
                text += "\n"
            if isinstance(output, (str, Path)):
                Path(output).write_text(text, encoding="utf-8")
            else:
                output.write(text)

        return entries

    def generate_userlist(
        self,
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        *,
        domain_filter: str | None = None,
        use_email: bool = True,
        use_username: bool = False,
        deduplicate: bool = True,
    ) -> list[str]:
        """Generate a list of unique identifiers (emails/usernames) only.

        Useful as a user list for spraying with a single common password.
        """
        identifiers: list[str] = []
        seen: set[str] = set()

        for rec in results:
            candidates: list[str] = []

            if use_email:
                email = rec.get("email")
                if email:
                    if domain_filter:
                        if email.lower().endswith(f"@{domain_filter.lower()}"):
                            candidates.append(email)
                    else:
                        candidates.append(email)

            if use_username:
                username = rec.get("username")
                if username:
                    candidates.append(username)

            for ident in candidates:
                if deduplicate:
                    if ident in seen:
                        continue
                    seen.add(ident)
                identifiers.append(ident)

        if output is not None:
            text = "\n".join(identifiers)
            if identifiers:
                text += "\n"
            if isinstance(output, (str, Path)):
                Path(output).write_text(text, encoding="utf-8")
            else:
                output.write(text)

        return identifiers

    def generate_password_list(
        self,
        results: list[dict[str, Any]],
        output: str | Path | TextIO | None = None,
        *,
        min_freshness: float = 0.0,
        deduplicate: bool = True,
    ) -> list[str]:
        """Extract unique plaintext passwords from results.

        Useful for building a custom wordlist from breach data.
        """
        passwords: list[str] = []
        seen: set[str] = set()

        for rec in results:
            pw = rec.get("password")
            if not pw:
                continue

            freshness = rec.get("freshness_score")
            if freshness is not None and freshness < min_freshness:
                continue

            if deduplicate:
                if pw in seen:
                    continue
                seen.add(pw)
            passwords.append(pw)

        if output is not None:
            text = "\n".join(passwords)
            if passwords:
                text += "\n"
            if isinstance(output, (str, Path)):
                Path(output).write_text(text, encoding="utf-8")
            else:
                output.write(text)

        return passwords
