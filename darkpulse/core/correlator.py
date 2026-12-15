"""Identity correlation engine.

Cross-references breach records from multiple sources to build an identity
graph linking emails, usernames, passwords, and breaches.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from darkpulse.core.aggregator import AggregatedResult
from darkpulse.sources.base import BreachRecord


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class IdentityNode:
    """Represents a single correlated identity."""

    email: str
    usernames: set[str] = field(default_factory=set)
    passwords: set[str] = field(default_factory=set)
    hashes: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    ip_addresses: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    breaches: list[dict[str, str]] = field(default_factory=list)
    stealer_logs: list[dict[str, Any]] = field(default_factory=list)
    credentials: list[dict[str, Any]] = field(default_factory=list)
    sources: set[str] = field(default_factory=set)
    records: list[BreachRecord] = field(default_factory=list)
    _breach_names: set[str] = field(default_factory=set, repr=False)

    def add_username(self, username: str) -> None:
        if username:
            self.usernames.add(username)

    def add_credential(
        self,
        password: Optional[str] = None,
        hashed_password: Optional[str] = None,
        source: str = "",
    ) -> None:
        cred: dict[str, Any] = {"source": source}
        if password:
            cred["password"] = password
            self.passwords.add(password)
        if hashed_password:
            cred["hash"] = hashed_password
            self.hashes.add(hashed_password)
        if password or hashed_password:
            self.credentials.append(cred)

    def add_breach(self, name: str, date: str = "", source: str = "") -> None:
        if name and name not in self._breach_names:
            self._breach_names.add(name)
            self.breaches.append({"name": name, "date": date, "source": source})

    def add_stealer_log(self, entry: dict[str, Any]) -> None:
        self.stealer_logs.append(entry)

    @property
    def exposure_count(self) -> int:
        return len(self.records)

    @property
    def has_plaintext(self) -> bool:
        return len(self.passwords) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "usernames": sorted(self.usernames),
            "password_count": len(self.passwords),
            "hash_count": len(self.hashes),
            "names": sorted(self.names),
            "phones": sorted(self.phones),
            "ip_addresses": sorted(self.ip_addresses),
            "domains": sorted(self.domains),
            "breaches": self.breaches,
            "stealer_logs": self.stealer_logs,
            "credentials": self.credentials,
            "sources": sorted(self.sources),
            "exposure_count": self.exposure_count,
            "has_plaintext": self.has_plaintext,
        }


# ---------------------------------------------------------------------------
# Correlation engine
# ---------------------------------------------------------------------------


class IdentityCorrelator:
    """Builds identity graphs from breach query results.

    Accepts either an ``AggregatedResult`` object or a raw dict of the form
    returned by the aggregator's ``to_dict()`` / the CLI's internal pipeline.
    """

    # -- public API ---------------------------------------------------------

    def correlate(self, data: AggregatedResult | dict[str, Any]) -> dict[str, Any]:
        """Build a correlation graph and return a serializable dict.

        Returns a dict with keys ``identities``, ``timeline``, and ``summary``.
        """
        records = self._extract_records(data)
        nodes = self._build_nodes(records)
        timeline = self._build_timeline(records)
        summary = self._build_summary(nodes, records)

        return {
            "identities": [n.to_dict() for n in nodes],
            "timeline": timeline,
            "summary": summary,
        }

    def correlate_to_nodes(self, data: AggregatedResult | dict[str, Any]) -> list[IdentityNode]:
        """Build and return raw ``IdentityNode`` objects."""
        records = self._extract_records(data)
        return self._build_nodes(records)

    # -- record extraction --------------------------------------------------

    @staticmethod
    def _extract_records(data: AggregatedResult | dict[str, Any]) -> list[BreachRecord]:
        """Normalize input into a flat list of BreachRecords."""
        if isinstance(data, AggregatedResult):
            return data.all_records

        # Support raw dict format: {"results": [{"source": ..., "entries": [...]}]}
        records: list[BreachRecord] = []
        for source_block in data.get("results", []):
            source_name = source_block.get("source", "unknown")
            for entry in source_block.get("entries", []):
                records.append(
                    BreachRecord(
                        source=source_name,
                        email=entry.get("email") or "",
                        username=entry.get("username") or "",
                        password=entry.get("password") or "",
                        hashed_password=entry.get("hashed_password") or entry.get("hash") or "",
                        hash_type=entry.get("hash_type") or "",
                        ip_address=entry.get("ip_address") or "",
                        name=entry.get("name") or "",
                        phone=entry.get("phone") or "",
                        domain=entry.get("domain") or "",
                        breach_name=entry.get("breach") or entry.get("breach_name") or "",
                        breach_date=entry.get("breach_date") or entry.get("date_compromised"),
                        database_name=entry.get("database_name") or "",
                        is_stealer_log=(
                            source_name == "hudsonrock"
                            or bool(entry.get("stealer"))
                            or bool(entry.get("malware_path"))
                        ),
                        raw=entry,
                    )
                )
        return records

    # -- node building ------------------------------------------------------

    @staticmethod
    def _build_nodes(records: list[BreachRecord]) -> list[IdentityNode]:
        """Group records into identity nodes keyed by email."""
        email_map: dict[str, IdentityNode] = {}
        unknown_map: dict[str, IdentityNode] = {}

        for rec in records:
            email_key = (rec.email or "").lower().strip()

            if email_key:
                if email_key not in email_map:
                    email_map[email_key] = IdentityNode(email=email_key)
                node = email_map[email_key]
            else:
                # Group by username when no email
                uname_key = (rec.username or "unknown").lower().strip()
                if uname_key not in unknown_map:
                    unknown_map[uname_key] = IdentityNode(email=rec.email or "unknown")
                node = unknown_map[uname_key]

            node.add_username(rec.username)
            node.add_credential(
                password=rec.password or None,
                hashed_password=rec.hashed_password or None,
                source=rec.source,
            )
            node.add_breach(
                name=rec.breach_name or rec.database_name,
                date=rec.breach_date or "",
                source=rec.source,
            )
            if rec.name:
                node.names.add(rec.name)
            if rec.phone:
                node.phones.add(rec.phone)
            if rec.ip_address:
                node.ip_addresses.add(rec.ip_address)
            if rec.domain:
                node.domains.add(rec.domain)
            elif email_key and "@" in email_key:
                node.domains.add(email_key.split("@", 1)[1])
            node.sources.add(rec.source)
            node.records.append(rec)

            # Stealer log enrichment
            if rec.is_stealer_log:
                raw = rec.raw or {}
                node.add_stealer_log({
                    "source": rec.source,
                    "stealer": raw.get("stealer") or raw.get("malware_family") or "unknown",
                    "computer_name": raw.get("computer_name") or "",
                    "operating_system": raw.get("operating_system") or "",
                    "date_compromised": rec.breach_date or "",
                    "malware_path": raw.get("malware_path") or "",
                })

        return list(email_map.values()) + list(unknown_map.values())

    # -- timeline -----------------------------------------------------------

    @staticmethod
    def _build_timeline(records: list[BreachRecord]) -> list[dict[str, Any]]:
        """Build a chronologically sorted timeline of exposure events."""
        events: list[dict[str, Any]] = []
        for rec in records:
            event_type = "stealer_log" if rec.is_stealer_log else "breach"
            events.append({
                "date": rec.breach_date or "unknown",
                "event": rec.breach_name or rec.database_name or "Unknown",
                "type": event_type,
                "source": rec.source,
                "email": rec.email,
                "username": rec.username,
                "has_password": rec.has_password,
                "has_hash": rec.has_hash,
            })

        events.sort(key=lambda e: e.get("date") or "9999-12-31")
        return events

    # -- summary ------------------------------------------------------------

    @staticmethod
    def _build_summary(
        nodes: list[IdentityNode], records: list[BreachRecord]
    ) -> dict[str, Any]:
        """Compute high-level summary statistics."""
        from darkpulse.core.scorer import FreshnessScorer

        scorer = FreshnessScorer()

        total_passwords = sum(len(n.passwords) for n in nodes)
        total_hashes = sum(len(n.hashes) for n in nodes)
        all_breaches: set[str] = set()
        all_sources: set[str] = set()
        for node in nodes:
            all_breaches |= node._breach_names
            all_sources |= node.sources

        # Aggregate risk score: max of individual record scores
        scores = [scorer.score_record(r).total_score for r in records] if records else [0]
        max_score = max(scores)
        avg_score = sum(scores) / len(scores) if scores else 0

        return {
            "total_identities": len(nodes),
            "total_records": len(records),
            "total_credentials": total_passwords + total_hashes,
            "total_plaintext_passwords": total_passwords,
            "total_hashes": total_hashes,
            "unique_breaches": len(all_breaches),
            "sources_queried": sorted(all_sources),
            "risk_score": round(max_score / 100.0, 2),  # normalized 0-1
            "avg_risk_score": round(avg_score / 100.0, 2),
        }
