"""Multi-source async query orchestrator.

Dispatches queries to all configured breach data sources concurrently and
returns unified results.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from darkpulse.config import AuditLogger, DarkPulseConfig, KeyManager
from darkpulse.sources.base import BaseSource, BreachRecord, QueryType

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class SourceResult:
    """Aggregated results from a single source."""

    source_name: str
    records: list[BreachRecord] = field(default_factory=list)
    error: Optional[str] = None
    query_time_ms: float = 0.0


@dataclass
class AggregatedResult:
    """Combined results across all sources for a single query."""

    query_type: QueryType
    query_value: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source_results: list[SourceResult] = field(default_factory=list)

    @property
    def all_records(self) -> list[BreachRecord]:
        records: list[BreachRecord] = []
        for sr in self.source_results:
            records.extend(sr.records)
        return records

    @property
    def total_records(self) -> int:
        return sum(len(sr.records) for sr in self.source_results)

    @property
    def successful_sources(self) -> list[str]:
        return [sr.source_name for sr in self.source_results if sr.error is None]

    @property
    def failed_sources(self) -> dict[str, str]:
        return {sr.source_name: sr.error for sr in self.source_results if sr.error is not None}

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a dict for output formatting."""
        return {
            "query_type": self.query_type.value,
            "query_value": self.query_value,
            "timestamp": self.timestamp,
            "total_records": self.total_records,
            "successful_sources": self.successful_sources,
            "failed_sources": self.failed_sources,
            "records": [r.to_dict() for r in self.all_records],
        }


# ---------------------------------------------------------------------------
# Aggregator
# ---------------------------------------------------------------------------


class SourceAggregator:
    """Orchestrates concurrent queries across all configured breach sources."""

    def __init__(
        self,
        config: Optional[DarkPulseConfig] = None,
        key_manager: Optional[KeyManager] = None,
        audit: Optional[AuditLogger] = None,
        source_filter: Optional[list[str]] = None,
    ) -> None:
        self.config = config or DarkPulseConfig()
        self.key_manager = key_manager or KeyManager()
        self.audit = audit or AuditLogger()
        self._source_filter = source_filter
        self._sources: dict[str, BaseSource] = {}
        self._init_sources()

    def _init_sources(self) -> None:
        """Lazily import and instantiate source clients for configured keys."""
        from darkpulse.sources import SOURCE_REGISTRY

        for name, cls in SOURCE_REGISTRY.items():
            if self._source_filter and name not in self._source_filter:
                continue
            api_key = self.key_manager.get_key(name)
            if api_key:
                rate_cfg = self.config.get(f"rate_limits.{name}", {})
                rpm = rate_cfg.get("requests_per_minute", 10) if isinstance(rate_cfg, dict) else 10
                self._sources[name] = cls(api_key=api_key, rate_limit_rpm=rpm)
                logger.debug("Source '%s' initialized.", name)
            else:
                logger.debug("Source '%s' skipped (no API key).", name)

    @property
    def configured_sources(self) -> list[str]:
        return list(self._sources.keys())

    # -- context manager ----------------------------------------------------

    async def __aenter__(self) -> "SourceAggregator":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # -- internal helpers ---------------------------------------------------

    async def _query_source(
        self,
        source_name: str,
        query_type: QueryType,
        query_value: str,
    ) -> SourceResult:
        """Query a single source, capturing timing and errors."""
        source = self._sources[source_name]
        start = time.monotonic()
        try:
            records = await source.query(query_type, query_value)
            elapsed = (time.monotonic() - start) * 1000
            return SourceResult(
                source_name=source_name,
                records=records,
                query_time_ms=round(elapsed, 2),
            )
        except Exception as exc:
            elapsed = (time.monotonic() - start) * 1000
            logger.warning("Source '%s' failed: %s", source_name, exc)
            return SourceResult(
                source_name=source_name,
                error=str(exc),
                query_time_ms=round(elapsed, 2),
            )

    async def _query_all_sources(
        self,
        query_type: QueryType,
        query_value: str,
        sources: Optional[Sequence[str]] = None,
    ) -> AggregatedResult:
        """Fan out a query to selected (or all) sources concurrently."""
        target_sources = list(sources) if sources else self.configured_sources
        tasks = [
            self._query_source(name, query_type, query_value)
            for name in target_sources
            if name in self._sources
        ]

        source_results = await asyncio.gather(*tasks)

        result = AggregatedResult(
            query_type=query_type,
            query_value=query_value,
            source_results=list(source_results),
        )

        # Audit
        self.audit.log(
            action=f"query_{query_type.value}",
            target=query_value,
            sources=result.successful_sources,
            result_count=result.total_records,
            metadata={"failed": result.failed_sources},
        )

        return result

    # -- public API ---------------------------------------------------------

    async def query_email(self, email: str, sources: Optional[Sequence[str]] = None) -> AggregatedResult:
        return await self._query_all_sources(QueryType.EMAIL, email, sources)

    async def query_domain(self, domain: str, sources: Optional[Sequence[str]] = None) -> AggregatedResult:
        return await self._query_all_sources(QueryType.DOMAIN, domain, sources)

    async def query_username(self, username: str, sources: Optional[Sequence[str]] = None) -> AggregatedResult:
        return await self._query_all_sources(QueryType.USERNAME, username, sources)

    async def query_ip(self, ip: str, sources: Optional[Sequence[str]] = None) -> AggregatedResult:
        return await self._query_all_sources(QueryType.IP, ip, sources)

    async def query_hash(self, hash_value: str, sources: Optional[Sequence[str]] = None) -> AggregatedResult:
        return await self._query_all_sources(QueryType.HASH, hash_value, sources)

    async def query_all(
        self,
        query_type: QueryType,
        query_value: str,
        sources: Optional[Sequence[str]] = None,
    ) -> AggregatedResult:
        return await self._query_all_sources(query_type, query_value, sources)

    async def query_bulk(
        self,
        targets: list[tuple[QueryType, str]],
        sources: Optional[Sequence[str]] = None,
        max_concurrent: int = 5,
    ) -> list[AggregatedResult]:
        semaphore = asyncio.Semaphore(max_concurrent)
        results: list[AggregatedResult] = []

        async def _bounded(qt: QueryType, qv: str) -> AggregatedResult:
            async with semaphore:
                return await self._query_all_sources(qt, qv, sources)

        tasks = [_bounded(qt, qv) for qt, qv in targets]
        results = list(await asyncio.gather(*tasks))
        return results

    async def get_stats(self) -> dict[str, Any]:
        """Gather API status from all configured sources."""
        stats: dict[str, Any] = {}
        for name, source in self._sources.items():
            try:
                status = await source.check_api_status()
                stats[name] = status
            except Exception as exc:
                stats[name] = {"status": "error", "error": str(exc)}

        # Also list unconfigured sources
        from darkpulse.sources import SOURCE_REGISTRY

        for name in SOURCE_REGISTRY:
            if name not in stats:
                stats[name] = {"status": "no_key", "source": name}
        return stats

    async def close(self) -> None:
        """Close all source HTTP clients."""
        for source in self._sources.values():
            if hasattr(source, "close"):
                await source.close()
