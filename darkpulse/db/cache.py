"""SQLite result cache and audit log for DarkPulse."""

from __future__ import annotations

import getpass
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite

_DEFAULT_DB_PATH = Path.home() / ".darkpulse" / "cache.db"
_DEFAULT_CACHE_TTL = 86400  # 24 hours in seconds


class CacheDB:
    """Async SQLite cache and audit log.

    Usage::

        async with CacheDB() as db:
            await db.cache_results("email", "user@example.com", "dehashed", results)
            cached = await db.get_cached("email", "user@example.com", "dehashed")
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        cache_ttl: int = _DEFAULT_CACHE_TTL,
    ) -> None:
        self.db_path = Path(db_path) if db_path else _DEFAULT_DB_PATH
        self.cache_ttl = cache_ttl
        self._conn: aiosqlite.Connection | None = None

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "CacheDB":
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def connect(self) -> None:
        """Open (and initialize) the database."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._init_tables()

    async def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not connected. Use 'async with CacheDB()' or call connect().")
        return self._conn

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------

    async def _init_tables(self) -> None:
        await self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS query_cache (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                query_type  TEXT    NOT NULL,
                query_value TEXT    NOT NULL,
                source      TEXT    NOT NULL,
                results_json TEXT   NOT NULL,
                result_count INTEGER NOT NULL DEFAULT 0,
                timestamp   REAL   NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_cache_lookup
                ON query_cache (query_type, query_value, source);

            CREATE TABLE IF NOT EXISTS audit_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                query_type      TEXT    NOT NULL,
                target          TEXT    NOT NULL,
                sources_queried TEXT    NOT NULL,
                result_count    INTEGER NOT NULL DEFAULT 0,
                username        TEXT    NOT NULL,
                metadata        TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_audit_time
                ON audit_log (timestamp);
            """
        )
        await self.conn.commit()

    # ------------------------------------------------------------------
    # Cache operations
    # ------------------------------------------------------------------

    async def cache_results(
        self,
        query_type: str,
        query_value: str,
        source: str,
        results: list[dict[str, Any]],
    ) -> None:
        """Store query results in the cache, replacing any existing entry."""
        now = time.time()
        results_json = json.dumps(results, default=str, ensure_ascii=False)

        # Remove old cache entry for this exact query+source
        await self.conn.execute(
            "DELETE FROM query_cache WHERE query_type = ? AND query_value = ? AND source = ?",
            (query_type, query_value, source),
        )
        await self.conn.execute(
            """
            INSERT INTO query_cache (query_type, query_value, source, results_json, result_count, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (query_type, query_value, source, results_json, len(results), now),
        )
        await self.conn.commit()

    async def get_cached(
        self,
        query_type: str,
        query_value: str,
        source: str,
    ) -> list[dict[str, Any]] | None:
        """Return cached results if fresh, else ``None``."""
        cutoff = time.time() - self.cache_ttl

        async with self.conn.execute(
            """
            SELECT results_json FROM query_cache
            WHERE query_type = ? AND query_value = ? AND source = ? AND timestamp > ?
            ORDER BY timestamp DESC LIMIT 1
            """,
            (query_type, query_value, source, cutoff),
        ) as cursor:
            row = await cursor.fetchone()
            if row:
                return json.loads(row[0])
        return None

    async def clear_cache(self, older_than_seconds: int | None = None) -> int:
        """Remove cached entries.

        Parameters
        ----------
        older_than_seconds:
            If given, only remove entries older than this many seconds.
            If ``None``, remove everything.

        Returns
        -------
        Number of rows deleted.
        """
        if older_than_seconds is not None:
            cutoff = time.time() - older_than_seconds
            cursor = await self.conn.execute(
                "DELETE FROM query_cache WHERE timestamp < ?", (cutoff,)
            )
        else:
            cursor = await self.conn.execute("DELETE FROM query_cache")
        await self.conn.commit()
        return cursor.rowcount

    # ------------------------------------------------------------------
    # Audit log
    # ------------------------------------------------------------------

    async def log_query(
        self,
        query_type: str,
        target: str,
        sources_queried: list[str],
        result_count: int,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Record a query in the audit log."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            user = getpass.getuser()
        except Exception:
            user = "unknown"

        await self.conn.execute(
            """
            INSERT INTO audit_log (timestamp, query_type, target, sources_queried, result_count, username, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                query_type,
                target,
                json.dumps(sources_queried),
                result_count,
                user,
                json.dumps(metadata, default=str) if metadata else None,
            ),
        )
        await self.conn.commit()

    async def get_audit_log(
        self,
        limit: int = 50,
        query_type: str | None = None,
        target: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve recent audit log entries.

        Parameters
        ----------
        limit:
            Maximum number of entries to return.
        query_type:
            Filter by query type.
        target:
            Filter by target.

        Returns
        -------
        List of audit log entry dicts, most recent first.
        """
        conditions: list[str] = []
        params: list[Any] = []

        if query_type:
            conditions.append("query_type = ?")
            params.append(query_type)
        if target:
            conditions.append("target = ?")
            params.append(target)

        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        params.append(limit)

        rows: list[dict[str, Any]] = []
        async with self.conn.execute(
            f"SELECT * FROM audit_log {where} ORDER BY timestamp DESC LIMIT ?",
            params,
        ) as cursor:
            columns = [desc[0] for desc in cursor.description]
            async for row in cursor:
                entry = dict(zip(columns, row))
                # Deserialize JSON fields
                if entry.get("sources_queried"):
                    try:
                        entry["sources_queried"] = json.loads(entry["sources_queried"])
                    except (json.JSONDecodeError, TypeError):
                        pass
                if entry.get("metadata"):
                    try:
                        entry["metadata"] = json.loads(entry["metadata"])
                    except (json.JSONDecodeError, TypeError):
                        pass
                rows.append(entry)

        return rows

    async def get_audit_stats(self) -> dict[str, Any]:
        """Return aggregate statistics from the audit log."""
        stats: dict[str, Any] = {}

        async with self.conn.execute("SELECT COUNT(*) FROM audit_log") as cursor:
            row = await cursor.fetchone()
            stats["total_queries"] = row[0] if row else 0

        async with self.conn.execute(
            "SELECT query_type, COUNT(*) FROM audit_log GROUP BY query_type"
        ) as cursor:
            stats["by_type"] = {row[0]: row[1] async for row in cursor}

        async with self.conn.execute(
            "SELECT target, COUNT(*) FROM audit_log GROUP BY target ORDER BY COUNT(*) DESC LIMIT 10"
        ) as cursor:
            stats["top_targets"] = {row[0]: row[1] async for row in cursor}

        async with self.conn.execute(
            "SELECT MIN(timestamp), MAX(timestamp) FROM audit_log"
        ) as cursor:
            row = await cursor.fetchone()
            if row:
                stats["first_query"] = row[0]
                stats["last_query"] = row[1]

        return stats
