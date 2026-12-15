"""Snusbase API source — email, username, hash, name, IP searches."""

from __future__ import annotations

import logging
from typing import Any

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

_TYPE_MAP: dict[QueryType, str] = {
    QueryType.EMAIL: "email",
    QueryType.USERNAME: "username",
    QueryType.HASH: "hash",
    QueryType.NAME: "name",
    QueryType.IP: "lastip",
    QueryType.PASSWORD: "password",
}


class SnusbaseSource(BaseSource):
    """Client for the Snusbase API."""

    @property
    def name(self) -> str:
        return "Snusbase"

    @property
    def base_url(self) -> str:
        return "https://api.snusbase.com"

    @property
    def rate_limit(self) -> float:
        return 2.0

    @property
    def supported_queries(self) -> list[QueryType]:
        return list(_TYPE_MAP.keys())

    @property
    def default_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Auth": self.api_key,
        }

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type not in _TYPE_MAP:
            raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

        snusbase_type = _TYPE_MAP[query_type]
        data = await self._make_request(
            "POST",
            "/data/search",
            json_body={
                "terms": [value],
                "types": [snusbase_type],
                "wildcard": False,
            },
        )

        if not data:
            return []

        records: list[BreachRecord] = []
        # Response shape: {"results": {"DatabaseName": [{...}, ...]}}
        results = data.get("results") or {}
        for db_name, entries in results.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                records.append(self._map_record(entry, db_name))

        logger.info("Snusbase returned %d records for %s=%s", len(records), snusbase_type, value)
        return records

    def _map_record(self, entry: dict[str, Any], db_name: str) -> BreachRecord:
        email = str(entry.get("email") or "")
        return BreachRecord(
            source=self.name,
            email=email,
            username=str(entry.get("username") or ""),
            password=str(entry.get("password") or ""),
            hashed_password=str(entry.get("hash") or ""),
            hash_type=str(entry.get("salt") or ""),  # Snusbase uses 'salt' field
            ip_address=str(entry.get("lastip") or ""),
            name=str(entry.get("name") or ""),
            phone="",
            domain=email.split("@", 1)[1].lower() if "@" in email else "",
            breach_name=db_name,
            breach_date="",
            database_name=db_name,
            date_found=self._now_iso(),
            raw=entry,
        )

    async def check_api_status(self) -> dict[str, Any]:
        try:
            data = await self._make_request("GET", "/data/stats")
            return {
                "source": self.name,
                "status": "ok",
                "stats": data,
                "requests_made": self._request_count,
                "errors": self._error_count,
            }
        except Exception as exc:
            return {
                "source": self.name,
                "status": "error",
                "error": str(exc),
                "requests_made": self._request_count,
                "errors": self._error_count,
            }
