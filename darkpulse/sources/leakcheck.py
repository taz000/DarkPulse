"""LeakCheck API source — email, domain, username, hash lookups."""

from __future__ import annotations

import logging
from typing import Any

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

_TYPE_MAP: dict[QueryType, str] = {
    QueryType.EMAIL: "email",
    QueryType.DOMAIN: "domain",
    QueryType.USERNAME: "login",
    QueryType.HASH: "hash",
}


class LeakCheckSource(BaseSource):
    """Client for the LeakCheck v2 API."""

    @property
    def name(self) -> str:
        return "LeakCheck"

    @property
    def base_url(self) -> str:
        return "https://leakcheck.io/api/v2"

    @property
    def rate_limit(self) -> float:
        return 1.0  # conservative default

    @property
    def supported_queries(self) -> list[QueryType]:
        return list(_TYPE_MAP.keys())

    @property
    def default_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "X-API-Key": self.api_key,
        }

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type not in _TYPE_MAP:
            raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

        lc_type = _TYPE_MAP[query_type]
        data = await self._make_request(
            "GET",
            f"/query/{value}",
            params={"type": lc_type},
        )

        if not data or not data.get("found"):
            return []

        results = data.get("result") or []
        records = [self._map_record(r) for r in results]
        logger.info("LeakCheck returned %d records for %s=%s", len(records), lc_type, value)
        return records

    def _map_record(self, entry: dict[str, Any]) -> BreachRecord:
        sources_list = entry.get("sources") or entry.get("source") or []
        if isinstance(sources_list, list):
            db_name = ", ".join(str(s.get("name", s) if isinstance(s, dict) else s) for s in sources_list)
        else:
            db_name = str(sources_list)

        email = str(entry.get("email") or "")
        return BreachRecord(
            source=self.name,
            email=email,
            username=str(entry.get("login") or entry.get("username") or ""),
            password=str(entry.get("password") or ""),
            hashed_password=str(entry.get("hash") or ""),
            hash_type=str(entry.get("hash_type") or ""),
            ip_address="",
            name=str(entry.get("name") or ""),
            phone=str(entry.get("phone") or ""),
            domain=email.split("@", 1)[1].lower() if "@" in email else "",
            breach_name=db_name,
            breach_date=str(entry.get("last_breach") or ""),
            database_name=db_name,
            date_found=self._now_iso(),
            raw=entry,
        )

    async def check_api_status(self) -> dict[str, Any]:
        try:
            data = await self._make_request(
                "GET",
                "/query/test@example.com",
                params={"type": "email"},
            )
            quota = data.get("quota", "unknown")
            return {
                "source": self.name,
                "status": "ok",
                "quota_remaining": quota,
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
