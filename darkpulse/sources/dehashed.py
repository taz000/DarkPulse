"""Dehashed API source — email, domain, username, password, hash, IP, name, phone searches."""

from __future__ import annotations

import base64
import logging
from typing import Any, Optional

import httpx

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

# Mapping from QueryType to Dehashed search field names
_QUERY_FIELD_MAP: dict[QueryType, str] = {
    QueryType.EMAIL: "email",
    QueryType.DOMAIN: "domain",
    QueryType.USERNAME: "username",
    QueryType.PASSWORD: "password",
    QueryType.HASH: "hashed_password",
    QueryType.IP: "ip_address",
    QueryType.NAME: "name",
    QueryType.PHONE: "phone",
}


class DehashedSource(BaseSource):
    """Client for the Dehashed REST API.

    Authentication uses HTTP Basic with ``email:api_key``.  The *api_key*
    constructor argument should be formatted as ``email:key``.
    """

    def __init__(self, api_key: str, **kwargs: Any) -> None:
        # api_key expected as "email:key"
        super().__init__(api_key, **kwargs)
        if ":" not in self.api_key:
            raise SourceError(self.name, "API key must be in 'email:api_key' format")
        self._email, self._key = self.api_key.split(":", 1)

    # -- properties -----------------------------------------------------------

    @property
    def name(self) -> str:
        return "Dehashed"

    @property
    def base_url(self) -> str:
        return "https://api.dehashed.com"

    @property
    def rate_limit(self) -> float:
        return 5.0  # Dehashed allows ~5 req/s on paid plans

    @property
    def supported_queries(self) -> list[QueryType]:
        return list(_QUERY_FIELD_MAP.keys())

    @property
    def default_headers(self) -> dict[str, str]:
        token = base64.b64encode(f"{self._email}:{self._key}".encode()).decode()
        return {
            "Accept": "application/json",
            "Authorization": f"Basic {token}",
        }

    # -- query ----------------------------------------------------------------

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type not in _QUERY_FIELD_MAP:
            raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

        field = _QUERY_FIELD_MAP[query_type]
        records: list[BreachRecord] = []
        page = 1
        max_pages = 10  # safety cap

        while page <= max_pages:
            data = await self._make_request(
                "GET",
                "/search",
                params={"query": f'{field}:"{value}"', "page": page, "size": 100},
            )

            entries = data.get("entries") or []
            if not entries:
                break

            for entry in entries:
                records.append(self._map_record(entry))

            total = data.get("total", 0)
            if page * 100 >= total:
                break
            page += 1

        logger.info("Dehashed returned %d records for %s=%s", len(records), field, value)
        return records

    # -- mapping --------------------------------------------------------------

    def _map_record(self, entry: dict[str, Any]) -> BreachRecord:
        return BreachRecord(
            source=self.name,
            email=str(entry.get("email") or ""),
            username=str(entry.get("username") or ""),
            password=str(entry.get("password") or ""),
            hashed_password=str(entry.get("hashed_password") or ""),
            hash_type="",
            ip_address=str(entry.get("ip_address") or ""),
            name=str(entry.get("name") or ""),
            phone=str(entry.get("phone") or ""),
            domain=self._extract_domain(str(entry.get("email") or "")),
            breach_name=str(entry.get("database_name") or ""),
            breach_date="",
            database_name=str(entry.get("database_name") or ""),
            date_found=self._now_iso(),
            raw=entry,
        )

    @staticmethod
    def _extract_domain(email: str) -> str:
        if "@" in email:
            return email.split("@", 1)[1].lower()
        return ""

    # -- status ---------------------------------------------------------------

    async def check_api_status(self) -> dict[str, Any]:
        """Return remaining balance alongside standard status info."""
        try:
            data = await self._make_request("GET", "/search", params={"query": 'email:"test@test.com"', "size": 1})
            balance = data.get("balance", "unknown")
            return {
                "source": self.name,
                "status": "ok",
                "balance": balance,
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
