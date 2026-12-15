"""Hudson Rock Cavalier API source — infostealer / stealer-log exposure data."""

from __future__ import annotations

import logging
from typing import Any

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

_ENDPOINT_MAP: dict[QueryType, str] = {
    QueryType.DOMAIN: "/osint/v2/stealers-by-domain",
    QueryType.EMAIL: "/osint/v2/stealers-by-email",
    QueryType.USERNAME: "/osint/v2/stealers-by-login",
    QueryType.IP: "/osint/v2/stealers-by-ip",
}


class HudsonRockSource(BaseSource):
    """Client for the Hudson Rock Cavalier API (stealer-log intelligence)."""

    @property
    def name(self) -> str:
        return "HudsonRock"

    @property
    def base_url(self) -> str:
        return "https://cavalier.hudsonrock.com/api/json/v2"

    @property
    def rate_limit(self) -> float:
        return 2.0

    @property
    def supported_queries(self) -> list[QueryType]:
        return list(_ENDPOINT_MAP.keys())

    @property
    def default_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "api-key": self.api_key,
        }

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type not in _ENDPOINT_MAP:
            raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

        endpoint = _ENDPOINT_MAP[query_type]
        param_name = {
            QueryType.DOMAIN: "domain",
            QueryType.EMAIL: "email",
            QueryType.USERNAME: "login",
            QueryType.IP: "ip",
        }[query_type]

        data = await self._make_request("GET", endpoint, params={param_name: value})

        if not data:
            return []

        records: list[BreachRecord] = []

        # Hudson Rock returns different shapes depending on endpoint
        stealers = data.get("stealers") or []
        if isinstance(stealers, list):
            for stealer in stealers:
                records.append(self._map_stealer(stealer, value, query_type))

        # Some endpoints return employee/third-party breakdowns
        for category in ("employees", "third_party", "users"):
            items = data.get(category) or []
            if isinstance(items, list):
                for item in items:
                    records.append(self._map_stealer(item, value, query_type))

        logger.info("HudsonRock returned %d records for %s=%s", len(records), query_type.value, value)
        return records

    def _map_stealer(self, entry: dict[str, Any], query_value: str, query_type: QueryType) -> BreachRecord:
        email = str(entry.get("email") or entry.get("login") or "")
        url = str(entry.get("url") or "")
        username = str(entry.get("username") or entry.get("login") or "")
        password = str(entry.get("password") or "")

        domain = ""
        if "@" in email:
            domain = email.split("@", 1)[1].lower()
        elif query_type == QueryType.DOMAIN:
            domain = query_value

        return BreachRecord(
            source=self.name,
            email=email,
            username=username,
            password=password,
            hashed_password="",
            hash_type="",
            ip_address=str(entry.get("ip") or ""),
            name="",
            phone="",
            domain=domain,
            breach_name=f"Stealer Log — {str(entry.get('malware_family') or entry.get('stealer_family') or 'unknown')}",
            breach_date=str(entry.get("date_compromised") or entry.get("date") or ""),
            database_name=url,
            date_found=self._now_iso(),
            raw=entry,
        )

    async def check_api_status(self) -> dict[str, Any]:
        try:
            data = await self._make_request(
                "GET",
                "/osint/v2/stealers-by-domain",
                params={"domain": "example.com"},
            )
            return {
                "source": self.name,
                "status": "ok",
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
