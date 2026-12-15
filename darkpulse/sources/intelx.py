"""Intelligence X (IntelX) API source — domain, email, URL, IP, CIDR searches."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

# IntelX selector types used in the phonebook/search API
_SELECTOR_TYPE: dict[QueryType, int] = {
    QueryType.EMAIL: 1,     # email
    QueryType.DOMAIN: 2,    # domain
    QueryType.IP: 3,        # IP / CIDR
    QueryType.USERNAME: 5,  # username
}


class IntelXSource(BaseSource):
    """Client for the Intelligence X (2.intelx.io) API.

    IntelX uses a two-phase workflow:
      1. Submit a search (POST) → receive a search ID.
      2. Poll for results (GET) until the search completes.
    """

    @property
    def name(self) -> str:
        return "IntelX"

    @property
    def base_url(self) -> str:
        return "https://2.intelx.io"

    @property
    def rate_limit(self) -> float:
        return 1.0

    @property
    def supported_queries(self) -> list[QueryType]:
        return list(_SELECTOR_TYPE.keys())

    @property
    def default_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "x-key": self.api_key,
        }

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type not in _SELECTOR_TYPE:
            raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

        # --- phonebook search (most useful for credential intel) ---
        phonebook_records = await self._phonebook_search(query_type, value)

        # --- file/leak search ---
        search_records = await self._intelligent_search(query_type, value)

        all_records = phonebook_records + search_records
        logger.info("IntelX returned %d records for %s=%s", len(all_records), query_type.value, value)
        return all_records

    async def _phonebook_search(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        """Execute an IntelX phonebook search (email, domain, URL results)."""
        body = {
            "term": value,
            "maxresults": 100,
            "media": 0,
            "target": 2,  # phonebook target: emails
            "timeout": 10,
        }
        data = await self._make_request("POST", "/phonebook/search", json_body=body)
        search_id = data.get("id")
        if not search_id:
            return []

        return await self._poll_phonebook(search_id, value, query_type)

    async def _poll_phonebook(
        self, search_id: str, query_value: str, query_type: QueryType
    ) -> list[BreachRecord]:
        records: list[BreachRecord] = []
        max_polls = 10

        for _ in range(max_polls):
            data = await self._make_request(
                "GET",
                "/phonebook/search/result",
                params={"id": search_id, "limit": 100, "offset": 0},
            )
            selectors = data.get("selectors") or []
            for sel in selectors:
                records.append(self._map_phonebook(sel, query_value))

            status = data.get("status", -1)
            # status 0 = done, 3 = no results, anything else = still searching
            if status in (0, 1, 3):
                break
            await asyncio.sleep(1)

        return records

    async def _intelligent_search(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        """Execute an IntelX intelligent search (leaked files, pastes)."""
        body = {
            "term": value,
            "maxresults": 50,
            "media": 0,
            "sort": 2,  # sort by date descending
            "timeout": 10,
        }
        data = await self._make_request("POST", "/intelligent/search", json_body=body)
        search_id = data.get("id")
        if not search_id:
            return []

        return await self._poll_search(search_id, value, query_type)

    async def _poll_search(
        self, search_id: str, query_value: str, query_type: QueryType
    ) -> list[BreachRecord]:
        records: list[BreachRecord] = []
        max_polls = 10

        for _ in range(max_polls):
            data = await self._make_request(
                "GET",
                "/intelligent/search/result",
                params={"id": search_id, "limit": 50, "offset": 0},
            )
            items = data.get("records") or []
            for item in items:
                records.append(self._map_search_result(item, query_value))

            status = data.get("status", -1)
            if status in (0, 1, 3):
                break
            await asyncio.sleep(1)

        return records

    # -- mapping helpers ------------------------------------------------------

    def _map_phonebook(self, sel: dict[str, Any], query_value: str) -> BreachRecord:
        selector_value = str(sel.get("selectorvalue") or sel.get("value") or "")
        email = ""
        username = ""
        domain = ""

        if "@" in selector_value:
            email = selector_value
            domain = selector_value.split("@", 1)[1].lower()
        else:
            username = selector_value

        return BreachRecord(
            source=self.name,
            email=email,
            username=username,
            password="",
            hashed_password="",
            hash_type="",
            ip_address="",
            name="",
            phone="",
            domain=domain,
            breach_name=f"IntelX Phonebook — {query_value}",
            breach_date="",
            database_name="IntelX",
            date_found=self._now_iso(),
            raw=sel,
        )

    def _map_search_result(self, item: dict[str, Any], query_value: str) -> BreachRecord:
        name = str(item.get("name") or item.get("systemid") or "")
        bucket = str(item.get("bucket") or "")
        date = str(item.get("date") or "")

        return BreachRecord(
            source=f"{self.name}/Search",
            email="",
            username="",
            password="",
            hashed_password="",
            hash_type="",
            ip_address="",
            name="",
            phone="",
            domain="",
            breach_name=name,
            breach_date=date,
            database_name=bucket or "IntelX",
            date_found=self._now_iso(),
            raw=item,
        )

    # -- status ---------------------------------------------------------------

    async def check_api_status(self) -> dict[str, Any]:
        try:
            data = await self._make_request("GET", "/authenticate/info")
            return {
                "source": self.name,
                "status": "ok",
                "api_type": data.get("type", "unknown"),
                "paths_remaining": data.get("paths", {}).get("remaining", "unknown"),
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
