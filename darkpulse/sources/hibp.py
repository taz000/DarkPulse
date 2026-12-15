"""Have I Been Pwned API v3 source — breach and paste index lookups."""

from __future__ import annotations

import logging
from typing import Any

from .base import BaseSource, BreachRecord, QueryType, SourceError

logger = logging.getLogger(__name__)

_USER_AGENT = "DarkPulse-BreachIntel/1.0"


class HIBPSource(BaseSource):
    """Client for the Have I Been Pwned v3 API.

    HIBP provides breach metadata and paste exposure data.  It does *not*
    return plaintext credentials — only the breach/paste names associated
    with an email address.
    """

    @property
    def name(self) -> str:
        return "HIBP"

    @property
    def base_url(self) -> str:
        return "https://haveibeenpwned.com/api/v3"

    @property
    def rate_limit(self) -> float:
        # HIBP rate limit: ~10 requests per minute for paid keys
        return 0.17  # ~1 request every 6 seconds

    @property
    def supported_queries(self) -> list[QueryType]:
        return [QueryType.EMAIL, QueryType.DOMAIN]

    @property
    def default_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "hibp-api-key": self.api_key,
            "User-Agent": _USER_AGENT,
        }

    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        if query_type == QueryType.EMAIL:
            return await self._query_email(value)
        elif query_type == QueryType.DOMAIN:
            return await self._query_domain(value)
        raise SourceError(self.name, f"Unsupported query type: {query_type.value}")

    async def _query_email(self, email: str) -> list[BreachRecord]:
        records: list[BreachRecord] = []

        # Breached accounts
        breach_data = await self._make_request(
            "GET",
            f"/breachedaccount/{email}",
            params={"truncateResponse": "false"},
        )
        if isinstance(breach_data, list):
            for breach in breach_data:
                records.append(self._map_breach(breach, email))

        # Paste accounts
        paste_data = await self._make_request(
            "GET",
            f"/pasteaccount/{email}",
        )
        if isinstance(paste_data, list):
            for paste in paste_data:
                records.append(self._map_paste(paste, email))

        logger.info("HIBP returned %d records for email=%s", len(records), email)
        return records

    async def _query_domain(self, domain: str) -> list[BreachRecord]:
        """Query breaches that include a specific domain.

        HIBP does not have a direct domain-search endpoint, so we query
        the full breach catalogue and filter by domain.
        """
        data = await self._make_request("GET", "/breaches", params={"domain": domain})
        if not isinstance(data, list):
            return []

        records = [self._map_breach(b, f"*@{domain}") for b in data]
        logger.info("HIBP returned %d domain-level breaches for %s", len(records), domain)
        return records

    def _map_breach(self, breach: dict[str, Any], email: str) -> BreachRecord:
        data_classes = breach.get("DataClasses") or []
        has_passwords = any(
            dc.lower() in ("passwords", "password", "credentials") for dc in data_classes
        )
        return BreachRecord(
            source=self.name,
            email=email,
            username="",
            password="[breach confirms passwords exposed]" if has_passwords else "",
            hashed_password="",
            hash_type="",
            ip_address="",
            name="",
            phone="",
            domain=email.split("@", 1)[1].lower() if "@" in email else "",
            breach_name=str(breach.get("Name") or breach.get("Title") or ""),
            breach_date=str(breach.get("BreachDate") or ""),
            database_name=str(breach.get("Name") or ""),
            date_found=str(breach.get("AddedDate") or self._now_iso()),
            raw=breach,
        )

    def _map_paste(self, paste: dict[str, Any], email: str) -> BreachRecord:
        return BreachRecord(
            source=f"{self.name}/Paste",
            email=email,
            username="",
            password="",
            hashed_password="",
            hash_type="",
            ip_address="",
            name="",
            phone="",
            domain=email.split("@", 1)[1].lower() if "@" in email else "",
            breach_name=str(paste.get("Title") or paste.get("Source") or "Paste"),
            breach_date=str(paste.get("Date") or ""),
            database_name=str(paste.get("Source") or ""),
            date_found=self._now_iso(),
            raw=paste,
        )

    async def check_api_status(self) -> dict[str, Any]:
        try:
            # Hit the public breach list endpoint (no key required, but we
            # include it to verify the key is accepted)
            data = await self._make_request("GET", "/breaches")
            breach_count = len(data) if isinstance(data, list) else 0
            return {
                "source": self.name,
                "status": "ok",
                "indexed_breaches": breach_count,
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
