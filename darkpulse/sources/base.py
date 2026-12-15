"""Base source class and shared data structures for DarkPulse breach sources."""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)


class QueryType(str, Enum):
    """Supported query types across breach data sources."""

    EMAIL = "email"
    DOMAIN = "domain"
    USERNAME = "username"
    PASSWORD = "password"
    HASH = "hash"
    IP = "ip"
    NAME = "name"
    PHONE = "phone"
    URL = "url"
    CIDR = "cidr"


@dataclass
class BreachRecord:
    """Normalized breach/credential record returned by all sources."""

    source: str = ""
    email: str = ""
    username: str = ""
    password: str = ""
    hashed_password: str = ""
    hash_type: str = ""
    ip_address: str = ""
    name: str = ""
    phone: str = ""
    domain: str = ""
    breach_name: str = ""
    breach_date: Optional[str] = None
    database_name: str = ""
    date_found: str = ""
    is_stealer_log: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def has_password(self) -> bool:
        return bool(self.password)

    @property
    def has_hash(self) -> bool:
        return bool(self.hashed_password)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw", None)
        return {k: v for k, v in d.items() if v}


class RateLimiter:
    """Token-bucket rate limiter for API calls."""

    def __init__(self, calls_per_second: float = 1.0) -> None:
        self._rate = calls_per_second
        self._min_interval = 1.0 / calls_per_second if calls_per_second > 0 else 0
        self._last_call: float = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self._min_interval:
                await asyncio.sleep(self._min_interval - elapsed)
            self._last_call = time.monotonic()


class SourceError(Exception):
    """Raised when a source API returns an error."""

    def __init__(self, source: str, message: str, status_code: int = 0) -> None:
        self.source = source
        self.status_code = status_code
        super().__init__(
            f"[{source}] {message} (HTTP {status_code})" if status_code else f"[{source}] {message}"
        )


class BaseSource(ABC):
    """Abstract base class for all breach data sources."""

    def __init__(self, api_key: str, rate_limit_rpm: int = 10, **kwargs: Any) -> None:
        self.api_key = api_key
        self._client: Optional[httpx.AsyncClient] = None
        self._rate_limiter = RateLimiter(self.rate_limit)
        self._request_count = 0
        self._error_count = 0

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable source name."""

    @property
    @abstractmethod
    def base_url(self) -> str:
        """Base URL for the API."""

    @property
    def rate_limit(self) -> float:
        """Maximum requests per second. Override per source."""
        return 1.0

    @property
    @abstractmethod
    def supported_queries(self) -> list[QueryType]:
        """Query types this source supports."""

    @property
    def default_headers(self) -> dict[str, str]:
        """Default HTTP headers. Override per source for auth."""
        return {"Accept": "application/json"}

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers=self.default_headers,
                timeout=httpx.Timeout(30.0, connect=10.0),
                follow_redirects=True,
            )
        return self._client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def _make_request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        max_retries: int = 3,
    ) -> dict[str, Any] | list[Any]:
        """Make an HTTP request with rate limiting and retry logic."""
        await self._rate_limiter.acquire()
        client = await self._get_client()

        last_error: Optional[Exception] = None
        for attempt in range(max_retries):
            try:
                self._request_count += 1
                response = await client.request(
                    method,
                    path,
                    params=params,
                    json=json_body,
                    headers=headers,
                )

                if response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", 2**attempt))
                    logger.warning(
                        "%s: Rate limited, retrying in %ds (attempt %d/%d)",
                        self.name,
                        retry_after,
                        attempt + 1,
                        max_retries,
                    )
                    await asyncio.sleep(retry_after)
                    continue

                if response.status_code == 401:
                    raise SourceError(self.name, "Authentication failed — check API key", 401)
                if response.status_code == 403:
                    raise SourceError(self.name, "Access forbidden — insufficient permissions", 403)
                if response.status_code == 404:
                    return {}

                response.raise_for_status()

                if not response.content:
                    return {}
                return response.json()

            except httpx.HTTPStatusError as exc:
                self._error_count += 1
                last_error = SourceError(self.name, str(exc), exc.response.status_code)
                if attempt < max_retries - 1 and exc.response.status_code >= 500:
                    await asyncio.sleep(2**attempt)
                    continue
                raise last_error from exc

            except (httpx.ConnectError, httpx.ReadTimeout) as exc:
                self._error_count += 1
                last_error = exc
                if attempt < max_retries - 1:
                    await asyncio.sleep(2**attempt)
                    continue

        raise SourceError(self.name, f"Request failed after {max_retries} retries: {last_error}")

    def supports(self, query_type: QueryType) -> bool:
        return query_type in self.supported_queries

    @abstractmethod
    async def query(self, query_type: QueryType, value: str) -> list[BreachRecord]:
        """Query the source and return normalized breach records."""

    async def check_api_status(self) -> dict[str, Any]:
        """Check API health and return status info."""
        try:
            client = await self._get_client()
            resp = await client.get("/")
            return {
                "source": self.name,
                "status": "ok" if resp.status_code < 400 else "error",
                "status_code": resp.status_code,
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

    def _now_iso(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
