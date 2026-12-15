"""Freshness and risk scoring engine.

Assigns a 0-100 score to each credential/exposure record based on its
recency, data type, and source reliability.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from darkpulse.sources.base import BreachRecord


# ---------------------------------------------------------------------------
# Scoring weights
# ---------------------------------------------------------------------------

DATA_TYPE_WEIGHTS = {
    "plaintext_password": 40,
    "hashed_password": 20,
    "email_only": 5,
    "username_only": 3,
    "ip_address": 8,
    "phone": 10,
    "name": 2,
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class CredentialScore:
    """Score for a single breach record."""

    record: BreachRecord
    freshness_score: float = 0.0  # 0-50
    data_score: float = 0.0  # 0-50
    total_score: float = 0.0  # 0-100
    risk_label: str = "low"
    age_days: Optional[int] = None
    factors: list[str] | None = None

    def __post_init__(self) -> None:
        if self.factors is None:
            self.factors = []

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_score": round(self.total_score, 1),
            "freshness_score": round(self.freshness_score, 1),
            "data_score": round(self.data_score, 1),
            "risk_label": self.risk_label,
            "age_days": self.age_days,
            "factors": self.factors,
        }


@dataclass
class IdentityRiskSummary:
    """Aggregate risk summary for a correlated identity."""

    primary_email: str
    max_score: float = 0.0
    avg_score: float = 0.0
    credential_scores: list[CredentialScore] | None = None
    risk_label: str = "low"
    summary_factors: list[str] | None = None

    def __post_init__(self) -> None:
        if self.credential_scores is None:
            self.credential_scores = []
        if self.summary_factors is None:
            self.summary_factors = []


# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------


class FreshnessScorer:
    """Calculates freshness and risk scores for breach records.

    Supports both ``BreachRecord`` objects via ``score_record()`` and raw
    dicts via ``score_entry()`` for backwards compatibility with the test
    suite.
    """

    @staticmethod
    def _parse_date(date_str: Optional[str]) -> Optional[datetime]:
        if not date_str:
            return None
        for fmt in (
            "%Y-%m-%d",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
            "%Y",
        ):
            try:
                return datetime.strptime(date_str, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    @staticmethod
    def _days_since(dt: datetime) -> int:
        return max(0, (datetime.now(timezone.utc) - dt).days)

    # -- Freshness ----------------------------------------------------------

    def _freshness_score(
        self, is_stealer: bool, breach_date: Optional[str]
    ) -> tuple[float, int | None, list[str]]:
        """Calculate freshness component (0-50)."""
        factors: list[str] = []
        age_days: int | None = None

        if is_stealer:
            factors.append("stealer_log")
            return 50.0, age_days, factors

        breach_dt = self._parse_date(breach_date)
        if breach_dt:
            age_days = self._days_since(breach_dt)

            if age_days <= 90:
                score = 48.0
                factors.append("very_recent (<90d)")
            elif age_days <= 365:
                ratio = (age_days - 90) / (365 - 90)
                score = 45.0 - (20.0 * ratio)
                factors.append("recent (<1y)")
            elif age_days <= 1095:
                ratio = (age_days - 365) / (1095 - 365)
                score = 25.0 - (15.0 * ratio)
                factors.append("aging (1-3y)")
            else:
                score = max(5.0, 10.0 - (age_days - 1095) / 365)
                factors.append("old (>3y)")
            return score, age_days, factors

        factors.append("unknown_date")
        return 20.0, None, factors

    # -- Data type ----------------------------------------------------------

    def _data_score_from_flags(
        self,
        has_password: bool,
        has_hash: bool,
        has_email: bool,
        has_username: bool,
        has_ip: bool,
        has_phone: bool,
        has_name: bool,
        hash_type: str = "",
    ) -> tuple[float, list[str]]:
        score = 0.0
        factors: list[str] = []

        if has_password:
            score += DATA_TYPE_WEIGHTS["plaintext_password"]
            factors.append("plaintext_password")
        elif has_hash:
            score += DATA_TYPE_WEIGHTS["hashed_password"]
            factors.append(f"hashed_password ({hash_type or 'unknown'})")
        elif has_email:
            score += DATA_TYPE_WEIGHTS["email_only"]
            factors.append("email_only")

        if has_ip:
            score += DATA_TYPE_WEIGHTS["ip_address"]
            factors.append("ip_exposed")
        if has_phone:
            score += DATA_TYPE_WEIGHTS["phone"]
            factors.append("phone_exposed")
        if has_username and not has_password:
            score += DATA_TYPE_WEIGHTS["username_only"]
            factors.append("username_exposed")
        if has_name:
            score += DATA_TYPE_WEIGHTS["name"]
            factors.append("name_exposed")

        return min(50.0, score), factors

    # -- Risk label ---------------------------------------------------------

    @staticmethod
    def _risk_label(total: float) -> str:
        if total >= 80:
            return "critical"
        if total >= 60:
            return "high"
        if total >= 35:
            return "medium"
        return "low"

    # -- Public API: BreachRecord -------------------------------------------

    def score_record(self, record: BreachRecord) -> CredentialScore:
        """Score a single BreachRecord (0-100)."""
        freshness, age_days, f_factors = self._freshness_score(
            record.is_stealer_log, record.breach_date
        )
        data, d_factors = self._data_score_from_flags(
            has_password=record.has_password,
            has_hash=record.has_hash,
            has_email=bool(record.email),
            has_username=bool(record.username),
            has_ip=bool(record.ip_address),
            has_phone=bool(record.phone),
            has_name=bool(record.name),
            hash_type=record.hash_type,
        )
        total = freshness + data
        return CredentialScore(
            record=record,
            freshness_score=freshness,
            data_score=data,
            total_score=total,
            risk_label=self._risk_label(total),
            age_days=age_days,
            factors=f_factors + d_factors,
        )

    def score_records(self, records: list[BreachRecord]) -> list[CredentialScore]:
        scored = [self.score_record(r) for r in records]
        scored.sort(key=lambda s: s.total_score, reverse=True)
        return scored

    # -- Public API: raw dict (for simpler callers / tests) -----------------

    def score_entry(self, entry: dict[str, Any]) -> float:
        """Score a raw dict entry and return a normalized 0-1 float.

        Accepts keys: ``source_type``, ``breach_date``, ``date_compromised``,
        ``password``, ``hash``, ``hashed_password``, ``email``, ``username``,
        ``ip_address``, ``phone``, ``name``.
        """
        is_stealer = entry.get("source_type") == "stealer_log"
        breach_date = entry.get("breach_date") or entry.get("date_compromised")

        freshness, _, _ = self._freshness_score(is_stealer, breach_date)
        data, _ = self._data_score_from_flags(
            has_password=bool(entry.get("password")),
            has_hash=bool(entry.get("hash") or entry.get("hashed_password")),
            has_email=bool(entry.get("email")),
            has_username=bool(entry.get("username")),
            has_ip=bool(entry.get("ip_address")),
            has_phone=bool(entry.get("phone")),
            has_name=bool(entry.get("name")),
        )
        total = freshness + data
        return round(total / 100.0, 4)

    def identity_risk(
        self, primary_email: str, records: list[BreachRecord]
    ) -> IdentityRiskSummary:
        scored = self.score_records(records)
        if not scored:
            return IdentityRiskSummary(primary_email=primary_email)

        max_score = scored[0].total_score
        avg_score = sum(s.total_score for s in scored) / len(scored)
        summary_factors: list[str] = []

        plaintext_count = sum(1 for s in scored if s.record.has_password)
        stealer_count = sum(1 for s in scored if s.record.is_stealer_log)

        if plaintext_count:
            summary_factors.append(f"{plaintext_count} plaintext password(s)")
        if stealer_count:
            summary_factors.append(f"{stealer_count} stealer log(s)")
        summary_factors.append(f"{len(scored)} total exposure(s)")

        return IdentityRiskSummary(
            primary_email=primary_email,
            max_score=round(max_score, 1),
            avg_score=round(avg_score, 1),
            credential_scores=scored,
            risk_label=self._risk_label(max_score),
            summary_factors=summary_factors,
        )
