"""DarkPulse core engine — aggregation, correlation, scoring, scope."""

from .aggregator import AggregatedResult, SourceAggregator, SourceResult
from .correlator import IdentityCorrelator, IdentityNode
from .scorer import CredentialScore, FreshnessScorer, IdentityRiskSummary
from .scope import ScopeValidator

__all__ = [
    "AggregatedResult",
    "SourceAggregator",
    "SourceResult",
    "IdentityCorrelator",
    "IdentityNode",
    "CredentialScore",
    "FreshnessScorer",
    "IdentityRiskSummary",
    "ScopeValidator",
]
