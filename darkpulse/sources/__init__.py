"""DarkPulse breach data sources."""

from .base import BaseSource, BreachRecord, QueryType, RateLimiter, SourceError
from .dehashed import DehashedSource
from .hibp import HIBPSource
from .hudsonrock import HudsonRockSource
from .intelx import IntelXSource
from .leakcheck import LeakCheckSource
from .snusbase import SnusbaseSource

# Registry mapping config key names to source classes
SOURCE_REGISTRY: dict[str, type[BaseSource]] = {
    "dehashed": DehashedSource,
    "hudsonrock": HudsonRockSource,
    "leakcheck": LeakCheckSource,
    "hibp": HIBPSource,
    "intelx": IntelXSource,
    "snusbase": SnusbaseSource,
}

__all__ = [
    "BaseSource",
    "BreachRecord",
    "QueryType",
    "RateLimiter",
    "SourceError",
    "DehashedSource",
    "HIBPSource",
    "HudsonRockSource",
    "IntelXSource",
    "LeakCheckSource",
    "SnusbaseSource",
    "SOURCE_REGISTRY",
]
