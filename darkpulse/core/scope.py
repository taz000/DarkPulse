"""Scope validation for DarkPulse queries.

Ensures queries stay within authorized engagement scope, warning or blocking
out-of-scope targets.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

logger = logging.getLogger(__name__)

_DEFAULT_SCOPE_PATH = Path.home() / ".darkpulse" / "scope.yaml"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class ScopeDefinition:
    """Defines the authorized scope for queries."""

    domains: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    ip_ranges: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    roe_reference: str = ""
    notes: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScopeDefinition:
        return cls(
            domains=[d.lower() for d in data.get("domains", [])],
            emails=[e.lower() for e in data.get("emails", [])],
            ip_ranges=data.get("ip_ranges", []),
            usernames=data.get("usernames", []),
            roe_reference=data.get("roe_reference", ""),
            notes=data.get("notes", ""),
        )


@dataclass
class ScopeCheckResult:
    """Result of a scope validation check."""

    target: str
    in_scope: bool
    reason: str
    matched_rule: str = ""


# ---------------------------------------------------------------------------
# Scope validator
# ---------------------------------------------------------------------------


class ScopeValidator:
    """Validates targets against an authorized engagement scope."""

    def __init__(self, scope_path: Optional[Path] = None) -> None:
        self._path = scope_path or _DEFAULT_SCOPE_PATH
        self._scope: Optional[ScopeDefinition] = None
        self._enabled = False
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            logger.debug("No scope file at %s. Scope validation disabled.", self._path)
            self._scope = ScopeDefinition()
            self._enabled = False
            return

        try:
            with open(self._path, "r") as fh:
                data = yaml.safe_load(fh) or {}
            self._scope = ScopeDefinition.from_dict(data)
            self._enabled = bool(
                self._scope.domains
                or self._scope.emails
                or self._scope.ip_ranges
                or self._scope.usernames
            )
            if self._enabled:
                logger.info(
                    "Scope loaded: %d domains, %d emails, %d IP ranges, %d usernames.",
                    len(self._scope.domains),
                    len(self._scope.emails),
                    len(self._scope.ip_ranges),
                    len(self._scope.usernames),
                )
        except Exception as exc:
            logger.warning("Failed to load scope file: %s", exc)
            self._scope = ScopeDefinition()
            self._enabled = False

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def scope(self) -> ScopeDefinition:
        return self._scope or ScopeDefinition()

    # -- Validation methods -------------------------------------------------

    def _check_domain(self, domain: str) -> ScopeCheckResult:
        domain = domain.lower().strip()
        for sd in self.scope.domains:
            if domain == sd or domain.endswith(f".{sd}"):
                return ScopeCheckResult(
                    target=domain,
                    in_scope=True,
                    reason="Domain matches scope",
                    matched_rule=sd,
                )
        return ScopeCheckResult(
            target=domain,
            in_scope=False,
            reason=f"Domain '{domain}' is not in authorized scope",
        )

    def _check_email(self, email: str) -> ScopeCheckResult:
        email = email.lower().strip()
        if email in self.scope.emails:
            return ScopeCheckResult(
                target=email,
                in_scope=True,
                reason="Email explicitly in scope",
                matched_rule=email,
            )
        if "@" in email:
            domain = email.split("@", 1)[1]
            domain_check = self._check_domain(domain)
            if domain_check.in_scope:
                return ScopeCheckResult(
                    target=email,
                    in_scope=True,
                    reason="Email domain in scope",
                    matched_rule=domain_check.matched_rule,
                )
        return ScopeCheckResult(
            target=email,
            in_scope=False,
            reason=f"Email '{email}' is not in authorized scope",
        )

    def _check_ip(self, ip: str) -> ScopeCheckResult:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            try:
                net = ipaddress.ip_network(ip.strip(), strict=False)
                addr = net.network_address
            except ValueError:
                return ScopeCheckResult(
                    target=ip,
                    in_scope=False,
                    reason=f"Invalid IP/CIDR: '{ip}'",
                )

        for cidr in self.scope.ip_ranges:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                if addr in network:
                    return ScopeCheckResult(
                        target=ip,
                        in_scope=True,
                        reason="IP in authorized range",
                        matched_rule=cidr,
                    )
            except ValueError:
                continue

        return ScopeCheckResult(
            target=ip,
            in_scope=False,
            reason=f"IP '{ip}' is not in authorized scope",
        )

    def _check_username(self, username: str) -> ScopeCheckResult:
        username_lower = username.lower().strip()
        for su in self.scope.usernames:
            if username_lower == su.lower():
                return ScopeCheckResult(
                    target=username,
                    in_scope=True,
                    reason="Username explicitly in scope",
                    matched_rule=su,
                )
        return ScopeCheckResult(
            target=username,
            in_scope=False,
            reason=f"Username '{username}' has no explicit scope entry (verify authorization)",
        )

    # -- Public API ---------------------------------------------------------

    def is_in_scope(self, target: str, target_type: str = "auto") -> bool:
        """Return True if the target is in scope."""
        return self.validate_target(target, target_type).in_scope

    def validate_target(self, target: str, target_type: str = "auto") -> ScopeCheckResult:
        if not self._enabled:
            return ScopeCheckResult(
                target=target,
                in_scope=True,
                reason="Scope validation not configured (all targets permitted)",
            )

        if target_type == "auto":
            target_type = self._detect_type(target)

        dispatch = {
            "email": self._check_email,
            "domain": self._check_domain,
            "ip": self._check_ip,
            "username": self._check_username,
        }

        checker = dispatch.get(target_type, self._check_domain)
        return checker(target)

    @staticmethod
    def _detect_type(target: str) -> str:
        if "@" in target:
            return "email"
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            pass
        try:
            ipaddress.ip_network(target, strict=False)
            return "ip"
        except ValueError:
            pass
        if "." in target and not target.startswith("/"):
            return "domain"
        return "username"

    def warn_out_of_scope(self, target: str, target_type: str = "auto") -> Optional[str]:
        result = self.validate_target(target, target_type)
        if not result.in_scope:
            warning = f"[SCOPE WARNING] {result.reason}\n  Target: {target}\n"
            if self.scope.roe_reference:
                warning += f"  ROE Reference: {self.scope.roe_reference}\n"
            warning += "  Proceeding may violate engagement rules. Use --no-scope-check to override."
            return warning
        return None

    @staticmethod
    def create_default_scope_file(path: Optional[Path] = None) -> Path:
        path = path or _DEFAULT_SCOPE_PATH
        template = {
            "domains": ["example.com", "corp.example.com"],
            "emails": [],
            "ip_ranges": ["10.0.0.0/8", "192.168.1.0/24"],
            "usernames": [],
            "roe_reference": "Engagement ID: XXXX-XXXX | Date: YYYY-MM-DD",
            "notes": "Edit this file to match your authorized engagement scope.",
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as fh:
            yaml.dump(template, fh, default_flow_style=False, sort_keys=False)
        return path
