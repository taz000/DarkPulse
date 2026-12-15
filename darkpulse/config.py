"""Configuration and encrypted API key management for DarkPulse."""

from __future__ import annotations

import json
import logging
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml
from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
DARKPULSE_DIR = Path.home() / ".darkpulse"
KEYS_FILE = DARKPULSE_DIR / "keys.enc"
CONFIG_FILE = DARKPULSE_DIR / "config.yaml"
SCOPE_FILE = DARKPULSE_DIR / "scope.yaml"
AUDIT_LOG = DARKPULSE_DIR / "audit.log"
MASTER_KEY_FILE = DARKPULSE_DIR / ".master.key"
CACHE_DB = DARKPULSE_DIR / "cache.db"

# Supported API sources
SUPPORTED_SOURCES: list[str] = [
    "dehashed",
    "hudsonrock",
    "leakcheck",
    "hibp",
    "intelx",
    "snusbase",
]

# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------
DEFAULT_CONFIG: dict[str, Any] = {
    "general": {
        "default_output": "terminal",
        "mask_credentials": True,
        "max_concurrent_queries": 5,
        "cache_ttl_hours": 24,
    },
    "rate_limits": {
        "dehashed": {"requests_per_minute": 10},
        "hudsonrock": {"requests_per_minute": 10},
        "leakcheck": {"requests_per_minute": 10},
        "hibp": {"requests_per_minute": 10},
        "intelx": {"requests_per_minute": 10},
        "snusbase": {"requests_per_minute": 10},
    },
    "roe": {
        "reference": "",
        "scope_file": str(SCOPE_FILE),
        "warn_out_of_scope": True,
    },
}


# ---------------------------------------------------------------------------
# Key Management
# ---------------------------------------------------------------------------
class KeyManager:
    """Manages encrypted storage of API keys using Fernet symmetric encryption."""

    def __init__(self, master_key_path: Path = MASTER_KEY_FILE, keys_path: Path = KEYS_FILE) -> None:
        self._master_key_path = master_key_path
        self._keys_path = keys_path
        self._fernet: Optional[Fernet] = None

    # -- bootstrap ----------------------------------------------------------

    def _ensure_dir(self) -> None:
        """Create the DarkPulse config directory with restrictive permissions."""
        DARKPULSE_DIR.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(DARKPULSE_DIR, stat.S_IRWXU)  # 700
        except OSError:
            pass

    def _load_or_create_master_key(self) -> bytes:
        """Load existing master key or generate a new one."""
        self._ensure_dir()
        if self._master_key_path.exists():
            return self._master_key_path.read_bytes()
        key = Fernet.generate_key()
        self._master_key_path.write_bytes(key)
        try:
            os.chmod(self._master_key_path, stat.S_IRUSR | stat.S_IWUSR)  # 600
        except OSError:
            pass
        return key

    @property
    def fernet(self) -> Fernet:
        if self._fernet is None:
            self._fernet = Fernet(self._load_or_create_master_key())
        return self._fernet

    # -- CRUD ---------------------------------------------------------------

    def _load_keys(self) -> dict[str, str]:
        """Load and decrypt the key store."""
        if not self._keys_path.exists():
            return {}
        encrypted = self._keys_path.read_bytes()
        try:
            decrypted = self.fernet.decrypt(encrypted)
            return json.loads(decrypted)
        except Exception:
            logger.error("Failed to decrypt key store. The master key may have changed.")
            return {}

    def _save_keys(self, keys: dict[str, str]) -> None:
        """Encrypt and persist the key store."""
        self._ensure_dir()
        plaintext = json.dumps(keys).encode()
        encrypted = self.fernet.encrypt(plaintext)
        self._keys_path.write_bytes(encrypted)
        try:
            os.chmod(self._keys_path, stat.S_IRUSR | stat.S_IWUSR)  # 600
        except OSError:
            pass

    def set_key(self, source: str, api_key: str) -> None:
        """Store an API key for *source*."""
        source = source.lower()
        if source not in SUPPORTED_SOURCES:
            raise ValueError(f"Unknown source '{source}'. Supported: {SUPPORTED_SOURCES}")
        keys = self._load_keys()
        keys[source] = api_key
        self._save_keys(keys)
        logger.info("API key for '%s' saved.", source)

    def get_key(self, source: str) -> Optional[str]:
        """Retrieve the API key for *source*, or ``None`` if unset."""
        return self._load_keys().get(source.lower())

    def delete_key(self, source: str) -> bool:
        """Remove the API key for *source*. Returns True if it existed."""
        keys = self._load_keys()
        if source.lower() in keys:
            del keys[source.lower()]
            self._save_keys(keys)
            return True
        return False

    def list_configured_sources(self) -> list[str]:
        """Return source names that have an API key configured."""
        return list(self._load_keys().keys())


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
class DarkPulseConfig:
    """Manages DarkPulse's YAML configuration file."""

    def __init__(self, config_path: Path = CONFIG_FILE) -> None:
        self._path = config_path
        self._data: dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        if self._path.exists():
            with open(self._path, "r") as fh:
                loaded = yaml.safe_load(fh) or {}
            # Merge with defaults so new keys are always present
            self._data = self._deep_merge(DEFAULT_CONFIG, loaded)
        else:
            self._data = dict(DEFAULT_CONFIG)

    @staticmethod
    def _deep_merge(base: dict, override: dict) -> dict:
        merged = dict(base)
        for key, value in override.items():
            if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
                merged[key] = DarkPulseConfig._deep_merge(merged[key], value)
            else:
                merged[key] = value
        return merged

    def save(self) -> None:
        """Persist current configuration to disk."""
        DARKPULSE_DIR.mkdir(parents=True, exist_ok=True)
        with open(self._path, "w") as fh:
            yaml.dump(self._data, fh, default_flow_style=False, sort_keys=False)

    def get(self, dotpath: str, default: Any = None) -> Any:
        """Access nested config via dot-separated path, e.g. ``general.mask_credentials``."""
        parts = dotpath.split(".")
        node: Any = self._data
        for part in parts:
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node

    def set(self, dotpath: str, value: Any) -> None:
        """Set a nested config value and persist."""
        parts = dotpath.split(".")
        node = self._data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
        self.save()

    @property
    def data(self) -> dict[str, Any]:
        return self._data


# ---------------------------------------------------------------------------
# Audit logger
# ---------------------------------------------------------------------------
class AuditLogger:
    """Append-only audit log for every query DarkPulse executes."""

    def __init__(self, log_path: Path = AUDIT_LOG) -> None:
        self._path = log_path
        DARKPULSE_DIR.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        action: str,
        target: str,
        sources: list[str] | None = None,
        result_count: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Record a query to the audit log."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "target": target,
            "sources": sources or [],
            "result_count": result_count,
            "metadata": metadata or {},
        }
        with open(self._path, "a") as fh:
            fh.write(json.dumps(entry) + "\n")

    def read(self, last_n: int = 50) -> list[dict[str, Any]]:
        """Read the last *last_n* audit entries."""
        if not self._path.exists():
            return []
        lines = self._path.read_text().strip().splitlines()
        entries: list[dict[str, Any]] = []
        for line in lines[-last_n:]:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries
