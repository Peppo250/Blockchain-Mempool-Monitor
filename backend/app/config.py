"""Typed settings loaded from the environment (and an optional .env file).

Production safety: when APP_ENV != "development" the app refuses to start with a weak or
missing JWT secret, and dev-only features (attack simulation, auto-confirm keys) must be
explicitly enabled AND are refused on non-local chains.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")

LOCAL_CHAIN_IDS = {31337, 1337}


def _bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str) -> list[str]:
    return [s.strip() for s in os.getenv(name, "").split(",") if s.strip()]


class ConfigError(RuntimeError):
    pass


@dataclass
class Settings:
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development"))
    log_level: str = field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))

    # chain
    rpc_url: str = field(default_factory=lambda: os.getenv("RPC_URL", os.getenv("RPC_HTTP", "http://127.0.0.1:8545")))
    artifacts_path: Path = field(default_factory=lambda: Path(os.getenv("ARTIFACTS_PATH", str(BACKEND_DIR / "artifacts" / "contracts.json"))))
    operator_pk: str = field(default_factory=lambda: os.getenv("OPERATOR_PK", os.getenv("ADMIN_PK", "")))
    gas_price_gwei: float | None = field(default_factory=lambda: float(os.environ["GAS_PRICE_GWEI"]) if os.getenv("GAS_PRICE_GWEI") else None)
    tx_receipt_timeout: int = field(default_factory=lambda: int(os.getenv("TX_RECEIPT_TIMEOUT", "120")))

    # monitor
    monitor_enabled: bool = field(default_factory=lambda: _bool("MONITOR_ENABLED", True))
    mempool_source: str = field(default_factory=lambda: os.getenv("MEMPOOL_SOURCE", "pending_filter"))  # or pending_block
    poll_interval: float = field(default_factory=lambda: float(os.getenv("POLL_INTERVAL", "1.0")))
    # None -> use the thresholds shipped with the model (act ~0.1% / review ~1% false positives on mainnet traffic)
    threshold: float | None = field(default_factory=lambda: float(os.environ["THRESH"]) if os.getenv("THRESH") else None)
    review_threshold: float | None = field(default_factory=lambda: float(os.environ["REVIEW_THRESH"]) if os.getenv("REVIEW_THRESH") else None)
    auto_propose_ban: bool = field(default_factory=lambda: _bool("AUTO_PROPOSE_BAN", True))
    record_onchain: bool = field(default_factory=lambda: _bool("RECORD_ALERTS_ONCHAIN", True))
    auto_confirm_own: bool = field(default_factory=lambda: _bool("AUTO_CONFIRM_OWN_PROPOSALS", True))
    seen_cache_size: int = field(default_factory=lambda: int(os.getenv("SEEN_CACHE_SIZE", "50000")))
    ignore_addresses: list[str] = field(default_factory=lambda: _list("IGNORE_ADDRESSES"))

    # inference
    inference_url: str = field(default_factory=lambda: os.getenv("INFERENCE_URL", "http://127.0.0.1:9000/predict"))
    inference_api_key: str = field(default_factory=lambda: os.getenv("INFERENCE_API_KEY", ""))
    inference_timeout: float = field(default_factory=lambda: float(os.getenv("INFERENCE_TIMEOUT", "4")))

    # storage / auth
    db_path: Path = field(default_factory=lambda: Path(os.getenv("DB_PATH", str(BACKEND_DIR / "data" / "db.sqlite"))))
    jwt_secret: str = field(default_factory=lambda: os.getenv("JWT_SECRET", ""))
    jwt_ttl_minutes: int = field(default_factory=lambda: int(os.getenv("JWT_TTL_MINUTES", "60")))
    bootstrap_admin_user: str = field(default_factory=lambda: os.getenv("BOOTSTRAP_ADMIN_USERNAME", ""))
    bootstrap_admin_password: str = field(default_factory=lambda: os.getenv("BOOTSTRAP_ADMIN_PASSWORD", ""))
    login_max_attempts: int = field(default_factory=lambda: int(os.getenv("LOGIN_MAX_ATTEMPTS", "10")))
    login_window_seconds: int = field(default_factory=lambda: int(os.getenv("LOGIN_WINDOW_SECONDS", "300")))

    # http
    cors_origins: list[str] = field(default_factory=lambda: _list("CORS_ORIGINS") or ["http://localhost:5173", "http://127.0.0.1:5173"])

    # public demo (hosted showcase): one-click login as an operator-level "demo" user
    demo_mode: bool = field(default_factory=lambda: _bool("DEMO_MODE", False))
    sim_rate_per_minute: int = field(default_factory=lambda: int(os.getenv("SIM_RATE_PER_MINUTE", "20")))
    # serve the built frontend from the backend (single-container deployments)
    static_dir: str = field(default_factory=lambda: os.getenv("STATIC_DIR", ""))

    # dev only
    enable_simulation: bool = field(default_factory=lambda: _bool("ENABLE_SIMULATION", False))
    sim_pks: list[str] = field(default_factory=lambda: _list("SIM_PKS"))
    dev_confirm_pks: list[str] = field(default_factory=lambda: _list("DEV_AUTO_CONFIRM_PKS"))

    @property
    def is_dev(self) -> bool:
        return self.app_env == "development"

    def validate(self) -> None:
        if not self.jwt_secret:
            if not self.is_dev:
                raise ConfigError("JWT_SECRET must be set outside development")
            self.jwt_secret = os.urandom(32).hex()  # ephemeral: tokens die on restart
        if not self.is_dev and len(self.jwt_secret) < 32:
            raise ConfigError("JWT_SECRET must be at least 32 characters")
        for name, v in (("THRESH", self.threshold), ("REVIEW_THRESH", self.review_threshold)):
            if v is not None and not 0.0 < v <= 1.0:
                raise ConfigError(f"{name} must be in (0, 1]")
        if self.threshold is not None and self.review_threshold is not None and self.review_threshold > self.threshold:
            raise ConfigError("REVIEW_THRESH must not exceed THRESH")
        if self.mempool_source not in {"pending_filter", "pending_block"}:
            raise ConfigError("MEMPOOL_SOURCE must be pending_filter or pending_block")
        if not self.is_dev and "*" in self.cors_origins:
            raise ConfigError("CORS_ORIGINS='*' is not allowed outside development")
