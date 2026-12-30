from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="dev", alias="APP_ENV")
    mongo_uri: str = Field(alias="MONGO_URI")
    mongo_db: str = Field(default="vulnforge", alias="MONGO_DB")

    jwt_secret: str = Field(alias="JWT_SECRET")
    jwt_issuer: str = Field(default="vulnforge", alias="JWT_ISSUER")
    jwt_audience: str = Field(default="vulnforge-dashboard", alias="JWT_AUDIENCE")
    jwt_lifetime_hours: int = Field(default=8, alias="JWT_LIFETIME_HOURS")
    cookie_secure: bool = Field(default=False, alias="COOKIE_SECURE")
    cookie_name: str = "vulnforge_session"

    cors_origin: str = Field(default="http://127.0.0.1:3000", alias="CORS_ORIGIN")

    scope_allowed_cidrs: str = Field(default="172.28.0.0/24", alias="SCOPE_ALLOWED_CIDRS")
    scope_deny_cidrs: str = Field(default="172.28.0.2/32,172.28.0.3/32", alias="SCOPE_DENY_CIDRS")
    nvd_api_key: str = Field(default="", alias="NVD_API_KEY")
    nvd_base_url: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0", alias="NVD_BASE_URL"
    )
    kev_url: str = Field(
        default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        alias="KEV_URL",
    )
    zap_api_key: str = Field(default="", alias="ZAP_API_KEY")
    zap_base_url: str = Field(default="http://172.28.0.3:8080", alias="ZAP_BASE_URL")
    scan_max_targets_per_scan: int = Field(default=32, alias="SCAN_MAX_TARGETS_PER_SCAN")
    rate_limit_login_per_minute: int = Field(default=20, alias="RATE_LIMIT_LOGIN_PER_MINUTE")

    risk_base_web: dict[str, float] = {"info": 0.0, "low": 25.0, "medium": 50.0, "high": 75.0}
    risk_kev_bonus: float = 15.0
    risk_criticality_adj: dict[str, float] = {"low": 0.0, "medium": 5.0, "high": 10.0}
    risk_suspected_adj: float = -10.0
    risk_confidence_adj: dict[str, float] = {"High": 0.0, "Medium": -5.0, "Low": -10.0}

    def validate_runtime(self) -> None:
        if self.app_env.lower() not in {"dev", "test"}:
            if not self.jwt_secret or self.jwt_secret.startswith("CHANGE_ME"):
                raise RuntimeError("JWT_SECRET must be set to a strong secret outside dev/test")
        if len(self.jwt_secret.encode("utf-8")) < 32:
            raise RuntimeError("JWT_SECRET must be at least 32 bytes")
        # refuse global allowed CIDRs (checked again in scope validator; fail fast here too)
        import ipaddress

        for part in [p.strip() for p in self.scope_allowed_cidrs.split(",") if p.strip()]:
            net = ipaddress.ip_network(part, strict=True)
            if net.is_global:
                raise RuntimeError("SCOPE_ALLOWED_CIDRS must not contain a global network")


def get_settings() -> Settings:
    settings = Settings()  # type: ignore[call-arg]
    settings.validate_runtime()
    return settings
