import os
import secrets

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "sqlite:///./compliance.db"
    secret_key: str = "dev-secret-change-in-production-32b"
    api_prefix: str = "/v1"
    policies_dir: str = "policies"
    default_org_id: str = "org-demo"
    enrollment_token: str = "demo-enrollment-token"
    auto_generate_enrollment_token: bool = False
    # Admin key for dashboard/API access; generated and logged at startup if unset.
    admin_api_key: str = ""
    # Optional fixed org key for the seeded demo org; random if unset.
    org_api_key: str = ""
    gateway_url: str = "http://localhost:8100"
    gateway_api_key: str = "dev-gateway-key"
    # Server URL advertised to agents in enrollment instructions (set on the VPS).
    public_api_url: str = "http://localhost:8000"
    # Default agent poll interval baked into the zero-touch installer.
    agent_default_poll_seconds: int = 300
    agent_offline_after_seconds: int = 120
    cors_origins: str = "http://localhost:3000"
    # Self-healing: repair failing probe scripts with Gemini automatically.
    auto_repair_enabled: bool = True
    repair_interval_seconds: int = 60
    repair_max_attempts: int = 3
    # Server-side LLM fallback for autonomous flows when the org has no key.
    # Provider: "gemini" or "grok" (xAI). Keys per provider below.
    llm_provider: str = "gemini"
    gemini_api_key: str = ""
    xai_api_key: str = ""
    # Seed superadmin login; password generated + logged when unset.
    admin_email: str = "admin@local"
    admin_password: str = ""

    model_config = {"env_prefix": "", "case_sensitive": False}


settings = Settings()

# ---------------------------------------------------------------------------
# Fail-closed production startup (Brief Part II §6, §17; SECURITY_MODEL.md §6).
#
# Previously this module minted a random admin key whenever ADMIN_API_KEY was
# unset and main.py logged it at WARNING. Combined with an unauthenticated
# frontend proxy that injected that key, a misconfigured deployment silently
# came up with a live cross-tenant admin credential in its logs.
#
# In production the server now REFUSES to start unless every secret is set
# explicitly and no insecure default survives.
# ---------------------------------------------------------------------------

APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV in {"production", "prod"}

# Values that must never reach a production deployment.
_INSECURE_DEFAULTS = {
    "secret_key": "dev-secret-change-in-production-32b",
    "gateway_api_key": "dev-gateway-key",
    "enrollment_token": "demo-enrollment-token",
}


class InsecureConfiguration(RuntimeError):
    """Raised when production configuration would be unsafe."""


def _validate_production_config() -> None:
    problems: list[str] = []

    for field, insecure in _INSECURE_DEFAULTS.items():
        if getattr(settings, field, None) == insecure:
            problems.append(f"{field.upper()} is still the built-in default value")

    if not settings.admin_api_key:
        problems.append(
            "ADMIN_API_KEY is unset — refusing to auto-generate a cross-tenant "
            "admin credential in production"
        )
    if not settings.admin_password:
        problems.append("ADMIN_PASSWORD is unset — refusing to generate and log one")
    if len(settings.secret_key) < 32:
        problems.append("SECRET_KEY must be at least 32 characters")

    # The lexical gate alone admits bare native commands such as
    # "netsh advfirewall set allprofiles state off" (measured: research_v2/
    # results/ast-vs-lexical-2026-09-22). AST admission is mandatory in production.
    if os.environ.get("REQUIRE_AST_ADMISSION", "true").strip().lower() == "false":
        problems.append(
            "REQUIRE_AST_ADMISSION=false disables AST admission — the lexical gate "
            "alone admits bare native commands and must never run in production"
        )

    if problems:
        raise InsecureConfiguration(
            "Refusing to start in production with unsafe configuration:\n  - "
            + "\n  - ".join(problems)
        )


if IS_PRODUCTION:
    _validate_production_config()
    _generated_admin_key = False
else:
    # Development only: a generated key is acceptable, but it is never logged
    # in full (see main.py) so it cannot leak from a shared console or CI log.
    if not settings.admin_api_key:
        settings.admin_api_key = secrets.token_urlsafe(24)
        _generated_admin_key = True
    else:
        _generated_admin_key = False
