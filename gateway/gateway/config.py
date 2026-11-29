from pydantic_settings import BaseSettings


class GatewaySettings(BaseSettings):
    gateway_port: int = 8100
    gateway_host: str = "0.0.0.0"
    policies_dir: str = "policies"
    use_llm: bool = True
    org_api_key: str = "dev-gateway-key"

    # LLM provider selection: "gemini", "grok", or "auto" (pick whichever key is
    # configured, preferring Grok when both are set). Deterministic analyzers
    # remain the no-key fallback.
    llm_provider: str = "auto"

    # Gemini
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"

    # xAI Grok (OpenAI-compatible)
    xai_api_key: str = ""
    xai_base_url: str = "https://api.x.ai/v1"
    grok_model: str = "grok-4.5"

    model_config = {"env_prefix": "", "case_sensitive": False}


settings = GatewaySettings()
