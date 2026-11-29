"""Gateway entry point — runs REST API (MCP via stdio when invoked separately)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import uvicorn

from gateway.api import create_api_app
from gateway.catalog import PolicyCatalog
from gateway.config import settings
from gateway.llm_client import LLMClient
from gateway.policy_generator import PolicyGenerator
from gateway.services import ComplianceService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def _resolve_policies_dir() -> Path:
    candidates = [
        Path(settings.policies_dir),
        Path(__file__).resolve().parents[2] / "policies",
        Path.cwd() / "policies",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "mcp":
        from gateway.mcp_server import create_mcp_server

        policies_dir = _resolve_policies_dir()
        catalog = PolicyCatalog(policies_dir)
        service = ComplianceService(catalog)
        mcp = create_mcp_server(catalog, service)
        mcp.run(transport="stdio")
        return

    policies_dir = _resolve_policies_dir()
    logger.info("Loading policies from %s", policies_dir)
    catalog = PolicyCatalog(policies_dir)
    llm = LLMClient()
    service = ComplianceService(catalog, llm=llm)
    generator = PolicyGenerator(policies_dir, llm=llm)
    app = create_api_app(catalog, service, policy_generator=generator)

    uvicorn.run(
        app,
        host=settings.gateway_host,
        port=settings.gateway_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
