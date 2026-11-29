"""REST API bridge for agent gateway communication."""

from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from compliance_shared.models import (
    AnalyzeResultRequest,
    CheckPlan,
    ClassifyFailureRequest,
    CommandSpec,
    ComplianceFinding,
    ClassifyFailureResponse,
    InterpretPolicyRequest,
    RecommendCommandsRequest,
)

from gateway.catalog import PolicyCatalog
from gateway.config import settings
from gateway.generate_models import (
    GeneratePoliciesRequest,
    GeneratePoliciesResponse,
    RepairScriptRequest,
    RepairScriptResponse,
)
from gateway.llm_provider import make_client, resolve_provider
from gateway.policy_generator import PolicyGenerator
from gateway.services import ComplianceService
from gateway.standards import STANDARDS, list_standards
from gateway.tenant_registry import TenantRegistry


def _llm_from_headers(
    x_llm_provider: str,
    x_llm_api_key: str,
    x_llm_model: str,
    x_gemini_api_key: str,
    x_gemini_model: str,
) -> tuple[str | None, str | None, str | None]:
    """Resolve (provider, api_key, model) from request headers.

    Generic X-LLM-* headers win; legacy X-Gemini-* are still honored so existing
    clients keep working. Empty tuple means fall back to server env config.
    """
    if x_llm_api_key or x_llm_provider:
        return (x_llm_provider or None, x_llm_api_key or None, x_llm_model or None)
    if x_gemini_api_key:
        return ("gemini", x_gemini_api_key, x_gemini_model or None)
    return (None, None, None)


def create_api_app(
    catalog: PolicyCatalog,
    service: ComplianceService,
    policy_generator: PolicyGenerator | None = None,
) -> FastAPI:
    app = FastAPI(title="Compliance Org Gateway", version="0.1.0")

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    registry = TenantRegistry(catalog.policies_dir)

    def verify_api_key(x_org_api_key: str = Header(default="")) -> str | None:
        """Authenticate the caller and return WHICH org they are.

        With a tenant registry (provisioned deployment) each org has a unique
        gateway key: an unknown key is rejected and the resolved org_id scopes
        the request. Without a registry (pure dev) we fall back to the single
        shared key and return None (no per-org scoping)."""
        if registry.has_registry():
            org_id = registry.resolve(x_org_api_key)
            if org_id is None:
                raise HTTPException(status_code=401, detail="Invalid org API key")
            return org_id
        if settings.org_api_key and x_org_api_key != settings.org_api_key:
            raise HTTPException(status_code=401, detail="Invalid org API key")
        return None

    def _assert_org(auth_org: str | None, request_org: str) -> None:
        """A key bound to org A may not act on org B's request."""
        if auth_org is not None and request_org != auth_org:
            raise HTTPException(
                status_code=403, detail="Org mismatch: key does not match requested org"
            )

    @app.get("/health")
    async def health(
        x_llm_provider: str = Header(default=""),
        x_llm_api_key: str = Header(default=""),
        x_llm_model: str = Header(default=""),
        x_gemini_api_key: str = Header(default=""),
        x_gemini_model: str = Header(default=""),
    ) -> dict:
        provider, key, model = _llm_from_headers(
            x_llm_provider, x_llm_api_key, x_llm_model, x_gemini_api_key, x_gemini_model
        )
        client = make_client(provider=provider, api_key=key, model=model)
        ok = await client.is_available() if client.is_configured() else False
        return {
            "status": "ok",
            "llm_provider": client.provider_name,
            "llm_available": ok,
            "llm_model": client.model,
            "llm_configured": client.is_configured(),
            # Back-compat keys some callers still read:
            "gemini_available": ok and client.provider_name == "gemini",
            "gemini_model": client.model,
            "gemini_configured": client.is_configured(),
            "policies_loaded": len(catalog.list_policies()),
            "templates_loaded": len(catalog.list_template_ids()),
            "standards": len(STANDARDS),
            "mcp_mode": "rest+stdio",
            "generate_policies": policy_generator is not None,
        }

    @app.get("/v1/standards")
    async def standards(_: str = Depends(verify_api_key)) -> list[dict]:
        """Compliance standards available for policy generation."""
        return list_standards()

    @app.post("/v1/llm/test")
    async def test_llm(
        _: str = Depends(verify_api_key),
        x_llm_provider: str = Header(default=""),
        x_llm_api_key: str = Header(default=""),
        x_llm_model: str = Header(default=""),
        x_gemini_api_key: str = Header(default=""),
        x_gemini_model: str = Header(default=""),
    ) -> dict:
        provider, key, model = _llm_from_headers(
            x_llm_provider, x_llm_api_key, x_llm_model, x_gemini_api_key, x_gemini_model
        )
        client = make_client(provider=provider, api_key=key, model=model)
        if not client.is_configured():
            raise HTTPException(status_code=400, detail="LLM API key required")
        return {
            "provider": client.provider_name,
            "available": await client.is_available(),
            "model": client.model,
        }

    @app.get("/v1/policies")
    async def list_policies(_: str = Depends(verify_api_key)) -> list:
        return catalog.list_policies()

    @app.post("/v1/reload_catalog")
    async def reload_catalog(_: str = Depends(verify_api_key)) -> dict:
        """Re-scan policies/ from disk so newly written custom policies resolve."""
        catalog.reload()
        return {
            "policies_loaded": len(catalog.list_policies()),
            "templates_loaded": len(catalog.list_template_ids()),
        }

    @app.post("/v1/interpret_policy", response_model=CheckPlan)
    async def interpret_policy(
        request: InterpretPolicyRequest,
        auth_org: str | None = Depends(verify_api_key),
    ) -> CheckPlan:
        _assert_org(auth_org, request.org_id)
        return await service.interpret_policy(request)

    @app.post("/v1/recommend_commands", response_model=list[CommandSpec])
    async def recommend_commands(
        request: RecommendCommandsRequest,
        auth_org: str | None = Depends(verify_api_key),
    ) -> list[CommandSpec]:
        _assert_org(auth_org, request.org_id)
        return await service.recommend_commands(request)

    @app.post("/v1/analyze_result", response_model=ComplianceFinding)
    async def analyze_result(
        request: AnalyzeResultRequest,
        auth_org: str | None = Depends(verify_api_key),
    ) -> ComplianceFinding:
        _assert_org(auth_org, request.org_id)
        return await service.analyze_result(request)

    @app.post("/v1/classify_failure", response_model=ClassifyFailureResponse)
    async def classify_failure(
        request: ClassifyFailureRequest,
        _: str = Depends(verify_api_key),
    ) -> ClassifyFailureResponse:
        return await service.classify_failure(request)

    if policy_generator:

        @app.post("/v1/generate_policies", response_model=GeneratePoliciesResponse)
        async def generate_policies(
            request: GeneratePoliciesRequest,
            _: str = Depends(verify_api_key),
            x_llm_provider: str = Header(default=""),
            x_llm_api_key: str = Header(default=""),
            x_llm_model: str = Header(default=""),
            x_gemini_api_key: str = Header(default=""),
            x_gemini_model: str = Header(default=""),
        ) -> GeneratePoliciesResponse:
            """Generate policy YAML + PowerShell templates with the chosen LLM."""
            provider, key, model = _llm_from_headers(
                x_llm_provider, x_llm_api_key, x_llm_model, x_gemini_api_key, x_gemini_model
            )
            chosen = resolve_provider(provider, key)
            env_key = settings.xai_api_key if chosen == "grok" else settings.gemini_api_key
            if not (key or env_key) and settings.use_llm:
                raise HTTPException(
                    status_code=400,
                    detail="LLM API key required (Settings or X-LLM-Api-Key / X-Gemini-Api-Key header)",
                )
            result = await policy_generator.generate(
                request, provider=provider, api_key=key, model=model,
            )
            if request.save_to_disk:
                catalog.reload()
            return result

        @app.post("/v1/repair_script", response_model=RepairScriptResponse)
        async def repair_script(
            request: RepairScriptRequest,
            auth_org: str | None = Depends(verify_api_key),
            x_llm_provider: str = Header(default=""),
            x_llm_api_key: str = Header(default=""),
            x_llm_model: str = Header(default=""),
            x_gemini_api_key: str = Header(default=""),
            x_gemini_model: str = Header(default=""),
        ) -> RepairScriptResponse:
            """Self-healing: the LLM fixes a failing probe script, revalidated + redeployed."""
            # An org may only repair shared built-ins or its OWN custom policies.
            owner = catalog.owner_of(request.policy_id)
            if auth_org is not None and owner is not None and owner != auth_org:
                raise HTTPException(
                    status_code=403, detail="Cannot repair another org's custom policy"
                )
            provider, key, model = _llm_from_headers(
                x_llm_provider, x_llm_api_key, x_llm_model, x_gemini_api_key, x_gemini_model
            )
            result = await policy_generator.repair_script(
                request, provider=provider, api_key=key, model=model, org_id=auth_org,
            )
            if result.repaired:
                catalog.reload()
            return result

    policies_dir = catalog.policies_dir

    @app.get("/v1/templates")
    async def list_templates(_: str = Depends(verify_api_key)) -> list[dict]:
        items = []
        for tid in sorted(catalog.list_template_ids()):
            content = catalog.get_template(tid) or ""
            items.append(
                {
                    "id": tid,
                    "shell": "powershell" if tid.startswith("ps_") else "cmd",
                    "line_count": len(content.splitlines()),
                    "preview": "\n".join(content.splitlines()[:8]),
                }
            )
        return items

    @app.get("/v1/templates/{template_id}")
    async def get_template(
        template_id: str, _: str = Depends(verify_api_key)
    ) -> dict:
        content = catalog.get_template(template_id)
        if content is None:
            raise HTTPException(status_code=404, detail="Template not found")
        return {"id": template_id, "content": content}

    @app.get("/v1/policy_files/{policy_id}")
    async def get_policy_file(
        policy_id: str, _: str = Depends(verify_api_key)
    ) -> dict:
        policy = catalog.get_policy(policy_id)
        content = ""
        for std in STANDARDS.values():
            path = policies_dir / std["dir"] / f"{policy_id}.yaml"
            if path.exists():
                content = path.read_text(encoding="utf-8")
                break
        if not policy and not content:
            raise HTTPException(status_code=404, detail="Policy not found")
        return {
            "id": policy_id,
            "content": content,
            "policy": policy,
        }

    return app
