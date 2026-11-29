"""Negative security tests for Milestone 1 (Brief Part II §6, Part VII 12-13).

Runnable offline. The frontend assertions are source-level regression checks so
they work without `npm install`; they encode the exact defects that produced the
pre-auth cross-tenant admin path.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FE = REPO / "frontend" / "src"



def _code_only(path: Path) -> str:
    """Source with comments stripped.

    Brief Part II §11 requires that harmless mentions in comments do not create
    false rejections. These tests must hold themselves to the same standard: the
    security rationale comments legitimately name the defect they fixed.
    """
    src = re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
    return "\n".join(
        line for line in src.splitlines() if not line.lstrip().startswith("//")
    )


# --------------------------------------------------------------------------
# Frontend: the three links of the exploit chain
# --------------------------------------------------------------------------

def test_middleware_does_not_make_all_api_routes_public() -> None:
    src = _code_only(FE / "middleware.ts")
    public_block = src[: src.index("export function middleware")]
    assert '"/api/"' not in public_block, (
        'middleware listed "/api/" as public and matched it with startsWith(), '
        "exposing every proxy route anonymously."
    )
    assert "/api/auth/login" in public_block, "login must remain reachable"


def test_middleware_returns_401_for_unauthenticated_api_calls() -> None:
    src = (FE / "middleware.ts").read_text()
    assert "401" in src and 'pathname.startsWith("/api/")' in src, (
        "unauthenticated API calls must fail with 401, not redirect to HTML login"
    )


def test_backend_proxy_never_injects_admin_api_key() -> None:
    src = _code_only(FE / "app/api/backend/[...path]/route.ts")
    assert "BACKEND_API_KEY" not in src, (
        "proxy injected an admin credential into user-originated traffic; backend "
        "require_org_key accepts the admin key for ANY org_id."
    )
    assert '"X-Api-Key"' not in src, "proxy must not set X-Api-Key at all"


def test_backend_proxy_authenticates_server_side() -> None:
    src = (FE / "app/api/backend/[...path]/route.ts").read_text()
    assert "verifySession" in src, "proxy must verify the session signature"
    assert "401" in src, "proxy must reject unauthenticated requests"


def test_proxies_enforce_csrf_and_role() -> None:
    for rel in ["app/api/backend/[...path]/route.ts", "app/api/gateway/[...path]/route.ts"]:
        src = _code_only(FE / rel)
        assert "sameOrigin" in src, f"{rel} missing CSRF same-origin check"
        assert "canMutate" in src, f"{rel} missing role gate on mutations"


def test_no_service_credential_is_exposed_to_the_browser() -> None:
    """NEXT_PUBLIC_* is inlined into the client bundle by Next.js."""
    offenders = []
    for path in FE.rglob("*.ts*"):
        for i, line in enumerate(path.read_text().splitlines(), 1):
            if line.lstrip().startswith(("//", "*", "/*")):
                continue  # explanatory comments are fine
            if re.search(r"NEXT_PUBLIC_\w*(API_KEY|SECRET|TOKEN|PASSWORD)", line):
                offenders.append(f"{path.relative_to(FE)}:{i}")
            if "dev-gateway-key" in line:
                offenders.append(f"{path.relative_to(FE)}:{i} (well-known default key)")
    assert not offenders, f"browser-visible credential(s): {offenders}"


def test_gateway_proxy_does_not_forward_caller_supplied_credentials() -> None:
    src = _code_only(FE / "app/api/gateway/[...path]/route.ts")
    pass_through = re.search(r"SAFE_PASS_THROUGH\s*=\s*\[(.*?)\]", src, re.S)
    assert pass_through, "expected an explicit pass-through allowlist"
    listed = pass_through.group(1)
    for forbidden in ["x-llm-api-key", "x-gemini-api-key", "x-org-api-key"]:
        assert forbidden not in listed, (
            f"{forbidden} forwarded from the caller — lets a browser supply its own "
            "org identity or provider credential"
        )


def test_authority_cookies_are_not_client_writable() -> None:
    src = (FE / "app/api/auth/login/route.ts").read_text()
    assert "httpOnly: true" in src
    # org_id/role must not be set as readable cookies any more
    assert not re.search(r'cookies\.set\("(org_id|role)",[^)]*sameSite: "lax", path', src), (
        "org_id/role were client-writable and trusted for tenant selection"
    )
    assert 'sameSite: "strict"' in src, "session cookie must be SameSite=strict"
    assert "secure" in src, "session cookie must set Secure in production"


def test_client_org_id_does_not_trust_a_cookie() -> None:
    src = (FE / "lib/api.ts").read_text()
    fn = src[src.index("export function clientOrgId"):]
    fn = fn[: fn.index("\n}")]
    assert "document.cookie" not in fn, (
        "clientOrgId read a client-writable cookie to select a tenant"
    )


# --------------------------------------------------------------------------
# Backend: fail-closed production startup
# --------------------------------------------------------------------------

def _boot(env: dict[str, str]) -> subprocess.CompletedProcess:
    full = {**os.environ, **env, "PYTHONPATH": str(REPO / "backend")}
    return subprocess.run(
        [sys.executable, "-c", "import app.config as c; print('STARTED', c.IS_PRODUCTION)"],
        capture_output=True, text=True, env=full, cwd=REPO,
    )


@pytest.mark.parametrize(
    "env,reason",
    [
        ({}, "ADMIN_API_KEY unset"),
        ({"ADMIN_API_KEY": "k" * 30, "ADMIN_PASSWORD": "p" * 20}, "SECRET_KEY default"),
        (
            {
                "ADMIN_API_KEY": "k" * 30,
                "ADMIN_PASSWORD": "p" * 20,
                "SECRET_KEY": "s" * 40,
                "GATEWAY_API_KEY": "dev-gateway-key",
            },
            "insecure gateway key",
        ),
    ],
)
def test_production_refuses_to_start_with_unsafe_config(env, reason) -> None:
    res = _boot({"APP_ENV": "production", **env})
    assert res.returncode != 0, f"production started despite: {reason}\n{res.stdout}"
    assert "Refusing to start in production" in res.stderr, res.stderr


def test_production_starts_when_fully_configured() -> None:
    res = _boot({
        "APP_ENV": "production",
        "ADMIN_API_KEY": "k" * 30,
        "ADMIN_PASSWORD": "p" * 20,
        "SECRET_KEY": "s" * 40,
        "GATEWAY_API_KEY": "g" * 30,
        "ENROLLMENT_TOKEN": "e" * 30,
    })
    assert res.returncode == 0, res.stderr
    assert "STARTED True" in res.stdout


def test_development_still_boots_without_configuration() -> None:
    res = _boot({"APP_ENV": "development"})
    assert res.returncode == 0, res.stderr
    assert "STARTED False" in res.stdout


def test_admin_key_is_never_logged_in_full() -> None:
    src = (REPO / "backend/app/main.py").read_text()
    assert "settings.admin_api_key," not in src, "admin key interpolated into a log line"
    assert "hashlib.sha256" in src, "expected a fingerprint instead of the key"


def test_production_refuses_to_disable_ast_admission() -> None:
    """The lexical gate alone admits `netsh ... state off`; AST is mandatory."""
    res = _boot({
        "APP_ENV": "production",
        "ADMIN_API_KEY": "k" * 30, "ADMIN_PASSWORD": "p" * 20,
        "SECRET_KEY": "s" * 40, "GATEWAY_API_KEY": "g" * 30,
        "ENROLLMENT_TOKEN": "e" * 30,
        "REQUIRE_AST_ADMISSION": "false",
    })
    assert res.returncode != 0, "production started with AST admission disabled"
    assert "REQUIRE_AST_ADMISSION" in res.stderr
