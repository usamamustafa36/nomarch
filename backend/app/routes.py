"""FastAPI route handlers."""

from __future__ import annotations

import functools
import hashlib
import io
import ipaddress
import os
import tarfile
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from compliance_shared.models import (
    AgentHeartbeat,
    AgentRegistration,
    ComplianceRun,
    PolicyAssignment,
    ShellType,
)
from compliance_shared.timeutil import utcnow

from app.audit import audit
from app.auth import bearer_payload
from app.config import settings
from app.database import (
    Agent,
    AuditLog,
    ComplianceRunRecord,
    CustomStandard,
    CustomStandardMember,
    Organization,
    PolicyAssignmentRecord,
    PolicyDefinition,
    RemediationJobRecord,
    RepairAttempt,
    SessionLocal,
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def require_org_key(
    org_id: str,
    db: Session = Depends(get_db),
    x_api_key: str = Header(default="", alias="X-Api-Key"),
    authorization: str = Header(default=""),
) -> str:
    """Accept the org's own API key, the admin key, or a matching user JWT."""
    if x_api_key and x_api_key == settings.admin_api_key:
        return x_api_key
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org and x_api_key and x_api_key == org.api_key:
        return x_api_key
    payload = bearer_payload(authorization)
    if payload and (
        payload.get("role") == "superadmin" or payload.get("org_id") == org_id
    ):
        return str(payload.get("email"))
    raise HTTPException(status_code=401, detail="Invalid or missing API key")


def _effective_status(agent: Agent) -> str:
    """Stored status is only trusted while the agent heartbeats recently."""
    if not agent.last_seen_at:
        return "offline"
    age = (utcnow() - agent.last_seen_at).total_seconds()
    if age > settings.agent_offline_after_seconds:
        return "offline"
    return agent.status


# Open routes (enrollment-token guarded) vs org routes (API-key guarded)
router = APIRouter()
org_router = APIRouter(dependencies=[Depends(require_org_key)])


class AssignPolicyRequest(BaseModel):
    policy_id: str
    agent_id: str | None = None
    agent_tags: list[str] = []


class AssignStandardRequest(BaseModel):
    standard: str
    agent_id: str | None = None
    agent_tags: list[str] = []
    policy_ids: list[str] | None = None  # optional subset; defaults to all in the standard


class CreateCustomStandardRequest(BaseModel):
    name: str
    description: str = ""
    based_on: str | None = None  # seed members from this built-in standard
    policy_ids: list[str] | None = None  # or seed from an explicit set of policies


class UpdateCustomStandardRequest(BaseModel):
    name: str | None = None
    description: str | None = None


class MembersRequest(BaseModel):
    policy_ids: list[str]


class ClonePolicyRequest(BaseModel):
    source_policy_id: str
    name: str | None = None
    criteria: dict | None = None  # threshold/toggle overrides
    schedule_cron: str | None = None


class AuthorPolicyRequest(BaseModel):
    name: str
    description: str = ""
    template_id: str  # probe script the gateway serves (existing or newly generated)
    criteria: dict = {}
    control_ids: list[str] = []
    standard: str | None = None
    shell_preference: str = "powershell"
    schedule_cron: str | None = None


class AssignCustomStandardRequest(BaseModel):
    custom_standard_id: str
    agent_id: str | None = None
    agent_tags: list[str] = []


class CreateRemediationRequest(BaseModel):
    finding_id: str
    action_id: str
    agent_id: str
    run_id: str | None = None
    approved_by: str | None = None


class RemediationStatusUpdate(BaseModel):
    status: str  # running | completed | failed
    exit_code: int | None = None
    output: str | None = None
    error_message: str | None = None


def _is_private_host(host: str) -> bool:
    if not host or host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # real hostname — treat as intentionally public
    return ip.is_private or ip.is_loopback or ip.is_unspecified


def _client_ip(request: Request) -> str | None:
    """The agent's source IP. Honors X-Forwarded-For when behind a proxy."""
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else None


def _request_host(request: Request) -> str:
    """The host:port the client actually reached us on — honoring a reverse
    proxy's X-Forwarded-Host, else the Host header. Includes the port the
    client used (e.g. '203.0.113.5:8000')."""
    h = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
        or ""
    )
    return h.split(",")[0].strip()


def _request_scheme(request: Request) -> str:
    return (
        request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    ).split(",")[0].strip()


def _public_base_url(request: Request) -> str:
    """The server URL to advertise to agents/installers.

    An explicitly-configured public URL (a real domain / TLS on a VPS, set via
    PUBLIC_API_URL) is authoritative and returned verbatim. Otherwise we take the
    hostname the client reached us on and apply the API's own scheme/port — so a
    fresh deploy on any new host/IP self-configures with no env changes, and every
    generated artifact (install.ps1, install.bat, one-liner, enrollment details)
    points at it. Only the hostname is borrowed from the request: the browser may
    have reached the frontend on a different port (e.g. :3000) than the API."""
    configured = (settings.public_api_url or "").rstrip("/")
    parsed = urlparse(configured)
    if configured and not _is_private_host(parsed.hostname or ""):
        return configured
    fwd = _request_host(request)
    hostname = fwd.rsplit(":", 1)[0].strip("[]") if fwd else ""
    if not hostname:
        return configured or "http://localhost:8000"
    scheme = parsed.scheme or _request_scheme(request)
    port = parsed.port or (443 if scheme == "https" else 8000)
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if (scheme, port) not in (("http", 80), ("https", 443)):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def _agent_gateway_url(request: Request, configured: str) -> str:
    """Gateway URL handed to agents at registration.

    An explicitly configured public URL (VPS behind TLS, e.g.
    https://gw.example.com) is returned verbatim. For localhost/LAN setups the
    gateway runs alongside the backend, so return it at the host the agent
    actually reached us on — agents then auto-configure on any network without
    editing config files."""
    if not _is_private_host(urlparse(configured or "").hostname or ""):
        return configured

    # Host the client reached us on (behind a proxy: X-Forwarded-Host), minus
    # any port — we re-apply the gateway's own port below.
    host = _request_host(request).rsplit(":", 1)[0] if _request_host(request) else request.url.hostname
    host = host.strip("[]") if host else host
    if not host:
        return configured
    parsed = urlparse(configured or "")
    scheme = parsed.scheme or "http"
    port = parsed.port or (443 if scheme == "https" else 8100)
    if ":" in host:  # bare IPv6 address
        host = f"[{host}]"
    if (scheme, port) in (("http", 80), ("https", 443)):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


@router.post("/agents/register")
def register_agent(
    body: AgentRegistration, request: Request, db: Session = Depends(get_db)
) -> dict:
    org = (
        db.query(Organization)
        .filter(Organization.enrollment_token == body.enrollment_token)
        .first()
    )
    if not org:
        raise HTTPException(status_code=401, detail="Invalid enrollment token")

    agent = None
    if body.machine_id:
        agent = (
            db.query(Agent)
            .filter(Agent.org_id == org.id, Agent.machine_id == body.machine_id)
            .order_by(Agent.last_seen_at.desc())
            .first()
        )
    if not agent:
        # Legacy fallback for agents registered before machine_id existed
        agent = (
            db.query(Agent)
            .filter(Agent.org_id == org.id, Agent.hostname.ilike(body.hostname))
            .order_by(Agent.last_seen_at.desc())
            .first()
        )

    client_ip = _client_ip(request)
    if agent:
        agent.machine_id = body.machine_id or agent.machine_id
        agent.hostname = body.hostname
        agent.os_version = body.os_version
        agent.os_build = body.os_build
        agent.version = body.agent_version
        agent.status = "online"
        agent.ip_address = client_ip
        agent.last_seen_at = utcnow()
    else:
        agent = Agent(
            org_id=org.id,
            machine_id=body.machine_id,
            hostname=body.hostname,
            os_version=body.os_version,
            os_build=body.os_build,
            version=body.agent_version,
            status="online",
            ip_address=client_ip,
            last_seen_at=utcnow(),
        )
        db.add(agent)

    db.commit()
    db.refresh(agent)

    return {
        "agent_id": agent.id,
        "org_id": org.id,
        "api_key": org.api_key,
        "gateway_url": _agent_gateway_url(request, org.gateway_url),
        "gateway_api_key": org.gateway_api_key,
        "mtls_cert": None,
        "message": "Agent registered successfully",
    }


# --- Zero-touch install: one-line bootstrap + agent package --------------------

def _pkg_filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    name = info.name
    if "__pycache__" in name or name.endswith((".pyc", ".pyo")) or ".egg-info" in name:
        return None
    return info


@functools.lru_cache(maxsize=1)
def _agent_bundle() -> bytes:
    """Tar.gz of the agent + shared source, laid out so that after extraction
    PYTHONPATH=<dir>/agent;<dir>/shared resolves both packages."""
    repo = Path(__file__).resolve().parents[2]
    members = [
        "agent/main.py",
        "agent/agent",
        "agent/pyproject.toml",
        "shared/compliance_shared",
        "shared/pyproject.toml",
    ]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in members:
            p = repo / rel
            if p.exists():
                tar.add(p, arcname=rel, filter=_pkg_filter)
    return buf.getvalue()


@router.get("/agent-package.tar.gz")
def agent_package() -> Response:
    return Response(content=_agent_bundle(), media_type="application/gzip")


_INSTALL_PS1 = r"""# NOMARCH compliance agent — zero-touch installer.
# Installs a persistent agent that runs as a SYSTEM scheduled task (survives
# reboots). Run in an elevated PowerShell, or push it to many PCs via GPO /
# Intune / Invoke-Command (see the dashboard "Add an agent" panel).
$ErrorActionPreference = 'Stop'
$Server   = '__SERVER__'
$Token    = '__TOKEN__'
$GwUrl    = '__GWURL__'
$GwKey    = '__GWKEY__'
$Interval = __INTERVAL__
$Dir = "$env:ProgramData\NomarchAgent"

Write-Host "== NOMARCH agent -> $Dir =="
New-Item -ItemType Directory -Force -Path $Dir | Out-Null

function Get-Py {
  $c = (Get-Command python -ErrorAction SilentlyContinue).Source
  if ($c) { return $c }
  # Elevated / SYSTEM contexts don't see per-user PATH — probe common install dirs
  # (incl. any user's per-user Python) so we find an existing interpreter.
  $globs = @(
    "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe",
    "$env:ProgramFiles\Python3*\python.exe",
    "${env:ProgramFiles(x86)}\Python3*\python.exe",
    "C:\Python3*\python.exe",
    "C:\Users\*\AppData\Local\Programs\Python\Python3*\python.exe"
  )
  foreach ($g in $globs) {
    $hit = Get-ChildItem $g -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($hit) { return $hit.FullName }
  }
  return $null
}
if (-not (Get-Py)) {
  Write-Host "Python not found - installing machine-wide via winget..."
  try {
    winget install -e --id Python.Python.3.12 --scope machine --silent --accept-source-agreements --accept-package-agreements | Out-Null
  } catch {}
  $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
}
$py = Get-Py
if (-not $py) { throw "Python 3.10+ is required and could not be installed automatically. Install it, then re-run." }

Write-Host "Downloading agent package..."
Invoke-WebRequest -UseBasicParsing "$Server/v1/agent-package.tar.gz" -OutFile "$Dir\agent.tgz"
tar -xzf "$Dir\agent.tgz" -C $Dir
Remove-Item "$Dir\agent.tgz" -Force

Write-Host "Installing dependencies..."
& $py -m pip install --quiet --disable-pip-version-check --target "$Dir\libs" httpx croniter pydantic pydantic-settings | Out-Null

$cfg = @{ api_url = $Server; gateway_url = $GwUrl; gateway_api_key = $GwKey; enrollment_token = $Token; poll_interval_seconds = $Interval } | ConvertTo-Json
[System.IO.File]::WriteAllText("$Dir\agent.json", $cfg, (New-Object System.Text.UTF8Encoding $false))

$runner = "@echo off`r`nset PYTHONPATH=$Dir\libs;$Dir\agent;$Dir\shared`r`ncd /d ""$Dir""`r`n""$py"" -m agent.main`r`n"
Set-Content "$Dir\run-agent.cmd" $runner -Encoding ASCII

$action    = New-ScheduledTaskAction -Execute "$Dir\run-agent.cmd"
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$set       = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'NomarchAgent' -Action $action -Trigger $trigger -Principal $principal -Settings $set -Force | Out-Null
Start-ScheduledTask -TaskName 'NomarchAgent'

Write-Host "== Done. Agent 'NomarchAgent' is running and will re-launch on every boot. =="
"""


@router.get("/install.ps1")
def install_script(
    token: str, request: Request, db: Session = Depends(get_db)
) -> PlainTextResponse:
    """A ready-to-run PowerShell installer, personalized for the org that owns
    `token`. `irm <server>/v1/install.ps1?token=... | iex` installs a persistent
    agent. Open by design — the enrollment token is the credential."""
    org = (
        db.query(Organization)
        .filter(Organization.enrollment_token == token)
        .first()
    )
    if not org:
        raise HTTPException(status_code=404, detail="Invalid enrollment token")
    script = (
        _INSTALL_PS1.replace("__SERVER__", _public_base_url(request))
        .replace("__TOKEN__", token)
        .replace("__GWURL__", org.gateway_url or settings.gateway_url)
        .replace("__GWKEY__", org.gateway_api_key)
        .replace("__INTERVAL__", str(settings.agent_default_poll_seconds))
    )
    return PlainTextResponse(script, media_type="text/plain")


_INSTALL_BAT = r""":: NOMARCH Agent Setup — double-click to install.
@echo off
title NOMARCH Agent Setup
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting administrator permission...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo ==================================================
echo    Installing the NOMARCH compliance agent...
echo ==================================================
echo.
set "WI=%TEMP%\nomarch-install.ps1"
:: Download the installer to a file and run it as a file (never pipe to iex —
:: antivirus/AMSI blocks download-execute cradles).
powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing '__SERVER__/v1/install.ps1?token=__TOKEN__' -OutFile $env:WI } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }"
if not exist "%WI%" ( echo Could not download the installer. Check the server address. & pause & exit /b 1 )
powershell -NoProfile -ExecutionPolicy Bypass -File "%WI%"
del "%WI%" >nul 2>&1
echo.
echo    Setup finished. This PC will appear in your NOMARCH dashboard shortly.
echo.
pause
"""


@router.get("/install.bat")
def install_bat(token: str, request: Request, db: Session = Depends(get_db)) -> Response:
    """A double-click .bat setup file (self-elevating) for non-technical users:
    it UAC-prompts, then runs the personalized installer. Downloads as a file."""
    org = (
        db.query(Organization)
        .filter(Organization.enrollment_token == token)
        .first()
    )
    if not org:
        raise HTTPException(status_code=404, detail="Invalid enrollment token")
    bat = _INSTALL_BAT.replace("__SERVER__", _public_base_url(request)).replace("__TOKEN__", token)
    # CRLF line endings so it runs correctly on Windows.
    bat = bat.replace("\n", "\r\n")
    return Response(
        content=bat,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="NOMARCH-Agent-Setup.bat"'},
    )


@router.get("/NomarchAgentSetup.exe")
def setup_exe() -> Response:
    """Prebuilt double-click setup wizard (ps2exe, admin-manifested). Prompts for
    the enrollment token, then runs the installer. Generic to this deployment."""
    from fastapi.responses import FileResponse

    exe = Path(__file__).resolve().parent / "assets" / "NomarchAgentSetup.exe"
    if not exe.exists():
        raise HTTPException(status_code=404, detail="Setup EXE not built for this deployment")
    return FileResponse(
        exe,
        media_type="application/vnd.microsoft.portable-executable",
        filename="NomarchAgentSetup.exe",
    )


@router.post("/agents/{agent_id}/heartbeat")
def agent_heartbeat(
    agent_id: str,
    body: AgentHeartbeat,
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: str = Header(default="", alias="X-Api-Key"),
) -> dict:
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    if x_api_key != settings.admin_api_key:
        org = db.query(Organization).filter(Organization.id == agent.org_id).first()
        if not org or x_api_key != org.api_key:
            raise HTTPException(status_code=401, detail="Invalid or missing API key")

    agent.status = body.status
    agent.version = body.version
    agent.os_build = body.os_build
    agent.ip_address = _client_ip(request)
    agent.last_seen_at = utcnow()
    db.commit()
    return {"status": "ok"}


@org_router.get("/orgs/{org_id}/enrollment")
def get_enrollment(org_id: str, request: Request, db: Session = Depends(get_db)) -> dict:
    """The credentials an org admin needs to enroll an agent for THIS org: the
    enrollment token, the org's gateway key, and the server URLs. Org-scoped, so
    each admin only ever sees their own org's enrollment material."""
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {
        "org_id": org.id,
        "org_name": org.name,
        "api_url": _public_base_url(request),
        "gateway_url": _agent_gateway_url(request, org.gateway_url or settings.gateway_url),
        "gateway_api_key": org.gateway_api_key,
        "enrollment_token": org.enrollment_token,
    }


@org_router.get("/orgs/{org_id}/agents")
def list_agents(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    agents = (
        db.query(Agent)
        .filter(Agent.org_id == org_id)
        .order_by(Agent.last_seen_at.desc())
        .all()
    )
    seen: set[str] = set()
    unique: list[Agent] = []
    for a in agents:
        key = a.machine_id or a.hostname.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(a)

    return [
        {
            "id": a.id,
            "org_id": a.org_id,
            "hostname": a.hostname,
            "os_version": a.os_version,
            "os_build": a.os_build,
            "version": a.version,
            "status": _effective_status(a),
            "ip_address": a.ip_address,
            "tags": a.tags or [],
            "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
        }
        for a in unique
    ]


@org_router.get("/orgs/{org_id}/agents/{agent_id}/assignments")
def get_agent_assignments(
    org_id: str, agent_id: str, db: Session = Depends(get_db)
) -> list[PolicyAssignment]:
    agent = db.query(Agent).filter(Agent.id == agent_id, Agent.org_id == org_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    assignments = (
        db.query(PolicyAssignmentRecord)
        .filter(
            PolicyAssignmentRecord.org_id == org_id,
            PolicyAssignmentRecord.active.is_(True),
        )
        .all()
    )

    result: list[PolicyAssignment] = []
    for rec in assignments:
        if rec.agent_id and rec.agent_id != agent_id:
            continue
        if rec.agent_tags and not set(rec.agent_tags).intersection(set(agent.tags or [])):
            if rec.agent_id is None and rec.agent_tags:
                continue

        policy = db.query(PolicyDefinition).filter(PolicyDefinition.id == rec.policy_id).first()
        if not policy:
            continue

        result.append(
            PolicyAssignment(
                id=uuid.UUID(rec.id),
                org_id=org_id,
                agent_id=agent_id,
                policy_id=policy.id,
                policy_version=policy.version,
                policy_name=policy.name,
                policy_description=policy.description,
                control_ids=policy.control_ids or [],
                standard=policy.standard,
                shell_preference=ShellType(policy.shell_preference),
                schedule_cron=policy.schedule_cron,
                checksum=policy.checksum,
                metadata={"criteria": policy.criteria},
            )
        )

    return result


@org_router.get("/orgs/{org_id}/standards")
def list_standards(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    # Built-in library only (owner_org_id IS NULL). An org's own cloned/authored
    # checks live under its custom standards, not the shipped-standard browser.
    policies = (
        db.query(PolicyDefinition).filter(PolicyDefinition.owner_org_id.is_(None)).all()
    )
    standards: dict[str, list] = {}
    for p in policies:
        standards.setdefault(p.standard, []).append(
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "control_ids": p.control_ids,
                "version": p.version,
            }
        )
    return [{"standard": k, "policies": v} for k, v in standards.items()]


@org_router.post("/orgs/{org_id}/policies/reload")
def reload_policies_from_disk(org_id: str, db: Session = Depends(get_db)) -> dict:
    """Scan every standard directory under policies/ and upsert new policy files."""
    from app.policy_loader import reload_policies

    result = reload_policies(db)
    audit(
        db,
        action="policies_reloaded",
        org_id=org_id,
        detail={"total": result["total"], "created": result["created"]},
    )
    return result


@org_router.get("/orgs/{org_id}/policies")
def list_policies(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    policies = db.query(PolicyDefinition).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "description": p.description,
            "standard": p.standard,
            "control_ids": p.control_ids,
            "version": p.version,
            "shell_preference": p.shell_preference,
            "schedule_cron": p.schedule_cron,
            "criteria": p.criteria,
        }
        for p in policies
    ]


@org_router.post("/orgs/{org_id}/assignments")
def assign_policy(
    org_id: str, body: AssignPolicyRequest, db: Session = Depends(get_db)
) -> dict:
    policy = db.query(PolicyDefinition).filter(PolicyDefinition.id == body.policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    if body.agent_id:
        agent = (
            db.query(Agent)
            .filter(Agent.id == body.agent_id, Agent.org_id == org_id)
            .first()
        )
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")

    rec = PolicyAssignmentRecord(
        org_id=org_id,
        policy_id=body.policy_id,
        agent_id=body.agent_id,
        agent_tags=body.agent_tags,
        active=True,
    )
    db.add(rec)
    db.commit()
    return {"assignment_id": rec.id, "status": "assigned"}


@org_router.post("/orgs/{org_id}/assignments/by-standard")
def assign_standard(
    org_id: str, body: AssignStandardRequest, db: Session = Depends(get_db)
) -> dict:
    """Assign every policy of a standard (or a chosen subset) to an agent/tags in one call."""
    if body.agent_id:
        agent = (
            db.query(Agent)
            .filter(Agent.id == body.agent_id, Agent.org_id == org_id)
            .first()
        )
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")

    # Match the stored `standard` value (what /standards groups by). Also accept
    # a loosened form so "ISO27001" matches "ISO27001" and "NIST" matches
    # "NIST-800-53" without coupling the backend to the gateway registry.
    def _norm(s: str) -> str:
        return "".join(c for c in s.upper() if c.isalnum())

    target = _norm(body.standard)
    query = db.query(PolicyDefinition).filter(PolicyDefinition.owner_org_id.is_(None))
    if body.policy_ids:
        query = query.filter(PolicyDefinition.id.in_(body.policy_ids))
    policies = [
        p
        for p in query.all()
        if _norm(p.standard).startswith(target) or target.startswith(_norm(p.standard))
    ]
    if not policies:
        raise HTTPException(status_code=404, detail=f"No policies found for standard {body.standard}")
    normalized = policies[0].standard

    # Replace any prior assignment for these policies on this exact target so
    # re-deploying a standard doesn't stack duplicates.
    assignment_ids: list[str] = []
    for policy in policies:
        existing = (
            db.query(PolicyAssignmentRecord)
            .filter(
                PolicyAssignmentRecord.org_id == org_id,
                PolicyAssignmentRecord.policy_id == policy.id,
                PolicyAssignmentRecord.agent_id == body.agent_id,
                PolicyAssignmentRecord.active.is_(True),
            )
            .first()
        )
        if existing:
            assignment_ids.append(existing.id)
            continue
        rec = PolicyAssignmentRecord(
            org_id=org_id,
            policy_id=policy.id,
            agent_id=body.agent_id,
            agent_tags=body.agent_tags,
            active=True,
        )
        db.add(rec)
        db.flush()
        assignment_ids.append(rec.id)
    db.commit()
    audit(
        db,
        action="standard_assigned",
        org_id=org_id,
        detail={
            "standard": normalized,
            "agent_id": body.agent_id,
            "policy_count": len(policies),
        },
    )
    return {
        "standard": normalized,
        "assigned": len(assignment_ids),
        "policy_ids": [p.id for p in policies],
    }


# ---------------------------------------------------------------------------
# Custom standards: org-defined baselines (saved subsets, clones, authored)
# ---------------------------------------------------------------------------


def _get_custom_standard(db: Session, org_id: str, cs_id: str) -> CustomStandard:
    cs = (
        db.query(CustomStandard)
        .filter(CustomStandard.id == cs_id, CustomStandard.org_id == org_id)
        .first()
    )
    if not cs:
        raise HTTPException(status_code=404, detail="Custom standard not found")
    return cs


def _visible_policies(db: Session, org_id: str, policy_ids: list[str]) -> list[PolicyDefinition]:
    """Resolve ids to policies this org may use: built-ins or its own custom ones."""
    found = (
        db.query(PolicyDefinition)
        .filter(PolicyDefinition.id.in_(policy_ids))
        .filter(
            (PolicyDefinition.owner_org_id.is_(None))
            | (PolicyDefinition.owner_org_id == org_id)
        )
        .all()
    )
    by_id = {p.id: p for p in found}
    missing = [pid for pid in policy_ids if pid not in by_id]
    if missing:
        raise HTTPException(
            status_code=404, detail=f"Unknown or not-permitted policies: {', '.join(missing)}"
        )
    return [by_id[pid] for pid in policy_ids]


def _custom_standard_dict(db: Session, cs: CustomStandard, *, detail: bool = False) -> dict:
    member_ids = [m.policy_id for m in cs.members]
    out = {
        "id": cs.id,
        "name": cs.name,
        "description": cs.description,
        "based_on": cs.based_on,
        "policy_count": len(member_ids),
        "created_at": cs.created_at.isoformat(),
    }
    if detail:
        policies = (
            db.query(PolicyDefinition).filter(PolicyDefinition.id.in_(member_ids)).all()
            if member_ids
            else []
        )
        out["policies"] = [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "standard": p.standard,
                "control_ids": p.control_ids,
                "criteria": p.criteria,
                "version": p.version,
                "custom": p.owner_org_id is not None,
            }
            for p in policies
        ]
    return out


@org_router.get("/orgs/{org_id}/custom-standards")
def list_custom_standards(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    rows = (
        db.query(CustomStandard)
        .filter(CustomStandard.org_id == org_id)
        .order_by(CustomStandard.created_at.desc())
        .all()
    )
    return [_custom_standard_dict(db, cs) for cs in rows]


@org_router.get("/orgs/{org_id}/custom-standards/{cs_id}")
def get_custom_standard(org_id: str, cs_id: str, db: Session = Depends(get_db)) -> dict:
    cs = _get_custom_standard(db, org_id, cs_id)
    return _custom_standard_dict(db, cs, detail=True)


@org_router.post("/orgs/{org_id}/custom-standards")
def create_custom_standard(
    org_id: str, body: CreateCustomStandardRequest, db: Session = Depends(get_db)
) -> dict:
    cs = CustomStandard(
        org_id=org_id,
        name=body.name,
        description=body.description,
        based_on=body.based_on,
    )
    db.add(cs)
    db.flush()

    # Seed members: explicit policy_ids win; else all built-ins of `based_on`.
    seed_ids: list[str] = []
    if body.policy_ids:
        seed_ids = [p.id for p in _visible_policies(db, org_id, body.policy_ids)]
    elif body.based_on:
        norm = "".join(c for c in body.based_on.upper() if c.isalnum())
        seed_ids = [
            p.id
            for p in db.query(PolicyDefinition)
            .filter(PolicyDefinition.owner_org_id.is_(None))
            .all()
            if "".join(c for c in p.standard.upper() if c.isalnum()).startswith(norm)
            or norm.startswith("".join(c for c in p.standard.upper() if c.isalnum()))
        ]
    for pid in seed_ids:
        db.add(CustomStandardMember(custom_standard_id=cs.id, policy_id=pid))
    db.commit()
    audit(
        db,
        action="custom_standard_created",
        org_id=org_id,
        detail={"id": cs.id, "name": cs.name, "seeded": len(seed_ids)},
    )
    return _custom_standard_dict(db, cs, detail=True)


@org_router.patch("/orgs/{org_id}/custom-standards/{cs_id}")
def update_custom_standard(
    org_id: str, cs_id: str, body: UpdateCustomStandardRequest, db: Session = Depends(get_db)
) -> dict:
    cs = _get_custom_standard(db, org_id, cs_id)
    if body.name is not None:
        cs.name = body.name
    if body.description is not None:
        cs.description = body.description
    db.commit()
    return _custom_standard_dict(db, cs, detail=True)


@org_router.delete("/orgs/{org_id}/custom-standards/{cs_id}")
def delete_custom_standard(org_id: str, cs_id: str, db: Session = Depends(get_db)) -> dict:
    cs = _get_custom_standard(db, org_id, cs_id)
    db.delete(cs)
    db.commit()
    audit(db, action="custom_standard_deleted", org_id=org_id, detail={"id": cs_id})
    return {"deleted": cs_id}


@org_router.post("/orgs/{org_id}/custom-standards/{cs_id}/members")
def add_members(
    org_id: str, cs_id: str, body: MembersRequest, db: Session = Depends(get_db)
) -> dict:
    cs = _get_custom_standard(db, org_id, cs_id)
    _visible_policies(db, org_id, body.policy_ids)  # validate ownership
    existing = {m.policy_id for m in cs.members}
    added = 0
    for pid in body.policy_ids:
        if pid in existing:
            continue
        db.add(CustomStandardMember(custom_standard_id=cs.id, policy_id=pid))
        added += 1
    db.commit()
    return _custom_standard_dict(db, cs, detail=True)


@org_router.delete("/orgs/{org_id}/custom-standards/{cs_id}/members/{policy_id}")
def remove_member(
    org_id: str, cs_id: str, policy_id: str, db: Session = Depends(get_db)
) -> dict:
    cs = _get_custom_standard(db, org_id, cs_id)
    member = (
        db.query(CustomStandardMember)
        .filter(
            CustomStandardMember.custom_standard_id == cs.id,
            CustomStandardMember.policy_id == policy_id,
        )
        .first()
    )
    if member:
        db.delete(member)
        db.commit()
    return _custom_standard_dict(db, cs, detail=True)


@org_router.post("/orgs/{org_id}/custom-standards/{cs_id}/clone")
def clone_policy_into_standard(
    org_id: str, cs_id: str, body: ClonePolicyRequest, db: Session = Depends(get_db)
) -> dict:
    """Level 2: copy a built-in check into an org-owned policy with tweaks."""
    from app.custom_standards import (
        custom_policy_id,
        find_builtin_policy_data,
        reload_gateway_catalog,
        write_custom_policy,
    )
    from app.policy_loader import reload_policies

    cs = _get_custom_standard(db, org_id, cs_id)
    source = find_builtin_policy_data(body.source_policy_id)
    if not source:
        raise HTTPException(status_code=404, detail="Source policy not found on disk")

    new_id = custom_policy_id(org_id, body.name or body.source_policy_id)
    data = dict(source)
    data["id"] = new_id
    data["owner_org_id"] = org_id
    data["name"] = body.name or f"{source.get('name', body.source_policy_id)} (custom)"
    if body.criteria:
        data["criteria"] = {**source.get("criteria", {}), **body.criteria}
    if body.schedule_cron is not None:
        data["schedule_cron"] = body.schedule_cron

    write_custom_policy(org_id, data)
    reload_policies(db)  # upsert into backend DB (owner_org_id tagged)
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org:
        reload_gateway_catalog(org)  # so gateway can resolve the probe

    if not db.query(CustomStandardMember).filter(
        CustomStandardMember.custom_standard_id == cs.id,
        CustomStandardMember.policy_id == new_id,
    ).first():
        db.add(CustomStandardMember(custom_standard_id=cs.id, policy_id=new_id))
    db.commit()
    audit(
        db,
        action="policy_cloned",
        org_id=org_id,
        detail={"source": body.source_policy_id, "new_id": new_id, "custom_standard": cs.id},
    )
    return _custom_standard_dict(db, cs, detail=True)


@org_router.post("/orgs/{org_id}/custom-standards/{cs_id}/policies")
def author_policy_into_standard(
    org_id: str, cs_id: str, body: AuthorPolicyRequest, db: Session = Depends(get_db)
) -> dict:
    """Level 3: save a brand-new org-authored check (probe already exists/generated)."""
    from app.custom_standards import (
        custom_policy_id,
        reload_gateway_catalog,
        slug,
        write_custom_policy,
    )
    from app.policy_loader import reload_policies

    cs = _get_custom_standard(db, org_id, cs_id)
    new_id = custom_policy_id(org_id, body.name)
    probe_id = slug(body.name)
    data = {
        "id": new_id,
        "name": body.name,
        "description": body.description,
        "standard": body.standard or "CUSTOM",
        "control_ids": body.control_ids,
        "version": "1.0.0",
        "shell_preference": body.shell_preference,
        "schedule_cron": body.schedule_cron,
        "remediation_mode": "report_only",
        "criteria": body.criteria,
        "probes": [
            {
                "id": probe_id,
                "description": body.name,
                "template_id": body.template_id,
                "shell": body.shell_preference,
            }
        ],
        "owner_org_id": org_id,
    }
    write_custom_policy(org_id, data)
    reload_policies(db)
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org:
        reload_gateway_catalog(org)

    if not db.query(CustomStandardMember).filter(
        CustomStandardMember.custom_standard_id == cs.id,
        CustomStandardMember.policy_id == new_id,
    ).first():
        db.add(CustomStandardMember(custom_standard_id=cs.id, policy_id=new_id))
    db.commit()
    audit(
        db,
        action="policy_authored",
        org_id=org_id,
        detail={"new_id": new_id, "template_id": body.template_id, "custom_standard": cs.id},
    )
    return _custom_standard_dict(db, cs, detail=True)


@org_router.post("/orgs/{org_id}/assignments/by-custom-standard")
def assign_custom_standard(
    org_id: str, body: AssignCustomStandardRequest, db: Session = Depends(get_db)
) -> dict:
    """Deploy every policy in an org's custom standard to an agent/fleet (idempotent)."""
    cs = _get_custom_standard(db, org_id, body.custom_standard_id)
    if body.agent_id:
        agent = (
            db.query(Agent)
            .filter(Agent.id == body.agent_id, Agent.org_id == org_id)
            .first()
        )
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")

    member_ids = [m.policy_id for m in cs.members]
    if not member_ids:
        raise HTTPException(status_code=400, detail="Custom standard has no policies")

    assignment_ids: list[str] = []
    for pid in member_ids:
        existing = (
            db.query(PolicyAssignmentRecord)
            .filter(
                PolicyAssignmentRecord.org_id == org_id,
                PolicyAssignmentRecord.policy_id == pid,
                PolicyAssignmentRecord.agent_id == body.agent_id,
                PolicyAssignmentRecord.active.is_(True),
            )
            .first()
        )
        if existing:
            assignment_ids.append(existing.id)
            continue
        rec = PolicyAssignmentRecord(
            org_id=org_id,
            policy_id=pid,
            agent_id=body.agent_id,
            agent_tags=body.agent_tags,
            active=True,
        )
        db.add(rec)
        db.flush()
        assignment_ids.append(rec.id)
    db.commit()
    audit(
        db,
        action="custom_standard_assigned",
        org_id=org_id,
        detail={"custom_standard": cs.id, "agent_id": body.agent_id, "policy_count": len(member_ids)},
    )
    return {
        "custom_standard": cs.id,
        "name": cs.name,
        "assigned": len(assignment_ids),
        "policy_ids": member_ids,
    }


@org_router.get("/orgs/{org_id}/assignments")
def list_assignments(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    recs = (
        db.query(PolicyAssignmentRecord)
        .filter(PolicyAssignmentRecord.org_id == org_id, PolicyAssignmentRecord.active.is_(True))
        .all()
    )
    return [
        {
            "id": r.id,
            "policy_id": r.policy_id,
            "agent_id": r.agent_id,
            "agent_tags": r.agent_tags,
            "created_at": r.created_at.isoformat(),
        }
        for r in recs
    ]


# Generic deterministic-analyzer signature — its presence in a finding means the
# gateway fell back to rules even if an LLM was configured.
_LLM_FALLBACK_SIG = "Could not automatically determine compliance status"


def _configured_analyzer() -> tuple[bool, str | None]:
    """Which LLM (if any) the gateway is configured to analyze with, from env.

    Mirrors gateway provider selection so run ingest can record verdict
    provenance for agents that don't forward it themselves.
    """
    xai = os.getenv("XAI_API_KEY", "")
    gem = os.getenv("GEMINI_API_KEY", "")
    provider = (os.getenv("LLM_PROVIDER", "auto") or "auto").lower()
    if provider == "grok" or (provider == "auto" and xai):
        return bool(xai), os.getenv("GROK_MODEL", "grok-4.5")
    if provider == "gemini" or (provider == "auto" and gem):
        return bool(gem), os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    if xai:
        return True, os.getenv("GROK_MODEL", "grok-4.5")
    if gem:
        return True, os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    return False, None


def _stamp_provenance(finding_dicts: list[dict]) -> None:
    """Record how each verdict was reached (llm vs rules) at ingest time.

    Respects any provenance an agent already forwarded; otherwise infers it
    from the deployment's configured analyzer, downgrading to "rules" whenever
    a finding carries the deterministic-fallback signature.
    """
    configured, model = _configured_analyzer()
    for f in finding_dicts:
        if f.get("analyzed_by"):
            continue
        if not configured or _LLM_FALLBACK_SIG in (f.get("description") or ""):
            f["analyzed_by"] = "rules"
        else:
            f["analyzed_by"] = "llm"
            f["analysis_model"] = model


@org_router.post("/orgs/{org_id}/agents/{agent_id}/runs")
def submit_run(
    org_id: str,
    agent_id: str,
    body: ComplianceRun,
    db: Session = Depends(get_db),
) -> dict:
    existing = db.query(ComplianceRunRecord).filter(ComplianceRunRecord.id == str(body.id)).first()
    if existing:
        return {"run_id": existing.id, "status": "duplicate"}

    findings_json = [f.model_dump(mode="json") for f in body.findings]
    _stamp_provenance(findings_json)

    record = ComplianceRunRecord(
        id=str(body.id),
        org_id=org_id,
        agent_id=agent_id,
        assignment_id=str(body.assignment_id),
        policy_id=body.policy_id,
        policy_version=body.policy_version,
        status=body.status.value,
        findings=findings_json,
        execution_results=[e.model_dump(mode="json") for e in body.execution_results],
        error_message=body.error_message,
        evidence_hash=body.evidence_hash,
        started_at=body.started_at,
        completed_at=body.completed_at or utcnow(),
    )
    db.add(record)
    db.commit()
    return {"run_id": record.id, "status": "accepted"}


@org_router.get("/orgs/{org_id}/runs")
def list_runs(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.desc())
        .limit(100)
        .all()
    )
    agent_ids = {r.agent_id for r in runs}
    agents = db.query(Agent).filter(Agent.id.in_(agent_ids)).all() if agent_ids else []
    agent_by_id = {a.id: a for a in agents}

    return [
        {
            "id": r.id,
            "agent_id": r.agent_id,
            "agent_hostname": (a.hostname if (a := agent_by_id.get(r.agent_id)) else r.agent_id[:8]),
            "agent_ip": (agent_by_id[r.agent_id].ip_address if r.agent_id in agent_by_id else None),
            "policy_id": r.policy_id,
            "policy_version": r.policy_version,
            "status": r.status,
            "findings": r.findings,
            "execution_results": r.execution_results,
            "error_message": r.error_message,
            "started_at": r.started_at.isoformat(),
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in runs
    ]


@org_router.get("/orgs/{org_id}/repairs")
def list_repairs(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    """Self-healing history: script repair attempts, newest first."""
    attempts = (
        db.query(RepairAttempt)
        .filter(RepairAttempt.org_id == org_id)
        .order_by(RepairAttempt.created_at.desc())
        .limit(200)
        .all()
    )
    policy_ids = {a.policy_id for a in attempts}
    policies = (
        db.query(PolicyDefinition).filter(PolicyDefinition.id.in_(policy_ids)).all()
        if policy_ids
        else []
    )
    name_by_id = {p.id: p.name for p in policies}
    return [
        {
            "id": a.id,
            "policy_id": a.policy_id,
            "policy_name": name_by_id.get(a.policy_id, a.policy_id),
            "run_id": a.run_id,
            "attempt_no": a.attempt_no,
            "status": a.status,
            "detail": a.detail,
            "new_version": a.new_version,
            "created_at": a.created_at.isoformat(),
        }
        for a in attempts
    ]


@org_router.get("/orgs/{org_id}/findings")
def list_findings(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.desc())
        .limit(50)
        .all()
    )
    findings: list[dict] = []
    agent_ids = {run.agent_id for run in runs}
    agents = db.query(Agent).filter(Agent.id.in_(agent_ids)).all() if agent_ids else []
    agent_by_id = {a.id: a for a in agents}

    for run in runs:
        agent = agent_by_id.get(run.agent_id)
        for f in run.findings or []:
            findings.append(
                {
                    "run_id": run.id,
                    "agent_id": run.agent_id,
                    "agent_hostname": agent.hostname if agent else run.agent_id[:8],
                    "agent_ip": agent.ip_address if agent else None,
                    "policy_id": run.policy_id,
                    **f,
                }
            )
    return findings


@org_router.get("/orgs/{org_id}/compliance")
def compliance_state(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    """Current compliance state: the LATEST result per (machine, policy).

    Unlike /findings (a growing history of every run), this returns one row per
    machine+policy — the source of truth for a fleet view that scales to many
    machines without duplicate old/new rows.
    """
    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.desc())
        .limit(5000)
        .all()
    )
    agents = {a.id: a for a in db.query(Agent).filter(Agent.org_id == org_id).all()}

    seen: set[tuple[str, str]] = set()
    rows: list[dict] = []
    for r in runs:
        key = (r.agent_id, r.policy_id)
        if key in seen:
            continue  # runs are newest-first, so the first hit is the current state
        seen.add(key)
        a = agents.get(r.agent_id)
        f = (r.findings or [{}])[0] if r.findings else {}
        rows.append(
            {
                "agent_id": r.agent_id,
                "agent_hostname": a.hostname if a else r.agent_id[:8],
                "agent_ip": a.ip_address if a else None,
                "agent_status": _effective_status(a) if a else "offline",
                "policy_id": r.policy_id,
                "status": f.get("status") or r.status,
                "title": f.get("title") or r.policy_id,
                "description": f.get("description") or "",
                "severity": f.get("severity") or "medium",
                "expected": f.get("expected"),
                "actual": f.get("actual"),
                "finding_id": f.get("id"),
                "remediation_actions": f.get("remediation_actions") or [],
                "run_id": r.id,
                "checked_at": r.started_at.isoformat(),
            }
        )
    return rows


@org_router.get("/orgs/{org_id}/compliance/history")
def compliance_history(org_id: str, db: Session = Depends(get_db)) -> dict:
    """Per-machine compliance timeline: runs grouped into scan cycles, each a
    snapshot of {compliant, partial, non_compliant, error}. Lets the UI draw the
    trajectory of a machine across runs (e.g. failing -> remediated -> compliant).
    """
    from collections import defaultdict

    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.asc())
        .limit(10000)
        .all()
    )
    per_agent: dict[str, list[ComplianceRunRecord]] = defaultdict(list)
    for r in runs:
        per_agent[r.agent_id].append(r)

    GAP = 150  # seconds; a bigger gap between runs starts a new scan cycle
    out: dict[str, list[dict]] = {}
    for agent_id, aruns in per_agent.items():
        cycles: list[dict] = []
        state: dict[str, str] = {}  # carried forward: policy -> latest status so far
        cur_time = None
        last_t = None

        def snapshot(t):
            counts = {"compliant": 0, "partial": 0, "non_compliant": 0, "error": 0}
            for st in state.values():
                counts[st if st in counts else "non_compliant"] += 1
            cycles.append({"t": t.isoformat(), "total": len(state), **counts})

        for r in aruns:
            f = (r.findings or [{}])[0] if r.findings else {}
            status = f.get("status") or r.status
            if last_t is not None and (r.started_at - last_t).total_seconds() > GAP:
                snapshot(last_t)  # close the cycle with the FULL state at its end
                cur_time = r.started_at
            if cur_time is None:
                cur_time = r.started_at
            state[r.policy_id] = status  # accumulate, don't reset — full posture
            last_t = r.started_at
        if last_t is not None:
            snapshot(last_t)
        out[agent_id] = cycles[-40:]  # keep the most recent 40 cycles
    return out


def _resolve_remediation_action(
    db: Session, org_id: str, body: CreateRemediationRequest
) -> tuple[ComplianceRunRecord, dict, dict]:
    """Locate the run, finding, and remediation action referenced by the request."""
    runs: list[ComplianceRunRecord]
    if body.run_id:
        run = db.query(ComplianceRunRecord).filter(ComplianceRunRecord.id == body.run_id).first()
        runs = [run] if run else []
    else:
        runs = (
            db.query(ComplianceRunRecord)
            .filter(
                ComplianceRunRecord.org_id == org_id,
                ComplianceRunRecord.agent_id == body.agent_id,
            )
            .order_by(ComplianceRunRecord.started_at.desc())
            .limit(100)
            .all()
        )

    for run in runs:
        for finding in run.findings or []:
            if str(finding.get("id")) != body.finding_id:
                continue
            for action in finding.get("remediation_actions") or []:
                if str(action.get("id")) == body.action_id:
                    return run, finding, action
            raise HTTPException(status_code=404, detail="Remediation action not found on finding")

    raise HTTPException(status_code=404, detail="Finding not found")


@org_router.post("/orgs/{org_id}/remediation")
def create_remediation(
    org_id: str, body: CreateRemediationRequest, db: Session = Depends(get_db)
) -> dict:
    run, _finding, action = _resolve_remediation_action(db, org_id, body)

    executable = bool(action.get("template_id") or action.get("script"))
    if executable:
        status = "approved" if body.approved_by else "pending"
    else:
        status = "manual"

    job = RemediationJobRecord(
        org_id=org_id,
        agent_id=body.agent_id,
        finding_id=body.finding_id,
        action_id=body.action_id,
        run_id=run.id,
        policy_id=run.policy_id,
        action_title=action.get("title"),
        template_id=action.get("template_id"),
        script=action.get("script"),
        shell=action.get("shell") or "powershell",
        status=status,
        approved_by=body.approved_by,
    )
    db.add(job)
    db.commit()
    audit(
        db,
        action="remediation_created",
        actor=body.approved_by or "api",
        org_id=org_id,
        detail={"job_id": job.id, "policy_id": job.policy_id, "status": job.status},
    )
    return {"job_id": job.id, "status": job.status}


def _job_dict(j: RemediationJobRecord) -> dict:
    return {
        "id": j.id,
        "agent_id": j.agent_id,
        "finding_id": j.finding_id,
        "action_id": j.action_id,
        "run_id": j.run_id,
        "policy_id": j.policy_id,
        "action_title": j.action_title,
        "template_id": j.template_id,
        "script": j.script,
        "shell": j.shell,
        "status": j.status,
        "approved_by": j.approved_by,
        "exit_code": j.exit_code,
        "output": j.output,
        "error_message": j.error_message,
        "created_at": j.created_at.isoformat(),
        "started_at": j.started_at.isoformat() if j.started_at else None,
        "completed_at": j.completed_at.isoformat() if j.completed_at else None,
    }


@org_router.get("/orgs/{org_id}/remediation")
def list_remediation(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    jobs = (
        db.query(RemediationJobRecord)
        .filter(RemediationJobRecord.org_id == org_id)
        .order_by(RemediationJobRecord.created_at.desc())
        .all()
    )
    return [_job_dict(j) for j in jobs]


@org_router.get("/orgs/{org_id}/agents/{agent_id}/remediation")
def get_agent_remediation(
    org_id: str,
    agent_id: str,
    status: str = "approved",
    db: Session = Depends(get_db),
) -> list[dict]:
    jobs = (
        db.query(RemediationJobRecord)
        .filter(
            RemediationJobRecord.org_id == org_id,
            RemediationJobRecord.agent_id == agent_id,
            RemediationJobRecord.status == status,
        )
        .order_by(RemediationJobRecord.created_at.asc())
        .all()
    )
    return [_job_dict(j) for j in jobs]


MAX_JOB_OUTPUT_BYTES = 65536
TERMINAL_JOB_STATUSES = {"completed", "failed"}


@org_router.post("/orgs/{org_id}/agents/{agent_id}/remediation/{job_id}/status")
def update_remediation_status(
    org_id: str,
    agent_id: str,
    job_id: str,
    body: RemediationStatusUpdate,
    db: Session = Depends(get_db),
) -> dict:
    job = (
        db.query(RemediationJobRecord)
        .filter(
            RemediationJobRecord.id == job_id,
            RemediationJobRecord.org_id == org_id,
            RemediationJobRecord.agent_id == agent_id,
        )
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    if job.status in TERMINAL_JOB_STATUSES:
        raise HTTPException(status_code=409, detail=f"Job already {job.status}")
    if body.status not in {"running", "completed", "failed"}:
        raise HTTPException(status_code=422, detail=f"Invalid status: {body.status}")

    job.status = body.status
    job.exit_code = body.exit_code
    if body.output:
        job.output = body.output[:MAX_JOB_OUTPUT_BYTES]
    if body.error_message:
        job.error_message = body.error_message
    if body.status == "running" and not job.started_at:
        job.started_at = utcnow()
    if body.status in TERMINAL_JOB_STATUSES:
        job.completed_at = utcnow()
    db.commit()
    if body.status in TERMINAL_JOB_STATUSES:
        audit(
            db,
            action="remediation_" + body.status,
            actor=f"agent:{agent_id[:8]}",
            org_id=org_id,
            detail={"job_id": job.id, "policy_id": job.policy_id, "exit_code": body.exit_code},
        )
    return {"job_id": job.id, "status": job.status}


@org_router.get("/orgs/{org_id}/audit")
def list_audit(org_id: str, db: Session = Depends(get_db)) -> list[dict]:
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.org_id == org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "actor": r.actor,
            "action": r.action,
            "detail": r.detail,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@org_router.get("/orgs/{org_id}/dashboard")
def dashboard(org_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    agents = db.query(Agent).filter(Agent.org_id == org_id).all()
    runs = (
        db.query(ComplianceRunRecord)
        .filter(ComplianceRunRecord.org_id == org_id)
        .order_by(ComplianceRunRecord.started_at.desc())
        .limit(100)
        .all()
    )

    online = sum(1 for a in agents if _effective_status(a) == "online")
    compliant = sum(1 for r in runs if r.status == "compliant")
    non_compliant = sum(1 for r in runs if r.status == "non_compliant")

    # Score reflects the newest conclusive state of each (agent, policy) pair —
    # error/skipped runs don't erase the last known result, and one flapping
    # policy can't dominate the score.
    conclusive = ("compliant", "non_compliant", "partial")
    scored: dict[tuple[str, str], str] = {}
    for r in runs:  # runs are ordered newest-first
        key = (r.agent_id, r.policy_id)
        if key not in scored and r.status in conclusive:
            scored[key] = r.status
    latest_compliant = sum(1 for s in scored.values() if s == "compliant")

    # Per-standard breakdown of the same latest conclusive states.
    policies = db.query(PolicyDefinition).all()
    standard_by_policy = {p.id: p.standard for p in policies}
    by_standard: dict[str, dict[str, int]] = {}
    for (agent_id, policy_id), status in scored.items():
        standard = standard_by_policy.get(policy_id, "ISO27001")
        bucket = by_standard.setdefault(
            standard, {"compliant": 0, "non_compliant": 0, "partial": 0}
        )
        bucket[status] += 1

    needs_review = (
        db.query(RepairAttempt)
        .filter(RepairAttempt.org_id == org_id, RepairAttempt.status == "needs_review")
        .count()
    )

    return {
        "org_id": org_id,
        "agent_count": len(agents),
        "agents_online": online,
        "total_runs": len(runs),
        "compliant_runs": compliant,
        "non_compliant_runs": non_compliant,
        "latest_states": len(scored),
        "latest_compliant": latest_compliant,
        "compliance_score": round(latest_compliant / len(scored) * 100, 1) if scored else 0,
        "by_standard": [
            {"standard": std, **counts} for std, counts in sorted(by_standard.items())
        ],
        "repairs_needing_review": needs_review,
    }
