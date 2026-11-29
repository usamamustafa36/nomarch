"""mTLS-ready REST communicator with control plane."""

from __future__ import annotations

import logging
import os
import platform
import random
import socket
import time

import httpx

from compliance_shared.models import (
    AgentHeartbeat,
    AgentRegistration,
    ComplianceRun,
    OSContext,
)

from agent.config import settings
from agent.core.identity import get_machine_id

logger = logging.getLogger(__name__)

RETRYABLE_STATUS = {502, 503, 504}


class ServerCommunicator:
    def __init__(self, api_url: str | None = None) -> None:
        self.api_url = (api_url or settings.api_url).rstrip("/")
        self.agent_id: str | None = None
        self.org_id: str | None = None
        self.api_key: str | None = None
        self.gateway_url: str | None = None
        self.gateway_api_key: str | None = None
        self._mtls_cert_path: str | None = None

    @property
    def _headers(self) -> dict[str, str]:
        return {"X-Api-Key": self.api_key} if self.api_key else {}

    def _request_with_retry(
        self,
        method: str,
        url: str,
        *,
        json_body: dict | None = None,
        params: dict | None = None,
        timeout: float = 30.0,
        attempts: int = 3,
    ) -> httpx.Response:
        """Retry transient failures with exponential backoff and full jitter."""
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                with httpx.Client(timeout=timeout) as client:
                    resp = client.request(
                        method, url, json=json_body, params=params, headers=self._headers
                    )
                if resp.status_code in RETRYABLE_STATUS and attempt < attempts - 1:
                    raise httpx.HTTPStatusError(
                        f"retryable status {resp.status_code}", request=resp.request, response=resp
                    )
                resp.raise_for_status()
                return resp
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
                    if exc.response.status_code not in RETRYABLE_STATUS:
                        raise
                last_exc = exc
                if attempt < attempts - 1:
                    delay = random.uniform(0, 1.5 * 2**attempt)
                    logger.debug("Retrying %s %s in %.1fs (%s)", method, url, delay, exc)
                    time.sleep(delay)
        raise last_exc  # type: ignore[misc]

    def register(self, enrollment_token: str | None = None) -> dict:
        token = enrollment_token or settings.enrollment_token
        os_info = self._get_os_info()

        body = AgentRegistration(
            enrollment_token=token,
            hostname=os_info["hostname"],
            os_version=os_info["os_version"],
            os_build=os_info["os_build"],
            agent_version=settings.agent_version,
            machine_id=get_machine_id(settings.cache_dir),
        )

        resp = self._request_with_retry(
            "POST", f"{self.api_url}/v1/agents/register", json_body=body.model_dump()
        )
        data = resp.json()

        self.agent_id = data["agent_id"]
        self.org_id = data["org_id"]
        self.api_key = data.get("api_key")
        self.gateway_url = data.get("gateway_url", settings.gateway_url)
        self.gateway_api_key = data.get("gateway_api_key", settings.gateway_api_key)
        if data.get("mtls_cert"):
            self._mtls_cert_path = data["mtls_cert"]

        return data

    def heartbeat(self, gateway_reachable: bool = True) -> None:
        if not self.agent_id or not self.org_id:
            return

        body = AgentHeartbeat(
            agent_id=self.agent_id,
            org_id=self.org_id,
            version=settings.agent_version,
            os_build=self._get_os_info()["os_build"],
            gateway_reachable=gateway_reachable,
            status="online",
        )

        # Must raise on auth/HTTP failure so the caller falls back to re-registration.
        self._request_with_retry(
            "POST",
            f"{self.api_url}/v1/agents/{self.agent_id}/heartbeat",
            json_body=body.model_dump(mode="json"),
            timeout=15.0,
        )

    def submit_run(self, run: ComplianceRun) -> dict:
        if not self.agent_id or not self.org_id:
            raise RuntimeError("Agent not registered")

        resp = self._request_with_retry(
            "POST",
            f"{self.api_url}/v1/orgs/{self.org_id}/agents/{self.agent_id}/runs",
            json_body=run.model_dump(mode="json"),
            timeout=60.0,
        )
        return resp.json()

    def fetch_remediation_jobs(self, status: str = "approved") -> list[dict]:
        if not self.agent_id or not self.org_id:
            return []
        resp = self._request_with_retry(
            "GET",
            f"{self.api_url}/v1/orgs/{self.org_id}/agents/{self.agent_id}/remediation",
            params={"status": status},
        )
        return resp.json()

    def update_remediation_status(
        self,
        job_id: str,
        status: str,
        exit_code: int | None = None,
        output: str | None = None,
        error_message: str | None = None,
    ) -> None:
        if not self.agent_id or not self.org_id:
            raise RuntimeError("Agent not registered")
        self._request_with_retry(
            "POST",
            f"{self.api_url}/v1/orgs/{self.org_id}/agents/{self.agent_id}"
            f"/remediation/{job_id}/status",
            json_body={
                "status": status,
                "exit_code": exit_code,
                "output": output,
                "error_message": error_message,
            },
        )

    def get_os_context(self) -> OSContext:
        info = self._get_os_info()
        domain_joined, domain_name = self._get_domain_info()
        return OSContext(
            os_version=info["os_version"],
            os_build=info["os_build"],
            hostname=info["hostname"],
            domain_joined=domain_joined,
            domain_name=domain_name,
            elevation_available=self._is_elevated(),
            powershell_version=info.get("powershell_version"),
            architecture=platform.machine(),
        )

    @staticmethod
    def _is_elevated() -> bool:
        if platform.system() == "Windows":
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                return False
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False

    @staticmethod
    def _get_domain_info() -> tuple[bool, str | None]:
        if platform.system() != "Windows":
            return False, None
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
            ) as key:
                domain, _ = winreg.QueryValueEx(key, "Domain")
                domain = (domain or "").strip()
                return bool(domain), domain or None
        except OSError:
            return False, None

    def _get_os_info(self) -> dict:
        hostname = socket.gethostname()
        if platform.system() == "Windows":
            import sys

            return {
                "hostname": hostname,
                "os_version": platform.version(),
                "os_build": platform.version(),
                "powershell_version": sys.version,
            }
        return {
            "hostname": hostname,
            "os_version": platform.platform(),
            "os_build": platform.release(),
        }

    @property
    def mtls_enabled(self) -> bool:
        return self._mtls_cert_path is not None
