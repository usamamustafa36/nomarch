"""Windows Service wrapper for Compliance Agent."""

from __future__ import annotations

import logging
import multiprocessing
import servicemanager
import socket
import sys

try:
    import win32event
    import win32service
    import win32serviceutil
except ImportError:
    win32event = None  # type: ignore
    win32service = None  # type: ignore
    win32serviceutil = None  # type: ignore


class ComplianceAgentService:
    _svc_name_ = "ComplianceAgent"
    _svc_display_name_ = "ISO 27001 Compliance Agent"
    _svc_description_ = "Monitors Windows endpoints for ISO 27001 compliance"

    def __init__(self, args):
        if win32event:
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            socket.setdefaulttimeout(60)
        self.is_running = True

    def SvcStop(self):
        if win32event:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.hWaitStop)
        self.is_running = False

    def SvcDoRun(self):
        if servicemanager:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
        self.main()

    def main(self):
        logging.basicConfig(
            filename=r"C:\ProgramData\ComplianceAgent\agent.log",
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
        )
        from agent import config as agent_config
        from agent.runner import AgentLoop

        # A Windows Service runs in Session 0 with no desktop, so the setup
        # dialog can never appear here. Fail loudly instead of retrying
        # registration against the unconfigured localhost default forever.
        if not agent_config.is_configured():
            logging.error(
                "Agent is not configured — no server address saved. "
                "Run ComplianceAgent.exe (or the 'Configure Compliance Agent' "
                "shortcut), enter the server address, then restart this service."
            )
            if servicemanager:
                servicemanager.LogErrorMsg(
                    "Compliance Agent is not configured. Run ComplianceAgent.exe "
                    "or the 'Configure Compliance Agent' shortcut, then restart "
                    "this service."
                )
            return

        loop = AgentLoop()
        loop.bootstrap()

        while self.is_running:
            try:
                loop.run_once()
            except Exception:
                logging.exception("Service iteration failed")
            if win32event:
                rc = win32event.WaitForSingleObject(self.hWaitStop, 60000)
                if rc == win32event.WAIT_OBJECT_0:
                    break


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if len(sys.argv) == 1 and win32serviceutil:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(ComplianceAgentService)
        servicemanager.StartServiceCtrlDispatcher()
    elif win32serviceutil:
        win32serviceutil.HandleCommandLine(ComplianceAgentService)
    else:
        print("pywin32 required for Windows Service. Install: pip install pywin32")
