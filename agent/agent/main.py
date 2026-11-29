"""Agent entry point."""

from __future__ import annotations

import argparse
import logging
import multiprocessing
import sys


def main() -> None:
    if __name__ == "__main__":
        multiprocessing.freeze_support()

    parser = argparse.ArgumentParser(description="ISO 27001 Compliance Agent")
    parser.add_argument("--api-url", default=None, help="Control plane API URL")
    parser.add_argument("--gateway-url", default=None, help="Org gateway URL")
    parser.add_argument("--enrollment-token", default=None, help="Org enrollment token")
    parser.add_argument("--once", action="store_true", help="Run once and exit (default: daemon mode)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")
    parser.add_argument(
        "--configure",
        action="store_true",
        help="Show the server-address setup dialog, save it, and exit "
        "(use this after moving the backend to a new server/VPS)",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    from agent import config as agent_config
    from agent.config import get_settings
    from agent.runner import AgentLoop

    # Interactive-only: a dialog cannot appear when running as a Windows
    # Service (Session 0 has no desktop). The service reads the same
    # agent.json this writes, so a restart picks up the new address.
    first_run = getattr(sys, "frozen", False) and not agent_config.is_configured()
    if args.configure or first_run:
        from agent.core.setup_dialog import prompt_server_address

        current = agent_config.load_config_file().get("api_url", "")
        address = prompt_server_address(current)
        if not address:
            print("Setup cancelled — the agent was not configured.")
            sys.exit(1)
        path = agent_config.save_config_file({"api_url": address})
        print(f"Saved server address {address} to {path}")
        if args.configure:
            print("Restart the Compliance Agent service to apply the new address.")
            sys.exit(0)

    settings = get_settings()
    if args.api_url:
        settings.api_url = args.api_url
    if args.gateway_url:
        settings.gateway_url = args.gateway_url
    if args.enrollment_token:
        settings.enrollment_token = args.enrollment_token

    loop = AgentLoop(
        api_url=settings.api_url,
        gateway_url=settings.gateway_url,
        enrollment_token=settings.enrollment_token,
    )

    if args.once:
        runs = loop.run_once()
        for run in runs:
            print(f"Policy {run.policy_id}: {run.status.value}")
        sys.exit(0 if runs else 0)

    print(f"Starting compliance agent daemon (poll every {settings.poll_interval_seconds}s)...")
    loop.run_forever()


if __name__ == "__main__":
    main()
