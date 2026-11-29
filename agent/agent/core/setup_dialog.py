"""First-run / reconfigure dialog asking for the backend server address.

Only usable in an interactive desktop session (double-clicked EXE or a Start
Menu shortcut) — a Windows Service runs in Session 0 with no desktop, so it
must never call into this module. See agent.main for the trigger logic and
agent.packaging.windows_service for the service-side guard.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

DEFAULT_PORT = 8000

_HOST_PORT_RE = re.compile(
    r"^(?P<host>[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\])(:(?P<port>\d+))?$"
)


def parse_server_address(raw: str) -> str:
    """Normalize user input ("host", "host:port", "http://host:port/") to a URL.

    Pure and display-independent so it can be unit tested without a screen.
    Raises ValueError with a human-readable reason on invalid input.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("Server address cannot be empty")

    if "://" not in text:
        text = f"http://{text}"

    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Address must use http:// or https://")
    if not parsed.hostname:
        raise ValueError("Enter a valid host or IP address")

    port = parsed.port
    if parsed.path not in ("", "/"):
        raise ValueError("Enter just host:port — no path (e.g. 192.168.0.43:8000)")

    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # bare IPv6
    port = port or DEFAULT_PORT
    return f"{parsed.scheme}://{host}:{port}"


def prompt_server_address(current: str = "") -> str | None:
    """Show a small dialog asking for the backend server address.

    Returns the normalized URL, or None if the user cancelled. Retries
    in-place on invalid input instead of closing the dialog.
    """
    import tkinter as tk
    from tkinter import messagebox

    result: dict[str, str | None] = {"value": None}

    root = tk.Tk()
    root.title("Compliance Agent Setup")
    root.resizable(False, False)
    try:
        root.attributes("-topmost", True)
    except tk.TclError:
        pass

    tk.Label(
        root,
        text="Enter the compliance server address\n(the backend IP and port, e.g. 192.168.0.43:8000)",
        justify="left",
        padx=16,
        pady=(16, 8),
    ).pack()

    entry_var = tk.StringVar(value=current or "")
    entry = tk.Entry(root, textvariable=entry_var, width=36)
    entry.pack(padx=16, pady=4)
    entry.focus_set()
    entry.select_range(0, "end")

    error_label = tk.Label(root, text="", fg="#c0392b")
    error_label.pack()

    button_row = tk.Frame(root)
    button_row.pack(pady=(8, 16))

    def on_ok(_event=None) -> None:
        try:
            result["value"] = parse_server_address(entry_var.get())
        except ValueError as exc:
            error_label.config(text=str(exc))
            return
        root.destroy()

    def on_cancel(_event=None) -> None:
        if messagebox.askyesno(
            "Skip configuration?",
            "The agent cannot connect to the server until this is configured. "
            "Skip for now?",
            parent=root,
        ):
            result["value"] = None
            root.destroy()

    tk.Button(button_row, text="Save", command=on_ok, width=10, default="active").pack(
        side="left", padx=6
    )
    tk.Button(button_row, text="Cancel", command=on_cancel, width=10).pack(side="left", padx=6)

    root.bind("<Return>", on_ok)
    root.bind("<Escape>", on_cancel)
    root.protocol("WM_DELETE_WINDOW", on_cancel)

    root.eval("tk::PlaceWindow . center")
    root.mainloop()

    return result["value"]
