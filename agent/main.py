"""
PyInstaller entry point shim.

Real code lives in agent/main.py (package). This file exists so
PyInstaller and older build scripts find main.py at the agent/ root.
"""

from agent.main import main

if __name__ == "__main__":
    main()
