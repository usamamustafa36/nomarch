# ADR 001: CrewAI over OpenClaw for Windows Agent

## Status
Accepted

## Context
The platform requires a Python-based Windows agent distributable as an EXE via PyInstaller.

## Decision
Use **CrewAI** (Python) as the agent orchestration framework. Reject OpenClaw as the primary agent runtime because it is TypeScript/Node-based and does not support the Python-to-EXE deployment model.

## Consequences
- Agent uses Python subprocess for PowerShell/CMD execution
- CrewAI-lite single-runner pattern avoids multi-agent overhead per check
- OpenClaw may be evaluated later as an optional shell execution node only
