# Windows Agent — Build & Run

## 1. Unzip so folder layout is:

```
win-complience\
├── shared\
└── agent\
    ├── main.py              ← PyInstaller entry (shim)
    ├── agent\
    │   └── main.py          ← real agent code
    ├── agent.json.example
    └── packaging\
        ├── build.ps1
        └── agent.spec
```

## 2. Build EXE (PowerShell)

```powershell
cd win-complience\agent
.\packaging\build.ps1
```

## 3. Run

```powershell
cd dist\ComplianceAgent
.\ComplianceAgent.exe --once -v
```

On first run, a dialog asks for the compliance server's address (backend IP
and port, e.g. `192.168.0.43:8000`) and saves it to `agent.json` next to the
EXE. The build also adds Start Menu shortcuts under **Compliance Agent**:

- **Compliance Agent** — run a check now (`--once -v`)
- **Configure Compliance Agent** — reopen the setup dialog to change the
  server address (use this if the backend moves to a new server/VPS), then
  restart the Compliance Agent Windows Service if one is installed

The dialog only appears for the interactive EXE — a Windows Service has no
desktop to show it on, so it reads whatever address was last saved and logs
an error to `C:\ProgramData\ComplianceAgent\agent.log` if none was ever set.

## Troubleshooting

| Error | Fix |
|-------|-----|
| `main.py not found` | Unzip full package; need both `agent\main.py` and `agent\agent\main.py` |
| `shared not found` | `shared\` folder must sit next to `agent\` |
| Build OK but policy error | Re-download zip (includes PowerShell path fix) |
| Service won't connect after a VPS move | Run "Configure Compliance Agent", enter the new address, restart the service |
