# NOMARCH

Compliance that keeps checking itself, for Windows fleets.

A small agent runs on each Windows PC and re-checks the security controls you assign to it:
firewall on, Defender running, password policy, audit logging, BitLocker and so on. There are
229 checks, mapped to NIST SP 800-53 and nine ISO standards (27001, 27002, 27005, 27017, 27018,
27035, 27701, 20000 and 22301). When a machine drifts out of compliance, NOMARCH drafts a fix, an
administrator approves it in the dashboard, the agent applies it and runs the check again. Every
machine and every control keeps an audit trail.

The checks are PowerShell scripts that run as administrator, and NOMARCH can ask an LLM to write
new ones or repair old ones. That makes the LLM's output privileged code, so nothing it writes
reaches a machine until the Guardrail admission gate has parsed the script and shown that it
only reads state. Guardrail is also published on its own:
<https://github.com/usamamustafa36/guardrail>.

Walkthrough in the browser: <https://usama-mustafa.vercel.app/#nomarch>

## What is in this repository

| Folder | What it is |
|---|---|
| `agent/` | The Windows agent (Python). Runs from source or builds into an installer |
| `backend/` | Control-plane API (FastAPI): organisations, machines, findings, approvals |
| `gateway/` | Per-organisation gateway: policy generation, LLM calls and the admission gate |
| `frontend/` | Admin dashboard (Next.js) |
| `shared/` | Schemas used by all of the above |
| `policies/` | The check library: one YAML file per control, each with a read-only probe and a fix template |
| `tests/` | Test suite (`pytest tests/`) |

## Run it on your PC

You need a server and at least one Windows machine. They can be the same Windows PC if you run the
server under WSL, or a Linux PC plus a Windows VM.

### 1. Start the server (Linux or WSL)

Requires Python 3.10+, Node.js 20+ and OpenSSL. On Ubuntu or Debian, `--install-deps` installs
them for you.

```bash
git clone https://github.com/usamamustafa36/nomarch.git
cd nomarch
./deploy.sh --install-deps     # sets up the backend, gateway and dashboard, then starts them
./deploy.sh config             # prints the dashboard URL, the admin login and the enrollment token
```

Open the dashboard at <http://localhost:3000> and log in with the admin account that
`./deploy.sh config` printed. `./deploy.sh stop` stops everything and `./deploy.sh logs` shows the
logs.

An LLM key is needed only for writing new checks and drafting repairs. The shipped checks work
without one. To add a key:

```bash
./deploy.sh --gemini-key YOUR_KEY restart
```

For a public server with HTTPS on your own domain, use `docker-compose.yml` and
[docs/DEPLOY-VPS.md](docs/DEPLOY-VPS.md) instead.

### 2. Connect a Windows PC

On a Windows 10 or 11 PC with Python 3.10+:

1. Download this repository (Code, then Download ZIP) and open the `agent` folder.
2. Copy `agent.json.example` to `agent.json`. Set `api_url` and `gateway_url` to your server's
   address, and paste the values shown in the dashboard under Agents, then Add an agent.
3. Right-click `run-agent.bat` and run it as administrator. The agent runs one compliance pass and
   reports to the dashboard.

To install the agent as a normal Windows program instead, build the installer with
`.\packaging\build.ps1` in PowerShell (see [agent/BUILD-WINDOWS.md](agent/BUILD-WINDOWS.md)).

### 3. Watch a drift get fixed

Assign a few controls to the machine in the dashboard and let the agent check them. Then switch
one setting off on the PC, for example logon auditing:

```powershell
auditpol /set /subcategory:"Logon" /success:disable
```

On the next check the control turns red and a finding appears. Approve the proposed fix on the
Findings page. The agent applies it and re-checks, and the control turns green again, with the
approval recorded against the machine.

## Tests

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e shared/ -e backend/ -e gateway/ -e agent/ pytest pytest-asyncio croniter
pytest tests/
```

## Status

Research prototype, under active development. Live changes to a machine always go through human
approval; the gate only admits read-only checks without it.

## Licence

Source available for evaluation, teaching and academic review. See [LICENSE](LICENSE).
