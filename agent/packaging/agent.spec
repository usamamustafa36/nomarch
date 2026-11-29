# PyInstaller spec — run from agent/ folder:
#   pyinstaller packaging\agent.spec --distpath dist --workpath build --noconfirm

import os
import sys

block_cipher = None

spec_dir = os.path.dirname(os.path.abspath(SPEC))
agent_root = os.path.dirname(spec_dir)
repo_root = os.path.dirname(agent_root)

# Prefer package entry; fall back to root shim (agent/main.py)
candidates = [
    os.path.join(agent_root, 'agent', 'main.py'),
    os.path.join(agent_root, 'main.py'),
]
entry_script = next((p for p in candidates if os.path.isfile(p)), None)
if not entry_script:
    sys.exit(
        "Entry script not found. Expected one of:\n  "
        + "\n  ".join(candidates)
    )

a = Analysis(
    [entry_script],
    pathex=[os.path.join(repo_root, 'shared'), agent_root],
    binaries=[],
    datas=[],
    hiddenimports=[
        'compliance_shared',
        'compliance_shared.models',
        'agent',
        'agent.main',
        'agent.runner',
        'agent.config',
        'agent.core.policy_receiver',
        'agent.core.gateway_client',
        'agent.core.server_comm',
        'agent.core.executor.router',
        'agent.core.setup_dialog',
        'tkinter',
        'tkinter.messagebox',
        'httpx',
        'httpcore',
        'pydantic',
        'pydantic_settings',
        'anyio',
        'certifi',
        'idna',
        'h11',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['crewai', 'crewai_tools'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='ComplianceAgent',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='ComplianceAgent',
)
