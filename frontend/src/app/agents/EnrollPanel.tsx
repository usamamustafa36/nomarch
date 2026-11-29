"use client";

import { useState } from "react";
import { api, type Enrollment } from "@/lib/api";

function CopyBtn({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn small ghost"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1400);
        } catch {
          /* clipboard blocked (non-https) — user can still select the text */
        }
      }}
      title="Copy to clipboard"
    >
      {done ? "Copied ✓" : "Copy"}
    </button>
  );
}

function Block({ label, code, note }: { label: string; code: string; note?: string }) {
  return (
    <div className="enroll-step">
      <div className="enroll-step-head">
        <span>{label}</span>
        <CopyBtn text={code} />
      </div>
      <pre className="enroll-code">{code}</pre>
      {note && <p className="muted small">{note}</p>}
    </div>
  );
}

export default function EnrollPanel({ org }: { org: string }) {
  const [open, setOpen] = useState(false);
  const [enroll, setEnroll] = useState<Enrollment | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [scale, setScale] = useState(false);

  async function toggle() {
    if (open) {
      setOpen(false);
      return;
    }
    setOpen(true);
    if (enroll) return;
    setLoading(true);
    try {
      setEnroll(await api<Enrollment>(`/orgs/${org}/enrollment`));
      setError("");
    } catch {
      setError("Could not load enrollment details — are you signed in as this org's admin?");
    } finally {
      setLoading(false);
    }
  }

  // Download-to-file, then run the file. Never pipe to iex — antivirus/AMSI
  // blocks download-execute cradles.
  const dlRun = (u: string) =>
    `$f="$env:TEMP\\nomarch-install.ps1"; iwr "${u}" -UseBasicParsing -OutFile $f; powershell -ExecutionPolicy Bypass -File $f`;
  const url = enroll ? `${enroll.api_url}/v1/install.ps1?token=${enroll.enrollment_token}` : "";
  const oneLiner = enroll ? dlRun(url) : "";
  const remotePush = enroll
    ? `$pcs = "PC1","PC2","PC3"   # or (Get-ADComputer -Filter *).Name\nInvoke-Command -ComputerName $pcs -ScriptBlock {\n  ${dlRun(url)}\n}`
    : "";

  return (
    <div className="enroll-wrap">
      <button type="button" className="btn primary" onClick={toggle}>
        {open ? "Close" : "＋ Add an agent"}
      </button>

      {open && (
        <div className="card enroll-card">
          {loading && <p className="muted">Loading enrollment details…</p>}
          {error && <div className="toast error">{error}</div>}

          {enroll && (
            <>
              <h3 className="enroll-title">Enroll agents into {enroll.org_name}</h3>
              <p className="muted small">
                Every option below installs the agent as a self-restarting scheduled task —
                no files to copy, no Python setup. Pick what fits the person doing it.
              </p>

              <div className="enroll-download">
                <div className="enroll-download-copy">
                  <b>Easiest — double-click setup</b>
                  <p className="muted small">
                    For non-technical users. Download, double-click, approve the admin
                    prompt. The <code className="mono">.exe</code> asks for the token; the{" "}
                    <code className="mono">.bat</code> already has it baked in.
                  </p>
                </div>
                <div className="enroll-download-btns">
                  <a className="btn primary" href={`${enroll.api_url}/v1/NomarchAgentSetup.exe`} download>
                    ⬇ Setup .exe
                  </a>
                  <a className="btn secondary" href={`${enroll.api_url}/v1/install.bat?token=${enroll.enrollment_token}`} download>
                    ⬇ Setup .bat
                  </a>
                </div>
              </div>

              <Block
                label="Or — one line in an elevated PowerShell"
                code={oneLiner}
                note="The machine appears in this list within a few seconds and re-checks on a schedule."
              />

              <button
                type="button"
                className="btn small ghost"
                onClick={() => setScale((s) => !s)}
                style={{ alignSelf: "flex-start" }}
              >
                {scale ? "Hide fleet deployment" : "Deploy to many PCs →"}
              </button>

              {scale && (
                <div className="enroll-scale">
                  <Block
                    label="Remote push — PowerShell Remoting (WinRM + admin)"
                    code={remotePush}
                    note="Runs the installer on every listed machine from one console. Enable WinRM fleet-wide with: Enable-PSRemoting -Force (or via GPO)."
                  />
                  <div className="enroll-methods">
                    <div>
                      <b>Group Policy (domain)</b>
                      <p className="muted small">
                        Computer Configuration → Policies → Windows Settings → Scripts →
                        <b> Startup</b> → add a PowerShell script containing the one-liner.
                        Applies to every PC in the OU, runs as SYSTEM at boot.
                      </p>
                    </div>
                    <div>
                      <b>Microsoft Intune / MDM</b>
                      <p className="muted small">
                        Devices → Scripts and remediations → <b>Platform scripts</b> → add a
                        Windows script with the one-liner, run in system context. Targets
                        any device group.
                      </p>
                    </div>
                    <div>
                      <b>RMM (NinjaOne, Datto, Atera…)</b>
                      <p className="muted small">
                        Paste the one-liner as a script/task and run it across your device
                        groups.
                      </p>
                    </div>
                  </div>
                </div>
              )}

              <details className="enroll-advanced">
                <summary>Advanced — manual config &amp; credentials</summary>
                <div className="enroll-fields">
                  <Field label="Server (API)" value={enroll.api_url} />
                  <Field label="Gateway" value={enroll.gateway_url} />
                  <Field label="Gateway key" value={enroll.gateway_api_key} secret />
                  <Field label="Enrollment token" value={enroll.enrollment_token} secret />
                </div>
                <p className="muted small">
                  Keep the enrollment token secret — anyone with it can register an agent
                  into this org.
                </p>
              </details>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Field({ label, value, secret }: { label: string; value: string; secret?: boolean }) {
  const [show, setShow] = useState(false);
  const shown = secret && !show ? "•".repeat(Math.min(value.length, 24)) : value;
  return (
    <div className="enroll-field">
      <span className="enroll-label">{label}</span>
      <code className="enroll-value mono">{shown}</code>
      {secret && (
        <button type="button" className="btn small ghost" onClick={() => setShow((s) => !s)}>
          {show ? "Hide" : "Show"}
        </button>
      )}
      <CopyBtn text={value} />
    </div>
  );
}
