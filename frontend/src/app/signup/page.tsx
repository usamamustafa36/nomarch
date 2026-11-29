"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";

export default function SignupPage() {
  const router = useRouter();
  const [orgName, setOrgName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, org_name: orgName }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || "Sign up failed");
        return;
      }
      router.push("/");
      router.refresh();
    } catch {
      setError("Could not reach the server");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <aside className="auth-aside">
        <Link href="/welcome" className="auth-brand">
          <span className="lp-mark">◈</span>
          <span className="lp-word">NOMARCH</span>
        </Link>

        <motion.div
          className="auth-aside-mid"
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
        >
          <span className="auth-aside-eyebrow">DEPLOY IN UNDER A MINUTE</span>
          <h2 className="auth-aside-h">
            Stand up a tenant.<br />
            <span className="lp-grad">Harden your fleet.</span>
          </h2>
          <p className="auth-aside-p">
            You become the admin of a brand-new, cryptographically isolated organization.
            Enroll a Windows PC and watch it bring itself into compliance.
          </p>
          <ul className="auth-aside-list">
            <li><span className="tick">✓</span> 10 frameworks, 229 checks out of the box</li>
            <li><span className="tick">✓</span> One admin, one org — isolated by design</li>
            <li><span className="tick">✓</span> Self-healing baselines from day one</li>
          </ul>
        </motion.div>

        <span className="auth-foot">From audit to auto-remediation, in one pass.</span>
      </aside>

      <main className="auth-main">
        <motion.form
          className="auth-card"
          onSubmit={submit}
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
        >
          <h1>Create your organization</h1>
          <p className="muted">Start a new tenant — you&apos;ll be its first admin.</p>

          <label className="auth-field">
            <span>ORGANIZATION</span>
            <input
              type="text"
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Acme Corp"
              autoComplete="organization"
              required
            />
          </label>
          <label className="auth-field">
            <span>WORK EMAIL</span>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              placeholder="you@acme.com"
              required
            />
          </label>
          <label className="auth-field">
            <span>PASSWORD</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              placeholder="8+ characters"
              minLength={8}
              required
            />
          </label>

          {error && <div className="auth-error">{error}</div>}

          <button className="lp-btn lp-btn-primary auth-btn" type="submit" disabled={busy}>
            {busy ? "Creating…" : "Create organization →"}
          </button>

          <p className="auth-alt">
            Already have an account? <Link href="/login">Sign in</Link>
          </p>
        </motion.form>
      </main>
    </div>
  );
}
