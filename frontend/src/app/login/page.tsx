"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { motion } from "framer-motion";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.detail || "Login failed");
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
          <span className="auth-aside-eyebrow">WELCOME BACK</span>
          <h2 className="auth-aside-h">
            Your fleet is <span className="lp-grad">holding the line.</span>
          </h2>
          <p className="auth-aside-p">
            Sign in to see live compliance, drift, and every self-heal NOMARCH has run since
            you were gone.
          </p>
          <ul className="auth-aside-list">
            <li><span className="tick">✓</span> Guardrailed, static-verified checks</li>
            <li><span className="tick">✓</span> Autonomous drift remediation</li>
            <li><span className="tick">✓</span> Cryptographically isolated per org</li>
          </ul>
        </motion.div>

        <span className="auth-foot">Every check hardened. Every drift healed.</span>
      </aside>

      <main className="auth-main">
        <motion.form
          className="auth-card"
          onSubmit={submit}
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
        >
          <h1>Sign in</h1>
          <p className="muted">Access your organization&apos;s control plane.</p>

          <label className="auth-field">
            <span>EMAIL</span>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              placeholder="you@company.com"
              required
            />
          </label>
          <label className="auth-field">
            <span>PASSWORD</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              placeholder="••••••••"
              required
            />
          </label>

          {error && <div className="auth-error">{error}</div>}

          <button className="lp-btn lp-btn-primary auth-btn" type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in →"}
          </button>

          <p className="auth-alt">
            New here? <Link href="/signup">Create an organization</Link>
          </p>
        </motion.form>
      </main>
    </div>
  );
}
